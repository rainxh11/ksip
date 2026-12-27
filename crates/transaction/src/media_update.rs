//! Native refusal of unsupported SDP UPDATE without touching the active relay.
use super::*;

impl Engine {
    pub(super) fn reject_media_update(
        &self,
        message: &Message,
        key: &Key,
        peer: SocketAddr,
        uri: &str,
        now: u64,
    ) -> Outcome {
        if !self.media_enabled
            || key.method != "UPDATE"
            || Key::from(message).as_ref() != Some(key)
            || !matches!(message.start_line(), StartLine::Request { uri: target, .. } if target == uri)
            || !message.via_chain().is_ok_and(|vias| {
                vias.len() == 1 && vias[0].transport.eq_ignore_ascii_case("UDP")
            })
            || !matches!(message.max_forwards(), Ok(Some(1..=255)))
            // This checks the bounded, unambiguous application/sdp envelope.
            // SDP negotiation remains unsupported; no body is sent to a relay.
            || message.with_sdp_body(message.body()).is_err()
        {
            return handled(Vec::new());
        }
        let Ok(route) = message.consume_loose_route(&self.proxy_uri()) else {
            return handled(Vec::new());
        };
        if route.header_values("route").next().is_some() {
            return handled(Vec::new());
        }
        let tag = message.transaction_fields().ok().and_then(|f| f.to_tag);
        let mut matches = self.dialogs.iter().filter_map(|dialog| {
            if dialog.call_id != key.call_id {
                return None;
            }
            if dialog.caller == peer
                && key.from_tag.as_deref() == Some(dialog.caller_tag.as_str())
                && tag == Some(dialog.callee_tag.as_str())
            {
                Some((dialog, &dialog.callee_target, dialog.caller_request_cseq))
            } else if dialog.peer == peer
                && key.from_tag.as_deref() == Some(dialog.callee_tag.as_str())
                && tag == Some(dialog.caller_tag.as_str())
            {
                Some((dialog, &dialog.caller_target, dialog.callee_request_cseq))
            } else {
                None
            }
        });
        let Some((dialog, target, last)) = matches.next() else {
            return handled(Vec::new());
        };
        if matches.next().is_some()
            || !dialog.media
            || !dialog.media_ready
            || dialog.terminating()
            || now >= dialog.expires
            || target != uri
            || key.cseq <= last
            || dialog.caller_endpoint != flow::Endpoint::Udp(dialog.caller)
            || dialog.peer_endpoint != flow::Endpoint::Udp(dialog.peer)
            || self.endpoint_for_peer(dialog.caller) != dialog.caller_endpoint
            || self.endpoint_for_peer(dialog.peer) != dialog.peer_endpoint
        {
            return handled(Vec::new());
        }
        // No transaction, CSeq, target, lifetime or media reservation changes.
        // A retransmission deterministically rebuilds the same tagged response.
        handled(
            local(message, peer, 488, "Not Acceptable Here")
                .into_iter()
                .collect(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CALLER: &str = "127.0.0.1:5061";
    const CALLEE: &str = "127.0.0.1:5070";
    const CALLER_TARGET: &str = "sip:alice@127.0.0.1:5061";
    const CALLEE_TARGET: &str = "sip:100@127.0.0.1:5070";
    const SDP: &str = "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=update\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 4000 RTP/AVP 0\r\na=sendrecv\r\n";

    fn addr(value: &str) -> SocketAddr {
        value.parse().unwrap()
    }

    fn parse(value: &str) -> Message {
        Message::parse_datagram(value.as_bytes(), &ParseLimits::default()).unwrap()
    }

    fn setup() -> Engine {
        let mut engine = Engine::new(Config {
            advertised: addr("127.0.0.1:5060"),
            trusted_ingress: addr(CALLER),
            upstream: addr(CALLEE),
            alternate: None,
            domain: "lab.invalid".into(),
            target_domain: "pbx.invalid".into(),
            max_transactions: 32,
        });
        assert!(engine.enable_media());
        engine.dialogs.push(Dialog {
            dispatch_user: None,
            received_udp: false,
            call_id: "media-update-test".into(),
            initial_uri: "sip:100@lab.invalid".into(),
            caller_tag: "caller".into(),
            callee_tag: "callee".into(),
            caller_target: CALLER_TARGET.into(),
            callee_target: CALLEE_TARGET.into(),
            target_refresh_id: TransactionId(21),
            caller: addr(CALLER),
            peer: addr(CALLEE),
            caller_endpoint: flow::Endpoint::Udp(addr(CALLER)),
            peer_endpoint: flow::Endpoint::Udp(addr(CALLEE)),
            expires: 10_000,
            caller_cseq: 1,
            caller_accepted_cseq: Some(1),
            caller_request_cseq: 2,
            caller_cseq_offset: 0,
            callee_cseq: 0,
            callee_accepted_cseq: None,
            callee_request_cseq: 4,
            caller_bye: None,
            callee_bye: None,
            generation: 7,
            media: true,
            media_ready: true,
            delayed_media: false,
            access_update_eligible: false,
            event: None,
            media_id: TransactionId(21),
            media_revision: 8,
            media_branch: "z9hG4bK-original-media".into(),
        });
        engine
    }

    fn request(from_caller: bool) -> Message {
        let (source, target, from, to, cseq) = if from_caller {
            (CALLER, CALLEE_TARGET, "caller", "callee", 3)
        } else {
            (CALLEE, CALLER_TARGET, "callee", "caller", 5)
        };
        parse(&format!(
            "UPDATE {target} SIP/2.0\r\nVia: SIP/2.0/UDP {source};branch=z9hG4bK-update\r\nFrom: <sip:alice@lab.invalid>;tag={from}\r\nTo: <sip:100@lab.invalid>;tag={to}\r\nCall-ID: media-update-test\r\nCSeq: {cseq} UPDATE\r\nMax-Forwards: 70\r\nRoute: <sip:127.0.0.1:5060;lr>\r\nContent-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{SDP}",
            SDP.len()
        ))
    }

    fn reject(engine: &Engine, message: &Message, peer: SocketAddr, now: u64) -> Outcome {
        let key = Key::from(message).unwrap();
        let StartLine::Request { uri, .. } = message.start_line() else {
            panic!("expected request")
        };
        engine.reject_media_update(message, &key, peer, uri, now)
    }

    fn changed(message: &Message, old: &str, new: &str) -> Message {
        parse(
            &String::from_utf8(message.serialize())
                .unwrap()
                .replace(old, new),
        )
    }

    fn assert_drop(engine: &Engine, message: &Message, peer: SocketAddr, now: u64) {
        let outcome = reject(engine, message, peer, now);
        assert!(outcome.handled);
        assert!(
            outcome.actions.is_empty(),
            "unexpected actions: {:?}",
            outcome.actions
        );
    }

    #[test]
    fn both_directions_return_tagged_488_without_state_or_media_effects() {
        for from_caller in [true, false] {
            let engine = setup();
            let before = engine.quiescence_snapshot();
            let next_id = engine.next_id;
            let message = request(from_caller);
            let peer = addr(if from_caller { CALLER } else { CALLEE });
            let outcome = reject(&engine, &message, peer, 100);
            assert!(outcome.handled);
            let [
                Action::Send {
                    peer: destination,
                    bytes,
                },
            ] = outcome.actions.as_slice()
            else {
                panic!("expected only native response: {:?}", outcome.actions)
            };
            assert_eq!(*destination, peer);
            let response = Message::parse_datagram(bytes, &ParseLimits::default()).unwrap();
            assert!(
                matches!(response.start_line(), StartLine::Response { status: 488, reason } if reason == "Not Acceptable Here")
            );
            assert_eq!(
                response.transaction_fields().unwrap(),
                message.transaction_fields().unwrap()
            );
            assert!(response.body().is_empty());
            assert_eq!(engine.quiescence_snapshot(), before);
            assert_eq!(engine.next_id, next_id);
            let dialog = &engine.dialogs[0];
            assert_eq!((dialog.caller_cseq, dialog.callee_cseq), (1, 0));
            assert_eq!(
                (dialog.caller_accepted_cseq, dialog.callee_accepted_cseq),
                (Some(1), None)
            );
            assert_eq!(
                (dialog.caller_request_cseq, dialog.callee_request_cseq),
                (2, 4)
            );
            assert_eq!(
                (dialog.caller_target.as_str(), dialog.callee_target.as_str()),
                (CALLER_TARGET, CALLEE_TARGET)
            );
            assert_eq!(
                (dialog.media_id, dialog.media_revision, dialog.generation),
                (TransactionId(21), 8, 7)
            );
            assert_eq!(dialog.media_branch, "z9hG4bK-original-media");
            assert_eq!(dialog.target_refresh_id, TransactionId(21));
            assert_eq!(dialog.expires, 10_000);
            assert!(dialog.media_ready && !dialog.terminating());
        }
    }

    #[test]
    fn retransmissions_rebuild_identical_response_without_creating_transactions() {
        let engine = setup();
        for from_caller in [true, false] {
            let message = request(from_caller);
            let peer = addr(if from_caller { CALLER } else { CALLEE });
            let first = reject(&engine, &message, peer, 100);
            let again = reject(&engine, &message, peer, 600);
            let [Action::Send { bytes: first, .. }] = first.actions.as_slice() else {
                panic!()
            };
            let [Action::Send { bytes: again, .. }] = again.actions.as_slice() else {
                panic!()
            };
            assert_eq!(first, again);
        }
        assert!(engine.transactions.is_empty());
        assert_eq!(engine.dialogs.len(), 1);
    }

    #[test]
    fn valid_via_hostname_or_nat_address_does_not_replace_pinned_udp_ownership() {
        let engine = setup();
        for via in ["endpoint.lab.invalid", "192.168.10.20:5060;rport"] {
            let message = changed(
                &request(true),
                &format!("UDP {CALLER};"),
                &format!("UDP {via};"),
            );
            assert_eq!(
                reject(&engine, &message, addr(CALLER), 100).actions.len(),
                1
            );
            assert_drop(&engine, &message, addr("127.0.0.1:5080"), 100);
        }
    }

    #[test]
    fn wrong_identity_target_route_via_and_stale_sequence_fail_closed() {
        let engine = setup();
        for from_caller in [true, false] {
            let message = request(from_caller);
            let peer = addr(if from_caller { CALLER } else { CALLEE });
            let target = if from_caller {
                CALLEE_TARGET
            } else {
                CALLER_TARGET
            };
            let current = if from_caller { "3 UPDATE" } else { "5 UPDATE" };
            let stale = if from_caller { "2 UPDATE" } else { "4 UPDATE" };
            for (old, new) in [
                ("Call-ID: media-update-test", "Call-ID: missing"),
                ("tag=caller", "tag=wrong"),
                ("tag=callee", "tag=wrong"),
                (target, "sip:other@127.0.0.1:5090"),
                ("Route: <sip:127.0.0.1:5060;lr>\r\n", ""),
                ("5060;lr>", "5069;lr>"),
                ("5060;lr>", "5060;lr>, <sip:127.0.0.1:5090;lr>"),
                (
                    "Content-Type:",
                    "Route: <sip:127.0.0.1:5060;lr>\r\nContent-Type:",
                ),
                ("Via: SIP/2.0/UDP", "Via: SIP/2.0/TCP"),
                (
                    "Content-Type:",
                    "Via: SIP/2.0/UDP attacker.invalid;branch=z9hG4bK-extra\r\nContent-Type:",
                ),
                ("Max-Forwards: 70", "Max-Forwards: bad"),
                ("Max-Forwards: 70", "Max-Forwards: 0"),
                (current, stale),
            ] {
                assert_drop(&engine, &changed(&message, old, new), peer, 100);
            }
            assert_drop(&engine, &message, addr("127.0.0.1:5080"), 100);
        }
    }

    #[test]
    fn non_sdp_bodyless_or_ambiguous_content_metadata_is_not_answered() {
        let engine = setup();
        let message = request(true);
        for (old, new) in [
            ("application/sdp", "text/plain"),
            ("Content-Type: application/sdp\r\n", ""),
            (
                "Content-Type: application/sdp",
                "Content-Type: application/sdp\r\nc: application/sdp",
            ),
        ] {
            assert_drop(&engine, &changed(&message, old, new), addr(CALLER), 100);
        }
        let raw = String::from_utf8(message.serialize())
            .unwrap()
            .replace(SDP, "");
        let raw = raw.replace(
            &format!("Content-Length: {}", SDP.len()),
            "Content-Length: 0",
        );
        assert_drop(&engine, &parse(&raw), addr(CALLER), 100);
    }

    #[test]
    fn inactive_early_expired_terminating_nonmedia_or_ambiguous_dialogs_drop() {
        let message = request(true);
        for state in 0..8 {
            let mut engine = setup();
            match state {
                0 => engine.media_enabled = false,
                1 => engine.dialogs.clear(),
                2 => engine.dialogs[0].media_ready = false,
                3 => engine.dialogs[0].expires = 100,
                4 => engine.dialogs[0].caller_bye = Some(TransactionId(22)),
                5 => engine.dialogs[0].callee_bye = Some(TransactionId(22)),
                6 => engine.dialogs[0].media = false,
                7 => engine.dialogs.push(engine.dialogs[0].clone()),
                _ => unreachable!(),
            }
            assert_drop(&engine, &message, addr(CALLER), 100);
        }
    }

    #[test]
    fn reliable_or_replaced_endpoint_on_either_leg_drops() {
        for peer in [CALLER, CALLEE] {
            let mut engine = setup();
            let endpoint = flow::Endpoint::Reliable {
                peer: addr(peer),
                transport: flow::ReliableTransport::Tcp,
                id: flow::FlowId::new(1).unwrap(),
            };
            engine.reliable_endpoints.push(endpoint);
            assert_drop(&engine, &request(true), addr(CALLER), 100);
            assert_drop(&engine, &request(false), addr(CALLEE), 100);
        }
    }

    #[test]
    fn supplied_key_must_match_unambiguous_request_fields() {
        let engine = setup();
        let message = request(true);
        let mut key = Key::from(&message).unwrap();
        key.cseq += 1;
        let outcome = engine.reject_media_update(&message, &key, addr(CALLER), CALLEE_TARGET, 100);
        assert!(outcome.handled && outcome.actions.is_empty());
        let ambiguous = changed(&message, "Call-ID:", "Call-ID: duplicate\r\nCall-ID:");
        let key = Key::from(&message).unwrap();
        let outcome =
            engine.reject_media_update(&ambiguous, &key, addr(CALLER), CALLEE_TARGET, 100);
        assert!(outcome.handled && outcome.actions.is_empty());
    }
}
