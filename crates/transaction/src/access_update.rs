//! Narrow PBX-origin, bodyless UPDATE on a pinned WS/WSS access dialog.
use super::*;

pub(super) struct AccessUpdate {
    pub response_contact: String,
    pub to_tag: String,
}
pub(super) struct AccessRoute {
    pub target: String,
    pub response_contact: String,
    pub destination: SocketAddr,
    pub generation: u64,
    pub initial: Option<TransactionId>,
}

fn websocket(endpoint: flow::Endpoint) -> bool {
    matches!(
        endpoint,
        flow::Endpoint::Reliable {
            transport: flow::ReliableTransport::Ws | flow::ReliableTransport::Wss,
            ..
        }
    )
}
pub(super) fn unchanged_contact(message: &Message, expected: &str) -> bool {
    message.header_values("contact").next().is_none()
        || contact_target(message).as_deref() == Some(expected)
}
pub(super) fn bodyless(message: &Message) -> bool {
    message.body().is_empty() && message.header_values("content-type").next().is_none()
}
// The host checks the exposed URI against its saved alias before asking for a
// target. During this lookup only the URI differs from the normalized native
// transaction; every other byte represented by Message must match exactly.
fn same_except_uri(a: &Message, b: &Message) -> bool {
    matches!((a.start_line(), b.start_line()),
        (StartLine::Request { method: left, .. }, StartLine::Request { method: right, .. }) if left == right)
        && a.headers().eq(b.headers())
        && a.body() == b.body()
}
impl Engine {
    /// A route is usable only while exactly one pinned access dialog matches.
    /// This is native state only; the caller separately verifies the exposed URI.
    pub(super) fn access_update_route(
        &self,
        message: &Message,
        key: &Key,
        source: SocketAddr,
        now: u64,
    ) -> Option<AccessRoute> {
        let pbx = self.access_update_pbx?;
        if self.media_enabled
            || source != pbx
            || self.endpoint_for_peer(source) != flow::Endpoint::Udp(pbx)
            || key.method != "UPDATE"
            || !key.transport.eq_ignore_ascii_case("UDP")
            || key.sent_by.parse::<SocketAddr>().ok() != Some(pbx)
            || !bodyless(message)
        {
            return None;
        }
        let tag = message.transaction_fields().ok()?.to_tag?;
        let duplicate = self.transactions.iter().any(|tx| {
            tx.source_endpoint == flow::Endpoint::Udp(pbx)
                && tx.key == *key
                && tx.access_update.is_some()
                && same_except_uri(&tx.original, message)
                && now < tx.deadline
        });
        let confirmed = self.dialogs.iter().filter_map(|d| {
            if d.call_id != key.call_id
                || now >= d.expires
                || d.terminating()
                || d.media
                || !d.access_update_eligible
            {
                return None;
            }
            let (target, pbx_contact, destination, ws, last) = if d.caller_endpoint
                == flow::Endpoint::Udp(pbx)
                && key.from_tag.as_deref() == Some(d.caller_tag.as_str())
                && tag == d.callee_tag
            {
                (
                    &d.callee_target,
                    &d.caller_target,
                    d.peer,
                    d.peer_endpoint,
                    d.caller_request_cseq,
                )
            } else if d.peer_endpoint == flow::Endpoint::Udp(pbx)
                && key.from_tag.as_deref() == Some(d.callee_tag.as_str())
                && tag == d.caller_tag
            {
                (
                    &d.caller_target,
                    &d.callee_target,
                    d.caller,
                    d.caller_endpoint,
                    d.callee_request_cseq,
                )
            } else {
                return None;
            };
            if !websocket(ws)
                || self.endpoint_for_peer(destination) != ws
                || (key.cseq <= last && !duplicate)
                || !unchanged_contact(message, pbx_contact)
            {
                return None;
            }
            Some(AccessRoute {
                target: target.clone(),
                response_contact: target.clone(),
                destination,
                generation: d.generation,
                initial: None,
            })
        });
        let early = self.transactions.iter().filter_map(|tx| {
            if tx.key.method != "INVITE"
                || tx.refresh.is_some()
                || tx.key.call_id != key.call_id
                || tx.timed_out
                || tx.cancel_pending
                || tx.cancel_sent
                || tx.reserved
                || tx.early_access_ambiguous
                || now >= tx.deadline
                || !tx
                    .last_status
                    .is_some_and(|status| (101..200).contains(&status))
                || tx.forwarded.is_none()
                || self.forks.iter().any(|group| group.contains(tx.id))
            {
                return None;
            }
            let response =
                Message::parse_datagram(tx.cached.as_ref()?, &ParseLimits::default()).ok()?;
            let fields = response.transaction_fields().ok()?;
            let provisional_tag = fields.to_tag?;
            if tx.early_access_tag.as_deref() != Some(provisional_tag) {
                return None;
            }
            let caller_tag = tx.key.from_tag.as_deref()?;
            let (target, pbx_contact, destination, ws) = if tx.source_endpoint
                == flow::Endpoint::Udp(pbx)
                && key.from_tag.as_deref() == Some(caller_tag)
                && tag == provisional_tag
            {
                (
                    contact_target(&response)?,
                    contact_target(&tx.original)?,
                    tx.destination?,
                    tx.destination_endpoint?,
                )
            } else if tx.destination_endpoint == Some(flow::Endpoint::Udp(pbx))
                && key.from_tag.as_deref() == Some(provisional_tag)
                && tag == caller_tag
            {
                (
                    contact_target(&tx.original)?,
                    contact_target(&response)?,
                    tx.source,
                    tx.source_endpoint,
                )
            } else {
                return None;
            };
            let last = if tx.source_endpoint == flow::Endpoint::Udp(pbx) {
                tx.key.cseq.max(tx.early_access_update_cseq)
            } else {
                tx.early_access_update_cseq
            };
            if !websocket(ws)
                || self.endpoint_for_peer(destination) != ws
                || (key.cseq <= last && !duplicate)
                || !unchanged_contact(message, &pbx_contact)
            {
                return None;
            }
            Some(AccessRoute {
                response_contact: target.clone(),
                target,
                destination,
                generation: tx.generation,
                initial: Some(tx.id),
            })
        });
        let mut matches = confirmed.chain(early);
        let route = matches.next()?;
        if matches.next().is_some() {
            return None;
        }
        Some(route)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::flow::{Endpoint, FlowId, ReliableTransport};
    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }
    fn ws() -> Endpoint {
        Endpoint::Reliable {
            peer: addr("127.0.0.1:5061"),
            transport: ReliableTransport::Ws,
            id: FlowId::new(1).unwrap(),
        }
    }
    fn pbx() -> SocketAddr {
        addr("127.0.0.1:5070")
    }
    const WS_CONTACT: &str = "sip:alice@client.invalid;transport=ws";
    const PBX_CONTACT: &str = "sip:service@127.0.0.1:5070";
    fn parse(raw: &str) -> Message {
        Message::parse_datagram(raw.as_bytes(), &ParseLimits::default()).unwrap()
    }
    fn sent(action: &Action) -> Message {
        let Action::Send { bytes, .. } = action else {
            panic!("expected send")
        };
        Message::parse_datagram(bytes, &ParseLimits::default()).unwrap()
    }
    fn invite() -> Message {
        parse(
            "INVITE sip:100@lab.invalid SIP/2.0\r\nVia: SIP/2.0/WS client.invalid;branch=z9hG4bK-invite\r\nFrom: <sip:alice@lab.invalid>;tag=caller\r\nTo: <sip:100@lab.invalid>\r\nCall-ID: access-update-test\r\nCSeq: 1 INVITE\r\nMax-Forwards: 70\r\nContact: <sip:alice@client.invalid;transport=ws>\r\nContent-Length: 0\r\n\r\n",
        )
    }
    fn answer(request: &Message, status: u16, contact: Option<&str>) -> Message {
        let raw = String::from_utf8(request.local_response(status, "Test").unwrap()).unwrap();
        let raw = match contact {
            Some(contact) => raw.replace(
                "Content-Length:",
                &format!("Contact: <{contact}>\r\nContent-Length:"),
            ),
            None => raw,
        };
        parse(&raw)
    }
    fn setup(opt_in: bool, media: bool) -> (Engine, Message, String) {
        let mut engine = Engine::new(Config {
            advertised: addr("127.0.0.1:5060"),
            trusted_ingress: ws().peer(),
            upstream: pbx(),
            alternate: None,
            domain: "lab.invalid".into(),
            target_domain: "pbx.invalid".into(),
            max_transactions: 32,
        });
        if opt_in {
            assert!(engine.enable_access_bodyless_update(pbx()));
        }
        if media {
            assert!(engine.enable_media());
        }
        assert!(engine.bind_reliable_endpoint(ws()));
        let initial = engine.receive_endpoint(invite(), ws(), 0);
        let (id, revision) = initial
            .actions
            .iter()
            .find_map(|action| {
                if let Action::Route { id, revision, .. } = action {
                    Some((*id, *revision))
                } else {
                    None
                }
            })
            .unwrap();
        let routed = engine.complete_route(
            id,
            revision,
            RouteDecision::Relay {
                uri: "sip:100@pbx.invalid".into(),
            },
            0,
        );
        let forwarded = sent(
            routed
                .iter()
                .find(|action| matches!(action, Action::Send { peer, .. } if *peer == pbx()))
                .unwrap(),
        );
        let provisional = answer(&forwarded, 180, Some(PBX_CONTACT));
        let tag = provisional
            .transaction_fields()
            .unwrap()
            .to_tag
            .unwrap()
            .to_owned();
        assert_eq!(engine.receive(provisional, pbx(), 1).actions.len(), 1);
        (engine, forwarded, tag)
    }
    fn update(
        tag: &str,
        branch: &str,
        contact: &str,
        uri: &str,
        via: &str,
        cseq: u32,
        body: &str,
    ) -> Message {
        parse(&format!(
            "UPDATE {uri} SIP/2.0\r\nVia: SIP/2.0/UDP {via};branch=z9hG4bK-{branch}\r\nFrom: <sip:100@lab.invalid>;tag={tag}\r\nTo: <sip:alice@lab.invalid>;tag=caller\r\nCall-ID: access-update-test\r\nCSeq: {cseq} UPDATE\r\nMax-Forwards: 70\r\nRoute: <sip:127.0.0.1:5060;lr>\r\n{contact}Content-Length: {}\r\n\r\n{body}",
            body.len()
        ))
    }
    fn ack_or_bye(method: &str, tag: &str, branch: &str, cseq: u32) -> Message {
        parse(&format!(
            "{method} {PBX_CONTACT} SIP/2.0\r\nVia: SIP/2.0/WS client.invalid;branch=z9hG4bK-{branch}\r\nFrom: <sip:alice@lab.invalid>;tag=caller\r\nTo: <sip:100@lab.invalid>;tag={tag}\r\nCall-ID: access-update-test\r\nCSeq: {cseq} {method}\r\nMax-Forwards: 70\r\nRoute: <sip:127.0.0.1:5060;lr>\r\nContent-Length: 0\r\n\r\n"
        ))
    }

    #[test]
    fn early_update_survives_final_response_ack_and_duplicate_without_new_branch() {
        let (mut engine, invite, tag) = setup(true, false);
        let exposed = "sip:alice@127.0.0.1:5060";
        let contact = format!("Contact: <{PBX_CONTACT}>\r\n");
        let incoming = update(
            &tag,
            "update",
            &contact,
            exposed,
            "127.0.0.1:5070",
            31198,
            "",
        );
        assert_eq!(
            engine
                .resolve_exposed_dialog_target(&incoming, Endpoint::Udp(pbx()), exposed, 2)
                .as_deref(),
            Some(WS_CONTACT)
        );
        assert!(
            engine
                .resolve_exposed_dialog_target(
                    &incoming,
                    Endpoint::Udp(pbx()),
                    "sip:wrong@127.0.0.1:5060",
                    2
                )
                .is_none()
        );
        let normalized = update(
            &tag,
            "update",
            &contact,
            WS_CONTACT,
            "127.0.0.1:5070",
            31198,
            "",
        );
        assert!(engine.correlated_at(&normalized, Endpoint::Udp(pbx()), 2));
        let actions = engine.receive(normalized.clone(), pbx(), 2).actions;
        assert_eq!(actions.len(), 1);
        let forwarded = sent(&actions[0]);
        assert!(
            matches!(forwarded.start_line(), StartLine::Request { method, uri } if method == "UPDATE" && uri == WS_CONTACT)
        );
        assert_eq!(forwarded.body(), b"");
        assert_eq!(
            forwarded.header_values("contact").next(),
            Some(format!("<{PBX_CONTACT}>").as_str())
        );
        assert!(
            engine
                .receive(normalized.clone(), pbx(), 3)
                .actions
                .is_empty()
        );
        let response = answer(&forwarded, 200, Some(WS_CONTACT));
        let to_pbx = engine.receive_endpoint(response.clone(), ws(), 4).actions;
        assert_eq!(to_pbx.len(), 1);
        assert!(matches!(&to_pbx[0], Action::Send { peer, .. } if *peer == pbx()));
        assert_eq!(
            engine
                .resolve_exposed_dialog_target(&incoming, Endpoint::Udp(pbx()), exposed, 4)
                .as_deref(),
            Some(WS_CONTACT)
        );
        let changed_alias_request = String::from_utf8(incoming.serialize())
            .unwrap()
            .replace("Content-Length:", "Supported: changed\r\nContent-Length:");
        assert!(
            engine
                .resolve_exposed_dialog_target(
                    &parse(&changed_alias_request),
                    Endpoint::Udp(pbx()),
                    exposed,
                    4
                )
                .is_none()
        );
        let changed_branch = update(
            &tag,
            "different-branch",
            &contact,
            exposed,
            "127.0.0.1:5070",
            31198,
            "",
        );
        assert!(
            engine
                .resolve_exposed_dialog_target(&changed_branch, Endpoint::Udp(pbx()), exposed, 4)
                .is_none()
        );
        assert_eq!(
            sent(&to_pbx[0]).transaction_fields().unwrap().cseq_number,
            31198
        );
        assert!(
            engine
                .receive_endpoint(response, ws(), 4)
                .actions
                .is_empty()
        );
        let final_response = answer(&invite, 200, Some(PBX_CONTACT));
        assert_eq!(
            final_response.transaction_fields().unwrap().to_tag,
            Some(tag.as_str())
        );
        assert_eq!(engine.receive(final_response, pbx(), 5).actions.len(), 1);
        assert_eq!(
            engine
                .resolve_exposed_dialog_target(&incoming, Endpoint::Udp(pbx()), exposed, 6)
                .as_deref(),
            Some(WS_CONTACT)
        );
        let before_ack = engine.receive(normalized.clone(), pbx(), 6).actions;
        assert_eq!(before_ack.len(), 1);
        assert_eq!(sent(&before_ack[0]), sent(&to_pbx[0]));
        let fresh_before_ack = update(
            &tag,
            "pre-ack",
            &contact,
            WS_CONTACT,
            "127.0.0.1:5070",
            31199,
            "",
        );
        let pre_ack_actions = engine.receive(fresh_before_ack.clone(), pbx(), 6).actions;
        assert_eq!(pre_ack_actions.len(), 1);
        assert_eq!(
            engine
                .receive_endpoint(answer(&sent(&pre_ack_actions[0]), 200, None), ws(), 6)
                .actions
                .len(),
            1
        );
        assert_eq!(
            engine
                .receive_endpoint(ack_or_bye("ACK", &tag, "ack", 1), ws(), 7)
                .actions
                .len(),
            1
        );
        let after_ack = engine.receive(normalized.clone(), pbx(), 8).actions;
        assert_eq!(after_ack.len(), 1);
        assert_eq!(sent(&after_ack[0]), sent(&to_pbx[0]));
        let same_sequence = update(
            &tag,
            "new-branch",
            &contact,
            WS_CONTACT,
            "127.0.0.1:5070",
            31199,
            "",
        );
        assert!(engine.receive(same_sequence, pbx(), 9).actions.is_empty());
        let bye = engine
            .receive_endpoint(ack_or_bye("BYE", &tag, "bye", 2), ws(), 10)
            .actions;
        assert_eq!(bye.len(), 1);
        assert_eq!(
            engine
                .receive(answer(&sent(&bye[0]), 200, None), pbx(), 11)
                .actions
                .len(),
            1
        );
        // The already-completed server transaction may replay its cached final
        // response during retention, but must never create another WS branch.
        let duplicate_after_teardown = engine.receive(normalized.clone(), pbx(), 12).actions;
        assert_eq!(duplicate_after_teardown.len(), 1);
        assert!(
            matches!(&duplicate_after_teardown[0], Action::Send { peer, .. } if *peer == pbx())
        );
        assert_eq!(sent(&duplicate_after_teardown[0]), sent(&to_pbx[0]));
        let after_teardown = update(
            &tag,
            "later",
            &contact,
            WS_CONTACT,
            "127.0.0.1:5070",
            31200,
            "",
        );
        assert!(engine.receive(after_teardown, pbx(), 12).actions.is_empty());
    }

    #[test]
    fn hostile_or_unadmitted_update_does_not_forward_or_refresh_targets() {
        let (mut engine, _, tag) = setup(true, false);
        let good = format!("Contact: <{PBX_CONTACT}>\r\n");
        for invalid in [
            update(
                &tag,
                "wrong-via",
                &good,
                WS_CONTACT,
                "127.0.0.1:5080",
                10,
                "",
            ),
            update(
                "wrong-tag",
                "wrong-tag",
                &good,
                WS_CONTACT,
                "127.0.0.1:5070",
                10,
                "",
            ),
            update(
                &tag,
                "wrong-contact",
                "Contact: <sip:evil@127.0.0.1:5070>\r\n",
                WS_CONTACT,
                "127.0.0.1:5070",
                10,
                "",
            ),
            update(
                &tag,
                "wrong-target",
                &good,
                "sip:other@client.invalid",
                "127.0.0.1:5070",
                10,
                "",
            ),
            update(&tag, "body", &good, WS_CONTACT, "127.0.0.1:5070", 10, "sdp"),
            update(
                &tag,
                "duplicate-contact",
                &format!("{good}{good}"),
                WS_CONTACT,
                "127.0.0.1:5070",
                10,
                "",
            ),
        ] {
            assert!(engine.receive(invalid, pbx(), 2).actions.is_empty());
        }
        let valid = update(&tag, "valid", &good, WS_CONTACT, "127.0.0.1:5070", 10, "");
        let browser_update = String::from_utf8(valid.serialize())
            .unwrap()
            .replace("SIP/2.0/UDP 127.0.0.1:5070", "SIP/2.0/WS client.invalid");
        assert!(
            engine
                .receive_endpoint(parse(&browser_update), ws(), 2)
                .actions
                .is_empty()
        );
        let advertised_sdp = String::from_utf8(valid.serialize()).unwrap().replace(
            "Content-Length:",
            "Content-Type: application/sdp\r\nContent-Length:",
        );
        assert!(
            engine
                .receive(parse(&advertised_sdp), pbx(), 2)
                .actions
                .is_empty()
        );
        assert!(
            engine
                .receive(valid.clone(), addr("127.0.0.1:5080"), 2)
                .actions
                .is_empty()
        );
        let forwarded = sent(&engine.receive(valid.clone(), pbx(), 2).actions[0]);
        let raw = String::from_utf8(valid.serialize())
            .unwrap()
            .replace("Content-Length:", "Supported: changed\r\nContent-Length:");
        assert!(engine.receive(parse(&raw), pbx(), 3).actions.is_empty());
        let bad_contact = answer(
            &forwarded,
            200,
            Some("sip:other@client.invalid;transport=ws"),
        );
        assert!(
            engine
                .receive_endpoint(bad_contact, ws(), 3)
                .actions
                .is_empty()
        );
        let bad_tag = String::from_utf8(answer(&forwarded, 200, None).serialize())
            .unwrap()
            .replace("tag=caller", "tag=other");
        assert!(
            engine
                .receive_endpoint(parse(&bad_tag), ws(), 3)
                .actions
                .is_empty()
        );
        let body_response = String::from_utf8(answer(&forwarded, 200, None).serialize())
            .unwrap()
            .replace("Content-Length: 0\r\n\r\n", "Content-Length: 3\r\n\r\nsdp");
        assert!(
            engine
                .receive_endpoint(parse(&body_response), ws(), 3)
                .actions
                .is_empty()
        );
        let good_response = answer(&forwarded, 200, Some(WS_CONTACT));
        assert_eq!(
            engine
                .receive_endpoint(good_response, ws(), 4)
                .actions
                .len(),
            1
        );
        let (mut disabled, _, tag) = setup(false, false);
        disabled.enable_dialog_transfer();
        assert!(
            disabled
                .receive(
                    update(
                        &tag,
                        "disabled",
                        &good,
                        WS_CONTACT,
                        "127.0.0.1:5070",
                        10,
                        ""
                    ),
                    pbx(),
                    2
                )
                .actions
                .is_empty()
        );
    }

    #[test]
    fn changing_early_tag_rejects_update_even_after_final_confirmation() {
        let (mut engine, invite, tag) = setup(true, false);
        let first = answer(&invite, 180, Some(PBX_CONTACT));
        let alternate = String::from_utf8(first.serialize())
            .unwrap()
            .replace(&format!("tag={tag}"), "tag=second");
        assert_eq!(engine.receive(parse(&alternate), pbx(), 2).actions.len(), 1);
        let contact = format!("Contact: <{PBX_CONTACT}>\r\n");
        assert!(
            engine
                .receive(
                    update(
                        "second",
                        "forked",
                        &contact,
                        WS_CONTACT,
                        "127.0.0.1:5070",
                        5,
                        ""
                    ),
                    pbx(),
                    3
                )
                .actions
                .is_empty()
        );
        assert_eq!(
            engine
                .receive(answer(&invite, 200, Some(PBX_CONTACT)), pbx(), 4)
                .actions
                .len(),
            1
        );
        assert!(
            engine
                .receive(
                    update(
                        &tag,
                        "after-fork",
                        &contact,
                        WS_CONTACT,
                        "127.0.0.1:5070",
                        5,
                        ""
                    ),
                    pbx(),
                    5
                )
                .actions
                .is_empty()
        );
    }

    #[test]
    fn early_update_can_finish_after_invite_200_before_ack() {
        let (mut engine, invite, tag) = setup(true, false);
        let contact = format!("Contact: <{PBX_CONTACT}>\r\n");
        let request = update(
            &tag,
            "pending",
            &contact,
            WS_CONTACT,
            "127.0.0.1:5070",
            31198,
            "",
        );
        let forwarded = sent(&engine.receive(request.clone(), pbx(), 2).actions[0]);
        assert_eq!(
            engine
                .receive(answer(&invite, 200, Some(PBX_CONTACT)), pbx(), 3)
                .actions
                .len(),
            1
        );
        let response = engine
            .receive_endpoint(answer(&forwarded, 200, None), ws(), 4)
            .actions;
        assert_eq!(response.len(), 1);
        assert_eq!(engine.receive(request, pbx(), 5).actions.len(), 1);
        assert_eq!(
            engine
                .receive_endpoint(ack_or_bye("ACK", &tag, "ack-late", 1), ws(), 6)
                .actions
                .len(),
            1
        );
    }

    #[test]
    fn pbx_originated_initial_leg_checks_initial_cseq_and_promotes_early_update() {
        let mut engine = Engine::new(Config {
            advertised: addr("127.0.0.1:5060"),
            trusted_ingress: pbx(),
            upstream: ws().peer(),
            alternate: None,
            domain: "lab.invalid".into(),
            target_domain: "pbx.invalid".into(),
            max_transactions: 32,
        });
        assert!(engine.enable_access_bodyless_update(pbx()));
        assert!(engine.bind_reliable_endpoint(ws()));
        let initial = parse(
            "INVITE sip:100@lab.invalid SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:5070;branch=z9hG4bK-pbx\r\nFrom: <sip:caller@lab.invalid>;tag=caller\r\nTo: <sip:100@lab.invalid>\r\nCall-ID: reverse-update\r\nCSeq: 100 INVITE\r\nMax-Forwards: 70\r\nContact: <sip:service@127.0.0.1:5070>\r\nContent-Length: 0\r\n\r\n",
        );
        let ingress = engine.receive(initial, pbx(), 0);
        let (id, revision) = ingress
            .actions
            .iter()
            .find_map(|action| {
                if let Action::Route { id, revision, .. } = action {
                    Some((*id, *revision))
                } else {
                    None
                }
            })
            .unwrap();
        let actions = engine.complete_route(
            id,
            revision,
            RouteDecision::Relay {
                uri: "sip:100@pbx.invalid".into(),
            },
            0,
        );
        let forwarded = sent(
            actions
                .iter()
                .find(|action| matches!(action, Action::Send { peer, .. } if *peer == ws().peer()))
                .unwrap(),
        );
        let provisional = answer(&forwarded, 180, Some(WS_CONTACT));
        let tag = provisional
            .transaction_fields()
            .unwrap()
            .to_tag
            .unwrap()
            .to_owned();
        assert_eq!(
            engine.receive_endpoint(provisional, ws(), 1).actions.len(),
            1
        );
        let make_update = |sequence: u32, branch: &str| {
            parse(&format!(
                "UPDATE {WS_CONTACT} SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:5070;branch=z9hG4bK-{branch}\r\nFrom: <sip:caller@lab.invalid>;tag=caller\r\nTo: <sip:100@lab.invalid>;tag={tag}\r\nCall-ID: reverse-update\r\nCSeq: {sequence} UPDATE\r\nMax-Forwards: 70\r\nRoute: <sip:127.0.0.1:5060;lr>\r\nContact: <{PBX_CONTACT}>\r\nContent-Length: 0\r\n\r\n"
            ))
        };
        assert!(
            engine
                .receive(make_update(100, "stale"), pbx(), 2)
                .actions
                .is_empty()
        );
        let request = make_update(101, "good");
        let sent_update = sent(&engine.receive(request.clone(), pbx(), 2).actions[0]);
        assert_eq!(
            engine
                .receive_endpoint(answer(&sent_update, 200, None), ws(), 3)
                .actions
                .len(),
            1
        );
        assert_eq!(
            engine
                .receive_endpoint(answer(&forwarded, 200, Some(WS_CONTACT)), ws(), 4)
                .actions
                .len(),
            1
        );
        assert_eq!(engine.receive(request, pbx(), 5).actions.len(), 1);
        assert!(
            engine
                .receive(make_update(101, "new-branch"), pbx(), 5)
                .actions
                .is_empty()
        );
        assert_eq!(
            engine
                .receive(make_update(102, "new"), pbx(), 6)
                .actions
                .len(),
            1
        );
    }

    #[test]
    fn media_enabled_and_expired_early_states_remain_fail_closed() {
        let (engine, _, tag) = setup(true, false);
        let contact = format!("Contact: <{PBX_CONTACT}>\r\n");
        let request = update(
            &tag,
            "expired",
            &contact,
            WS_CONTACT,
            "127.0.0.1:5070",
            10,
            "",
        );
        assert!(
            engine
                .pinned_dialog_target(&request, Endpoint::Udp(pbx()), 181_001)
                .is_none()
        );
        let mut media = Engine::new(Config {
            advertised: addr("127.0.0.1:5060"),
            trusted_ingress: ws().peer(),
            upstream: pbx(),
            alternate: None,
            domain: "lab.invalid".into(),
            target_domain: "pbx.invalid".into(),
            max_transactions: 32,
        });
        assert!(media.enable_access_bodyless_update(pbx()));
        assert!(media.enable_media());
        assert!(media.bind_reliable_endpoint(ws()));
        assert!(media.receive(request, pbx(), 2).actions.is_empty());
    }

    #[test]
    fn a_second_success_tag_fences_update_for_both_confirmed_branches() {
        let (mut engine, invite, first_tag) = setup(true, false);
        let first = answer(&invite, 200, Some(PBX_CONTACT));
        assert_eq!(engine.receive(first.clone(), pbx(), 2).actions.len(), 1);
        let second = String::from_utf8(first.serialize())
            .unwrap()
            .replace(&format!("tag={first_tag}"), "tag=second-success");
        assert_eq!(engine.receive(parse(&second), pbx(), 3).actions.len(), 1);
        let contact = format!("Contact: <{PBX_CONTACT}>\r\n");
        assert!(
            engine
                .receive(
                    update(
                        &first_tag,
                        "branch-one",
                        &contact,
                        WS_CONTACT,
                        "127.0.0.1:5070",
                        9,
                        ""
                    ),
                    pbx(),
                    4
                )
                .actions
                .is_empty()
        );
        assert!(
            engine
                .receive(
                    update(
                        "second-success",
                        "branch-two",
                        &contact,
                        WS_CONTACT,
                        "127.0.0.1:5070",
                        9,
                        ""
                    ),
                    pbx(),
                    4
                )
                .actions
                .is_empty()
        );
    }

    #[test]
    fn confirmed_dialog_keeps_sequence_after_update_transaction_expires() {
        let (mut engine, invite, tag) = setup(true, false);
        assert_eq!(
            engine
                .receive(answer(&invite, 200, Some(PBX_CONTACT)), pbx(), 2)
                .actions
                .len(),
            1
        );
        let contact = format!("Contact: <{PBX_CONTACT}>\r\n");
        let request = update(
            &tag,
            "first-update",
            &contact,
            WS_CONTACT,
            "127.0.0.1:5070",
            20,
            "",
        );
        let forwarded = sent(&engine.receive(request, pbx(), 3).actions[0]);
        assert_eq!(
            engine
                .receive_endpoint(answer(&forwarded, 200, None), ws(), 4)
                .actions
                .len(),
            1
        );
        let _ = engine.tick(33_000);
        let stale = update(
            &tag,
            "new-transaction",
            &contact,
            WS_CONTACT,
            "127.0.0.1:5070",
            20,
            "",
        );
        assert!(engine.receive(stale, pbx(), 33_000).actions.is_empty());
        let fresh = update(
            &tag,
            "next-transaction",
            &contact,
            WS_CONTACT,
            "127.0.0.1:5070",
            21,
            "",
        );
        assert_eq!(engine.receive(fresh, pbx(), 33_000).actions.len(), 1);
    }

    #[test]
    fn cancelled_early_invite_cannot_forward_a_late_update_response() {
        let (mut engine, _, tag) = setup(true, false);
        let contact = format!("Contact: <{PBX_CONTACT}>\r\n");
        let request = update(
            &tag,
            "pending-cancel",
            &contact,
            WS_CONTACT,
            "127.0.0.1:5070",
            15,
            "",
        );
        let forwarded = sent(&engine.receive(request.clone(), pbx(), 2).actions[0]);
        let cancel = invite().derive_cancel().unwrap();
        assert!(!engine.receive_endpoint(cancel, ws(), 3).actions.is_empty());
        assert!(
            engine
                .receive_endpoint(answer(&forwarded, 200, None), ws(), 4)
                .actions
                .is_empty()
        );
        assert!(engine.receive(request, pbx(), 4).actions.is_empty());
    }
}
