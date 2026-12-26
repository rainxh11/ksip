use ksip_sip::{Message, ParseLimits, StartLine};
use ksip_transaction::flow::Endpoint;
use ksip_transaction::{Action, Config, Engine, MediaPhase, RouteDecision, TransactionId};
use std::net::SocketAddr;

const CALLER: &str = "127.0.0.1:5061";
const CALLEE: &str = "127.0.0.1:5070";
const CALLER_TARGET: &str = "sip:a@client.invalid";
const CALLEE_TARGET: &str = "sip:100@asterisk-a.invalid";
const SDP: &[u8] = b"v=0\r\no=- 1 1 IN IP4 192.0.2.1\r\ns=KSIP\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\nm=audio 12000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=sendrecv\r\n";

fn addr(value: &str) -> SocketAddr {
    value.parse().unwrap()
}

fn parse(value: &str) -> Message {
    Message::parse_datagram(value.as_bytes(), &ParseLimits::default()).unwrap()
}

fn request(method: &str, tag: Option<&str>, cseq: u32, branch: &str, reverse: bool) -> Message {
    let (uri, from, to, contact, via) = if reverse {
        (
            CALLER_TARGET,
            format!("<sip:100@sip.lab.invalid>;tag={}", tag.unwrap()),
            "<sip:a@client.invalid>;tag=caller".to_owned(),
            CALLEE_TARGET,
            "asterisk-a.invalid:5070",
        )
    } else {
        (
            if tag.is_some() {
                CALLEE_TARGET
            } else {
                "sip:100@sip.lab.invalid"
            },
            "<sip:a@client.invalid>;tag=caller".to_owned(),
            format!(
                "<sip:100@sip.lab.invalid>{}",
                tag.map(|tag| format!(";tag={tag}")).unwrap_or_default()
            ),
            CALLER_TARGET,
            "client.invalid:5061",
        )
    };
    let route = if tag.is_some() {
        "Route: <sip:127.0.0.1:5060;lr>\r\n"
    } else {
        ""
    };
    let contact = if method == "INVITE" {
        format!("Contact: <{contact}>\r\n")
    } else {
        String::new()
    };
    parse(&format!(
        "{method} {uri} SIP/2.0\r\nVia: SIP/2.0/UDP {via};branch={branch}\r\nFrom: {from}\r\nTo: {to}\r\nCall-ID: ack-scope\r\nCSeq: {cseq} {method}\r\n{route}Max-Forwards: 70\r\n{contact}Content-Length: 0\r\n\r\n"
    ))
}

fn with_sdp(message: Message) -> Message {
    let wire = String::from_utf8(message.serialize()).unwrap().replace(
        "Content-Length: 0\r\n\r\n",
        &format!(
            "Content-Type: application/sdp\r\nContent-Length: {}\r\n\r\n",
            SDP.len()
        ),
    );
    let mut bytes = wire.into_bytes();
    bytes.extend_from_slice(SDP);
    Message::parse_datagram(&bytes, &ParseLimits::default()).unwrap()
}

fn response(request: &Message, status: u16, contact: Option<&str>) -> Message {
    let wire = String::from_utf8(request.local_response(status, "Test Response").unwrap()).unwrap();
    parse(&match contact {
        Some(contact) => wire.replace(
            "Content-Length:",
            &format!("Contact: <{contact}>\r\nContent-Length:"),
        ),
        None => wire,
    })
}

fn sent(actions: &[Action], peer: &str, method: &str) -> Message {
    let messages: Vec<_> = actions.iter().filter_map(|action| match action {
        Action::Send { peer: target, bytes } if *target == addr(peer) => {
            let message = Message::parse_datagram(bytes, &ParseLimits::default()).unwrap();
            matches!(message.start_line(), StartLine::Request { method: actual, .. } if actual == method).then_some(message)
        }
        _ => None,
    }).collect();
    assert_eq!(messages.len(), 1, "expected exactly one {method} to {peer}");
    messages.into_iter().next().unwrap()
}

fn establish(media: bool, cseq: u32) -> (Engine, String, TransactionId) {
    let mut engine = Engine::new(Config {
        advertised: addr("127.0.0.1:5060"),
        trusted_ingress: addr(CALLER),
        upstream: addr(CALLEE),
        alternate: None,
        domain: "sip.lab.invalid".into(),
        target_domain: "asterisk-a.invalid".into(),
        max_transactions: 8,
    });
    engine.set_active_generation(7);
    assert!(engine.enable_dialog_events(8));
    if media {
        assert!(engine.enable_media());
    }
    let invite = request("INVITE", None, cseq, "z9hG4bK-initial", false);
    let outcome = engine.receive(
        if media { with_sdp(invite) } else { invite },
        addr(CALLER),
        0,
    );
    let (id, revision) = outcome
        .actions
        .iter()
        .find_map(|action| match action {
            Action::Route { id, revision, .. } => Some((*id, *revision)),
            _ => None,
        })
        .unwrap();
    let mut actions = engine.complete_route(
        id,
        revision,
        RouteDecision::Relay {
            uri: CALLEE_TARGET.into(),
        },
        10,
    );
    if media {
        let [Action::Media(work)] = actions.as_slice() else {
            panic!("expected media offer")
        };
        let work = work.clone();
        actions = engine.complete_media(
            work.id,
            work.revision,
            work.generation,
            work.phase,
            Ok(SDP.to_vec()),
            11,
        );
    }
    let forwarded = sent(&actions, CALLEE, "INVITE");
    let ok = response(&forwarded, 200, Some(CALLEE_TARGET));
    let tag = ok.transaction_fields().unwrap().to_tag.unwrap().to_owned();
    let outcome = engine.receive(if media { with_sdp(ok) } else { ok }, addr(CALLEE), 20);
    if media {
        let [Action::Media(work)] = outcome.actions.as_slice() else {
            panic!("expected media answer")
        };
        assert_eq!(work.phase, MediaPhase::Answer);
        assert_eq!(
            engine
                .complete_media(
                    work.id,
                    work.revision,
                    work.generation,
                    work.phase,
                    Ok(SDP.to_vec()),
                    21
                )
                .len(),
            1
        );
    } else {
        assert_eq!(outcome.actions.len(), 1);
    }
    let events = engine.drain_dialog_events().unwrap();
    assert_eq!(events.events.len(), 1);
    assert!(!events.gap);
    (engine, tag, id)
}

fn assert_dropped_without_dialog_change(
    engine: &mut Engine,
    message: Message,
    peer: &str,
    now: u64,
) {
    let before = engine.dialog_event_snapshot().unwrap();
    let counts = engine.quiescence_snapshot();
    let outcome = engine.receive(message, addr(peer), now);
    assert!(outcome.handled, "ACK must be consumed without a reply");
    assert!(
        outcome.actions.is_empty(),
        "uncorrelated ACK emitted {} actions",
        outcome.actions.len()
    );
    let after = engine.dialog_event_snapshot().unwrap();
    assert_eq!(after.active, before.active);
    assert_eq!(after.revision, before.revision);
    assert_eq!(after.gap, before.gap);
    assert_eq!(
        engine.quiescence_snapshot().transactions,
        counts.transactions
    );
    assert_eq!(
        engine.quiescence_snapshot().pending_media,
        counts.pending_media
    );
    assert!(engine.drain_dialog_events().unwrap().events.is_empty());
}

fn with_uri(message: &Message, uri: &str) -> Message {
    let StartLine::Request { method, uri: old } = message.start_line() else {
        panic!("expected request")
    };
    parse(&String::from_utf8(message.serialize()).unwrap().replacen(
        &format!("{method} {old} SIP/2.0"),
        &format!("{method} {uri} SIP/2.0"),
        1,
    ))
}

fn assert_resolution(
    engine: &Engine,
    message: &Message,
    peer: &str,
    expected: Option<&str>,
    now: u64,
) {
    let endpoint = Endpoint::Udp(addr(peer));
    assert_eq!(
        engine
            .pinned_dialog_target(message, endpoint, now)
            .as_deref(),
        expected
    );
    let alias = "sip:opaque@proxy.lab.invalid";
    assert_eq!(
        engine
            .resolve_exposed_dialog_target(&with_uri(message, alias), endpoint, alias, now)
            .as_deref(),
        expected
    );
}

fn assert_ack(engine: &mut Engine, tag: &str, cseq: u32, reverse: bool, now: u64) {
    let source = if reverse { CALLEE } else { CALLER };
    let target = if reverse { CALLER } else { CALLEE };
    let ack = request("ACK", Some(tag), cseq, "z9hG4bK-valid-ack", reverse);
    for at in [now, now + 1] {
        assert_resolution(
            engine,
            &ack,
            source,
            Some(if reverse {
                CALLER_TARGET
            } else {
                CALLEE_TARGET
            }),
            at,
        );
        let outcome = engine.receive(ack.clone(), addr(source), at);
        assert_eq!(outcome.actions.len(), 1);
        let forwarded = sent(&outcome.actions, target, "ACK");
        assert_eq!(forwarded.transaction_fields().unwrap().cseq_number, cseq);
    }
}

fn assert_bye(engine: &mut Engine, tag: &str, cseq: u32, now: u64) {
    let bye = request("BYE", Some(tag), cseq, "z9hG4bK-bye", false);
    let outcome = engine.receive(bye, addr(CALLER), now);
    let forwarded = sent(&outcome.actions, CALLEE, "BYE");
    engine.receive(response(&forwarded, 200, None), addr(CALLEE), now + 1);
    assert_eq!(engine.quiescence_snapshot().dialogs, 0);
    assert!(engine.dialog_event_snapshot().unwrap().active.is_empty());
}

#[test]
fn arbitrary_caller_ack_cseq_is_silently_dropped_and_cannot_change_live_call() {
    let (mut engine, tag, _) = establish(false, 1);
    for (offset, cseq) in [0, 2, 999].into_iter().enumerate() {
        let ack = request("ACK", Some(&tag), cseq, "z9hG4bK-wrong-cseq", false);
        assert_resolution(&engine, &ack, CALLER, None, 100 + offset as u64);
        assert_dropped_without_dialog_change(&mut engine, ack, CALLER, 100 + offset as u64);
    }
    assert_ack(&mut engine, &tag, 1, false, 110);
    assert_bye(&mut engine, &tag, 2, 120);
}

#[test]
fn reverse_ack_requires_an_accepted_invite_from_that_side() {
    let (mut engine, tag, _) = establish(false, 1);
    for (offset, cseq) in [0, 1, 999].into_iter().enumerate() {
        let ack = request("ACK", Some(&tag), cseq, "z9hG4bK-unaccepted-reverse", true);
        assert_resolution(&engine, &ack, CALLEE, None, 100 + offset as u64);
        assert_dropped_without_dialog_change(&mut engine, ack, CALLEE, 100 + offset as u64);
    }
    assert_bye(&mut engine, &tag, 2, 110);
}

#[test]
fn accepted_initial_cseq_zero_ack_retransmissions_survive_transaction_expiry() {
    let (mut engine, tag, id) = establish(false, 0);
    assert_ack(&mut engine, &tag, 0, false, 100);
    assert!(engine.tick(40_000).is_empty());
    assert!(engine.transaction_generation(id).is_none());
    assert_eq!(engine.quiescence_snapshot().transactions, 0);
    assert_ack(&mut engine, &tag, 0, false, 40_001);
    assert_bye(&mut engine, &tag, 1, 40_010);
}

#[test]
fn ack_after_local_media_488_never_reaches_peer_or_changes_established_media() {
    let (mut engine, tag, _) = establish(true, 1);
    let refresh = request("INVITE", Some(&tag), 2, "z9hG4bK-media-rejected", false);
    let outcome = engine.receive(refresh, addr(CALLER), 100);
    let [Action::Send { peer, bytes }] = outcome.actions.as_slice() else {
        panic!("expected local 488 only")
    };
    assert_eq!(*peer, addr(CALLER));
    let rejected = Message::parse_datagram(bytes, &ParseLimits::default()).unwrap();
    assert!(matches!(
        rejected.start_line(),
        StartLine::Response { status: 488, .. }
    ));
    let ack = request("ACK", Some(&tag), 2, "z9hG4bK-media-rejected", false);
    assert_resolution(&engine, &ack, CALLER, None, 101);
    assert_dropped_without_dialog_change(&mut engine, ack, CALLER, 101);
    assert_ack(&mut engine, &tag, 1, false, 102);
    assert_bye(&mut engine, &tag, 2, 110);
}

fn rejected_refresh_ack_after_expiry(cancel: bool) {
    let (mut engine, tag, _) = establish(false, 1);
    let refresh = request("INVITE", Some(&tag), 2, "z9hG4bK-failed-refresh", false);
    let outcome = engine.receive(refresh.clone(), addr(CALLER), 100);
    let forwarded = sent(&outcome.actions, CALLEE, "INVITE");
    let status = if cancel {
        engine.receive(response(&forwarded, 180, None), addr(CALLEE), 101);
        let cancelled = engine.receive(refresh.derive_cancel().unwrap(), addr(CALLER), 102);
        let cancel = sent(&cancelled.actions, CALLEE, "CANCEL");
        engine.receive(response(&cancel, 200, None), addr(CALLEE), 103);
        487
    } else {
        486
    };
    let failed = engine.receive(response(&forwarded, status, None), addr(CALLEE), 104);
    sent(&failed.actions, CALLEE, "ACK");
    let ack = request("ACK", Some(&tag), 2, "z9hG4bK-failed-refresh", false);
    assert_resolution(&engine, &ack, CALLER, Some(CALLEE_TARGET), 105);
    let wrong_branch = request("ACK", Some(&tag), 2, "z9hG4bK-wrong-failure-ack", false);
    assert_resolution(&engine, &wrong_branch, CALLER, None, 105);
    assert_dropped_without_dialog_change(&mut engine, wrong_branch, CALLER, 105);
    assert_dropped_without_dialog_change(&mut engine, ack.clone(), CALLER, 105);
    assert!(engine.tick(40_000).is_empty());
    assert_eq!(engine.quiescence_snapshot().transactions, 0);
    assert_resolution(&engine, &ack, CALLER, None, 40_001);
    assert_dropped_without_dialog_change(&mut engine, ack, CALLER, 40_001);
    assert_ack(&mut engine, &tag, 1, false, 40_002);
    assert_bye(&mut engine, &tag, 3, 40_010);
}

#[test]
fn failed_refresh_ack_is_dropped_after_its_transaction_expires() {
    rejected_refresh_ack_after_expiry(false);
}

#[test]
fn cancelled_refresh_ack_is_dropped_after_its_transaction_expires() {
    rejected_refresh_ack_after_expiry(true);
}

#[test]
fn pending_refresh_does_not_authorize_ack_and_keeps_previous_success_valid() {
    let (mut engine, tag, _) = establish(false, 1);
    let refresh = request("INVITE", Some(&tag), 2, "z9hG4bK-pending-refresh", false);
    let outcome = engine.receive(refresh, addr(CALLER), 100);
    sent(&outcome.actions, CALLEE, "INVITE");
    let ack = request("ACK", Some(&tag), 2, "z9hG4bK-premature-ack", false);
    assert_resolution(&engine, &ack, CALLER, None, 101);
    assert_dropped_without_dialog_change(&mut engine, ack, CALLER, 101);
    assert_ack(&mut engine, &tag, 1, false, 102);
    assert_bye(&mut engine, &tag, 3, 110);
}

#[test]
fn accepted_refresh_acks_retransmit_in_both_directions_after_transactions_drain() {
    let (mut engine, tag, _) = establish(false, 1);
    for (reverse, cseq, now) in [(false, 2, 100), (true, 1, 110)] {
        let source = if reverse { CALLEE } else { CALLER };
        let target = if reverse { CALLER } else { CALLEE };
        let contact = if reverse {
            CALLER_TARGET
        } else {
            CALLEE_TARGET
        };
        let refresh = request(
            "INVITE",
            Some(&tag),
            cseq,
            if reverse {
                "z9hG4bK-reverse-refresh"
            } else {
                "z9hG4bK-forward-refresh"
            },
            reverse,
        );
        let outcome = engine.receive(refresh, addr(source), now);
        let forwarded = sent(&outcome.actions, target, "INVITE");
        let outcome = engine.receive(
            response(&forwarded, 200, Some(contact)),
            addr(target),
            now + 1,
        );
        assert_eq!(outcome.actions.len(), 1);
        assert_ack(&mut engine, &tag, cseq, reverse, now + 2);
    }
    assert!(engine.tick(40_000).is_empty());
    assert_eq!(engine.quiescence_snapshot().transactions, 0);
    assert_ack(&mut engine, &tag, 2, false, 40_001);
    assert_ack(&mut engine, &tag, 1, true, 40_003);
    assert_bye(&mut engine, &tag, 3, 40_010);
}

#[test]
fn valid_late_refresh_success_authorizes_ack_after_native_timeout_and_drain() {
    let (mut engine, tag, _) = establish(false, 1);
    let refresh = request("INVITE", Some(&tag), 2, "z9hG4bK-timeout-refresh", false);
    let outcome = engine.receive(refresh, addr(CALLER), 100);
    let forwarded = sent(&outcome.actions, CALLEE, "INVITE");
    let timeout = engine.tick(32_101);
    assert!(timeout.iter().any(|action| {
        match action {
            Action::Send { peer, bytes } if *peer == addr(CALLER) => matches!(
                Message::parse_datagram(bytes, &ParseLimits::default())
                    .unwrap()
                    .start_line(),
                StartLine::Response { status: 408, .. }
            ),
            _ => false,
        }
    }));
    let outcome = engine.receive(
        response(&forwarded, 200, Some(CALLEE_TARGET)),
        addr(CALLEE),
        32_102,
    );
    assert_eq!(outcome.actions.len(), 1);
    assert_ack(&mut engine, &tag, 2, false, 32_103);
    assert!(engine.tick(70_000).is_empty());
    assert_eq!(engine.quiescence_snapshot().transactions, 0);
    assert_ack(&mut engine, &tag, 2, false, 70_001);
    assert_bye(&mut engine, &tag, 3, 70_010);
}

#[test]
fn older_late_refresh_success_cannot_roll_back_newer_target_or_ack_authority() {
    let (mut engine, tag, _) = establish(false, 1);
    let older = request("INVITE", Some(&tag), 2, "z9hG4bK-older-refresh", false);
    let outcome = engine.receive(older, addr(CALLER), 100);
    let older_forwarded = sent(&outcome.actions, CALLEE, "INVITE");
    engine.tick(32_101);
    let timeout_ack = request("ACK", Some(&tag), 2, "z9hG4bK-older-refresh", false);
    assert_resolution(&engine, &timeout_ack, CALLER, Some(CALLEE_TARGET), 32_102);
    assert_dropped_without_dialog_change(&mut engine, timeout_ack, CALLER, 32_102);

    let newer = request("INVITE", Some(&tag), 3, "z9hG4bK-newer-refresh", false);
    let outcome = engine.receive(newer, addr(CALLER), 32_103);
    let newer_forwarded = sent(&outcome.actions, CALLEE, "INVITE");
    let newest_target = "sip:newest@asterisk-a.invalid";
    assert_eq!(
        engine
            .receive(
                response(&newer_forwarded, 200, Some(newest_target)),
                addr(CALLEE),
                32_104
            )
            .actions
            .len(),
        1
    );
    let ack = with_uri(
        &request("ACK", Some(&tag), 3, "z9hG4bK-newest-ack", false),
        newest_target,
    );
    assert_resolution(&engine, &ack, CALLER, Some(newest_target), 32_105);

    let older_target = "sip:older@asterisk-a.invalid";
    let late = engine.receive(
        response(&older_forwarded, 200, Some(older_target)),
        addr(CALLEE),
        32_106,
    );
    assert_eq!(
        late.actions.len(),
        1,
        "late valid 2xx must still reach its UAC"
    );
    assert_resolution(&engine, &ack, CALLER, Some(newest_target), 32_107);
    let older_ack = with_uri(
        &request("ACK", Some(&tag), 2, "z9hG4bK-older-late-ack", false),
        older_target,
    );
    for now in [32_107, 32_108] {
        assert_resolution(&engine, &older_ack, CALLER, Some(older_target), now);
        let accepted = engine.receive(older_ack.clone(), addr(CALLER), now);
        let forwarded = sent(&accepted.actions, CALLEE, "ACK");
        assert!(
            matches!(forwarded.start_line(), StartLine::Request { uri, .. } if uri == older_target)
        );
    }
    let wrong_target_ack = with_uri(&older_ack, newest_target);
    assert_dropped_without_dialog_change(&mut engine, wrong_target_ack, CALLER, 32_109);
    assert_resolution(&engine, &ack, CALLER, Some(newest_target), 32_110);
    let accepted = engine.receive(ack.clone(), addr(CALLER), 32_110);
    sent(&accepted.actions, CALLEE, "ACK");

    assert!(engine.tick(70_000).is_empty());
    assert_eq!(engine.quiescence_snapshot().transactions, 0);
    assert_resolution(&engine, &ack, CALLER, Some(newest_target), 70_001);
    for now in [70_001, 70_002] {
        let accepted = engine.receive(ack.clone(), addr(CALLER), now);
        sent(&accepted.actions, CALLEE, "ACK");
    }
    assert_resolution(&engine, &older_ack, CALLER, None, 70_003);
    assert_dropped_without_dialog_change(&mut engine, older_ack, CALLER, 70_003);
    let bye = with_uri(
        &request("BYE", Some(&tag), 4, "z9hG4bK-newest-bye", false),
        newest_target,
    );
    let outcome = engine.receive(bye, addr(CALLER), 70_004);
    let forwarded = sent(&outcome.actions, CALLEE, "BYE");
    engine.receive(response(&forwarded, 200, None), addr(CALLEE), 70_005);
    assert_eq!(engine.quiescence_snapshot().dialogs, 0);
}
