//! Native, single-branch UDP reliable provisional/PRACK admission and lifecycle.
use ksip_sip::{Message, ParseLimits, StartLine};
use ksip_transaction::flow::Endpoint;
use ksip_transaction::{Action, Config, Engine, RouteDecision, TransactionId};
use std::net::SocketAddr;

const CALLER: &str = "127.0.0.1:5061";
const PEER: &str = "127.0.0.1:5070";
const TARGET: &str = "sip:100@asterisk-a.invalid";

fn addr(value: &str) -> SocketAddr {
    value.parse().unwrap()
}

fn parse(text: &str) -> Message {
    Message::parse_datagram(text.as_bytes(), &ParseLimits::default()).unwrap()
}

fn text(message: &Message) -> String {
    String::from_utf8(message.serialize()).unwrap()
}

fn changed(message: &Message, from: &str, to: &str) -> Message {
    let wire = text(message);
    assert!(wire.contains(from), "mutation did not match its input");
    parse(&wire.replace(from, to))
}

fn with_body(message: &Message, content_type: &str, body: &[u8]) -> Message {
    let wire = text(message).replace(
        "Content-Length: 0\r\n\r\n",
        &format!(
            "Content-Type: {content_type}\r\nContent-Length: {}\r\n\r\n",
            body.len()
        ),
    );
    let mut bytes = wire.into_bytes();
    bytes.extend_from_slice(body);
    Message::parse_datagram(&bytes, &ParseLimits::default()).unwrap()
}

fn invite() -> Message {
    parse(
        "INVITE sip:100@sip.lab.invalid SIP/2.0\r\nVia: SIP/2.0/UDP client.invalid:5061;branch=z9hG4bK-invite\r\nFrom: <sip:a@client.invalid>;tag=caller\r\nTo: <sip:100@sip.lab.invalid>\r\nCall-ID: prack-call\r\nCSeq: 1 INVITE\r\nSupported: 100rel\r\nMax-Forwards: 70\r\nContact: <sip:a@client.invalid>\r\nContent-Length: 0\r\n\r\n",
    )
}

fn dialog_request(method: &str, cseq: u32, branch: &str, rack: Option<&str>) -> Message {
    let rack = rack
        .map(|value| format!("RAck: {value}\r\n"))
        .unwrap_or_default();
    parse(&format!(
        "{method} {TARGET} SIP/2.0\r\nVia: SIP/2.0/UDP client.invalid:5061;branch={branch}\r\nFrom: <sip:a@client.invalid>;tag=caller\r\nTo: <sip:100@sip.lab.invalid>;tag=callee\r\nCall-ID: prack-call\r\nCSeq: {cseq} {method}\r\nRoute: <sip:127.0.0.1:5060;lr>\r\nMax-Forwards: 70\r\n{rack}Content-Length: 0\r\n\r\n"
    ))
}

fn prack(cseq: u32, rseq: u32) -> Message {
    dialog_request(
        "PRACK",
        cseq,
        &format!("z9hG4bK-prack-{cseq}"),
        Some(&format!("{rseq} 1 INVITE")),
    )
}

fn response(request: &Message, status: u16) -> Message {
    let wire = String::from_utf8(request.local_response(status, "Test Response").unwrap()).unwrap();
    let parsed = parse(&wire);
    let tag = parsed.transaction_fields().unwrap().to_tag.unwrap();
    let wire = wire.replace(&format!(";tag={tag}"), ";tag=callee");
    let invite =
        matches!(request.start_line(), StartLine::Request { method, .. } if method == "INVITE");
    parse(&if invite {
        wire.replace(
            "Content-Length:",
            &format!("Contact: <{TARGET}>\r\nContent-Length:"),
        )
    } else {
        wire
    })
}

fn reliable(request: &Message, rseq: u32) -> Message {
    changed(
        &response(request, 183),
        "Content-Length:",
        &format!("Require: 100rel\r\nRSeq: {rseq}\r\nContent-Length:"),
    )
}

fn sent(actions: &[Action], peer: &str) -> Message {
    let [
        Action::Send {
            peer: destination,
            bytes,
        },
    ] = actions
    else {
        panic!("expected exactly one native send")
    };
    assert_eq!(*destination, addr(peer));
    Message::parse_datagram(bytes, &ParseLimits::default()).unwrap()
}

fn request_sends(actions: &[Action], method: &str) -> Vec<(SocketAddr, Message)> {
    actions.iter().filter_map(|action| match action {
        Action::Send { peer, bytes } => {
            let message = Message::parse_datagram(bytes, &ParseLimits::default()).unwrap();
            matches!(message.start_line(), StartLine::Request { method: actual, .. } if actual == method).then_some((*peer, message))
        },
        _ => None,
    }).collect()
}

fn start(original: Message, limit: usize) -> (Engine, TransactionId, Message) {
    let mut engine = Engine::new(Config {
        advertised: addr("127.0.0.1:5060"),
        trusted_ingress: addr(CALLER),
        upstream: addr(PEER),
        alternate: None,
        domain: "sip.lab.invalid".into(),
        target_domain: "asterisk-a.invalid".into(),
        max_transactions: limit,
    });
    engine.set_active_generation(7);
    let incoming = engine.receive(original, addr(CALLER), 0);
    let (id, revision) = incoming
        .actions
        .iter()
        .find_map(|action| match action {
            Action::Route { id, revision, .. } => Some((*id, *revision)),
            _ => None,
        })
        .unwrap();
    let forwarded = sent(
        &engine.complete_route(
            id,
            revision,
            RouteDecision::Relay { uri: TARGET.into() },
            10,
        ),
        PEER,
    );
    (engine, id, forwarded)
}

fn early(limit: usize) -> (Engine, TransactionId, Message) {
    let (mut engine, id, forwarded) = start(invite(), limit);
    let observed = engine.receive(reliable(&forwarded, 41), addr(PEER), 20);
    let provisional = sent(&observed.actions, CALLER);
    assert_eq!(
        provisional.header_values("rseq").collect::<Vec<_>>(),
        ["41"]
    );
    assert_eq!(engine.quiescence_snapshot().dialogs, 0);
    (engine, id, forwarded)
}

fn accept_prack(engine: &mut Engine, request: Message, now: u64) -> (TransactionId, Message) {
    let outcome = engine.receive(request, addr(CALLER), now);
    assert!(outcome.handled);
    let forwarded = sent(&outcome.actions, PEER);
    assert!(
        matches!(forwarded.start_line(), StartLine::Request { method, uri } if method == "PRACK" && uri == TARGET)
    );
    assert!(forwarded.header_values("route").next().is_none());
    assert_eq!(forwarded.max_forwards().unwrap(), Some(69));
    let id = engine
        .emitted_transaction(Endpoint::Udp(addr(PEER)), &forwarded.serialize())
        .unwrap();
    (id, forwarded)
}

fn reject_without_mutation(engine: &mut Engine, request: Message, peer: &str, now: u64) {
    reject_case(engine, request, peer, now, "invalid PRACK");
}

fn reject_case(engine: &mut Engine, request: Message, peer: &str, now: u64, label: &str) {
    let before = engine.quiescence_snapshot();
    let generations = engine.live_generations();
    let outcome = engine.receive(request, addr(peer), now);
    assert!(
        outcome.actions.is_empty(),
        "{label} must be silently dropped"
    );
    assert_eq!(engine.quiescence_snapshot(), before);
    assert_eq!(engine.live_generations(), generations);
}

fn finish_dialog(engine: &mut Engine, forwarded_invite: &Message, last_cseq: u32, now: u64) {
    let final_response = engine.receive(response(forwarded_invite, 200), addr(PEER), now);
    sent(&final_response.actions, CALLER);
    let ack = dialog_request("ACK", 1, "z9hG4bK-final-ack", None);
    let accepted_ack = engine.receive(ack, addr(CALLER), now + 1);
    assert_eq!(request_sends(&accepted_ack.actions, "ACK").len(), 1);
    let stale = dialog_request("BYE", last_cseq, "z9hG4bK-stale-bye", None);
    let rejected = engine.receive(stale, addr(CALLER), now + 2);
    assert!(matches!(
        sent(&rejected.actions, CALLER).start_line(),
        StartLine::Response { status: 500, .. }
    ));
    let bye = dialog_request("BYE", last_cseq + 1, "z9hG4bK-bye", None);
    let outcome = engine.receive(bye, addr(CALLER), now + 3);
    let forwarded_bye = sent(&outcome.actions, PEER);
    assert_eq!(request_sends(&outcome.actions, "BYE").len(), 1);
    sent(
        &engine
            .receive(response(&forwarded_bye, 200), addr(PEER), now + 4)
            .actions,
        CALLER,
    );
    assert_eq!(engine.quiescence_snapshot().dialogs, 0);
}

#[test]
fn native_prack_retransmits_and_replays_cached_response_with_invite_generation_pinned() {
    let (mut engine, initial, forwarded_invite) = early(8);
    engine.set_active_generation(8);
    let original = prack(2, 41);
    let (id, forwarded) = accept_prack(&mut engine, original.clone(), 21);
    assert_eq!(engine.transaction_generation(id), Some(7));
    assert_ne!(id, initial);
    assert_eq!(
        forwarded.header_values("rack").collect::<Vec<_>>(),
        ["41 1 INVITE"]
    );
    assert!(
        engine
            .receive(original.clone(), addr(CALLER), 22)
            .actions
            .is_empty()
    );
    assert_eq!(engine.quiescence_snapshot().transactions, 2);
    assert!(engine.tick(520).is_empty());
    let retransmission = engine.tick(521);
    assert_eq!(sent(&retransmission, PEER), forwarded);
    let response = engine.receive(response(&forwarded, 200), addr(PEER), 522);
    let accepted = sent(&response.actions, CALLER);
    let duplicate = engine.receive(original, addr(CALLER), 523);
    assert_eq!(sent(&duplicate.actions, CALLER), accepted);
    assert!(engine.tick(40_000).is_empty());
    assert!(engine.transaction_generation(id).is_none());
    assert_eq!(engine.transaction_generation(initial), Some(7));
    finish_dialog(&mut engine, &forwarded_invite, 2, 40_010);
    assert!(engine.tick(80_100).is_empty());
    assert!(engine.quiescence_snapshot().is_quiescent());
    assert!(engine.live_generations().is_empty());
}

#[test]
fn malformed_spoofed_or_misrouted_prack_cannot_poison_the_valid_exchange() {
    let (mut engine, _, _) = early(8);
    let valid = prack(2, 41);
    let variants = [
        changed(&valid, ";tag=caller", ";tag=attacker"),
        changed(&valid, ";tag=callee", ";tag=other"),
        changed(&valid, ";tag=callee", ""),
        changed(&valid, "Call-ID: prack-call", "Call-ID: unrelated"),
        changed(
            &valid,
            "PRACK sip:100@asterisk-a.invalid SIP/2.0",
            "PRACK sip:999@attacker.invalid SIP/2.0",
        ),
        changed(&valid, "Route: <sip:127.0.0.1:5060;lr>\r\n", ""),
        changed(&valid, "sip:127.0.0.1:5060;lr", "sip:attacker.invalid;lr"),
        changed(
            &valid,
            "Route: <sip:127.0.0.1:5060;lr>\r\n",
            "Route: <sip:127.0.0.1:5060;lr>\r\nRoute: <sip:attacker.invalid;lr>\r\n",
        ),
        changed(&valid, "RAck: 41 1 INVITE", "RAck: 42 1 INVITE"),
        changed(&valid, "RAck: 41 1 INVITE", "RAck: 41 2 INVITE"),
        changed(&valid, "RAck: 41 1 INVITE", "RAck: 41 1 BYE"),
        changed(&valid, "RAck: 41 1 INVITE", "RAck: 0 1 INVITE"),
        changed(&valid, "RAck: 41 1 INVITE", "RAck: 4294967296 1 INVITE"),
        changed(&valid, "RAck: 41 1 INVITE\r\n", ""),
        changed(
            &valid,
            "RAck: 41 1 INVITE\r\n",
            "RAck: 41 1 INVITE\r\nRAck: 41 1 INVITE\r\n",
        ),
        changed(&valid, "CSeq: 2 PRACK", "CSeq: 1 PRACK"),
        changed(
            &valid,
            "Content-Length: 0\r\n\r\n",
            "Content-Type: application/sdp\r\nContent-Type: application/octet-stream\r\nContent-Length: 1\r\n\r\nx",
        ),
    ];
    for (index, request) in variants.into_iter().enumerate() {
        reject_case(
            &mut engine,
            request,
            CALLER,
            21 + index as u64,
            &format!("variant {index}"),
        );
    }
    reject_without_mutation(&mut engine, valid.clone(), "127.0.0.1:5099", 40);
    reject_without_mutation(&mut engine, valid.clone(), PEER, 41);
    let tcp = changed(&valid, "Via: SIP/2.0/UDP", "Via: SIP/2.0/TCP");
    assert!(
        engine
            .receive_stream(tcp, addr(CALLER), 42, false)
            .actions
            .is_empty()
    );
    accept_prack(&mut engine, valid, 43);
}

#[test]
fn prack_response_requires_exact_peer_tags_cseq_method_and_complete_via_chain() {
    let (mut engine, _, forwarded_invite) = early(8);
    let original = prack(2, 41);
    let (_, forwarded) = accept_prack(&mut engine, original.clone(), 21);
    let valid = response(&forwarded, 200);
    let fields = valid.transaction_fields().unwrap();
    let branch = fields.via.branch;
    for (index, forged) in [
        changed(&valid, ";tag=caller", ";tag=attacker"),
        changed(&valid, ";tag=callee", ";tag=attacker"),
        changed(&valid, ";tag=callee", ""),
        changed(&valid, "Call-ID: prack-call", "Call-ID: unrelated"),
        changed(&valid, "CSeq: 2 PRACK", "CSeq: 3 PRACK"),
        changed(&valid, "CSeq: 2 PRACK", "CSeq: 2 INVITE"),
        changed(&valid, branch, "z9hG4bK-forged"),
        changed(
            &valid,
            "client.invalid:5061;branch=z9hG4bK-prack-2",
            "attacker.invalid:5061;branch=z9hG4bK-prack-2",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        assert!(
            engine
                .receive(forged, addr(PEER), 22 + index as u64)
                .actions
                .is_empty()
        );
    }
    assert!(
        engine
            .receive(valid.clone(), addr(CALLER), 31)
            .actions
            .is_empty()
    );
    assert!(
        engine
            .receive(valid.clone(), addr("127.0.0.1:5099"), 32)
            .actions
            .is_empty()
    );
    assert!(
        engine
            .receive(original.clone(), addr(CALLER), 33)
            .actions
            .is_empty()
    );
    let accepted = sent(&engine.receive(valid, addr(PEER), 34).actions, CALLER);
    assert_eq!(
        sent(&engine.receive(original, addr(CALLER), 35).actions, CALLER),
        accepted
    );
    finish_dialog(&mut engine, &forwarded_invite, 2, 40);
}

#[test]
fn reliable_learning_requires_initial_100rel_and_valid_unique_provisional_metadata() {
    let (mut unsupported, _, forwarded) = start(changed(&invite(), "Supported: 100rel\r\n", ""), 8);
    unsupported.receive(reliable(&forwarded, 41), addr(PEER), 20);
    reject_without_mutation(&mut unsupported, prack(2, 41), CALLER, 21);
    for mutation in 0..7 {
        let (mut engine, _, forwarded) = start(invite(), 8);
        let provisional = reliable(&forwarded, 41);
        let invalid = match mutation {
            0 => changed(&provisional, "Require: 100rel\r\n", ""),
            1 => changed(&provisional, "RSeq: 41\r\n", ""),
            2 => changed(&provisional, "RSeq: 41", "RSeq: 0"),
            3 => changed(&provisional, "RSeq: 41", "RSeq: 2147483648"),
            4 => changed(&provisional, "RSeq: 41\r\n", "RSeq: 41\r\nRSeq: 41\r\n"),
            5 => changed(&provisional, &format!("Contact: <{TARGET}>\r\n"), ""),
            _ => changed(&provisional, ";tag=callee", ""),
        };
        engine.receive(invalid, addr(PEER), 20);
        reject_without_mutation(&mut engine, prack(2, 41), CALLER, 21);
    }
    let (mut required, _, forwarded) = start(
        changed(&invite(), "Supported: 100rel", "Require: 100rel"),
        8,
    );
    required.receive(reliable(&forwarded, 41), addr(PEER), 20);
    accept_prack(&mut required, prack(2, 41), 21);
}

#[test]
fn invalid_option_lists_never_grant_100rel_and_empty_supported_claims_no_extension() {
    for (index, options) in [
        "Supported: \r\n",
        "Supported: 100rel,\r\n",
        "Supported: 100rel,,timer\r\n",
        "Supported: 100rel;bad\r\n",
        "Supported: 100rel\r\nRequire: \r\n",
    ]
    .into_iter()
    .enumerate()
    {
        let original = changed(&invite(), "Supported: 100rel\r\n", options);
        let (mut engine, _, forwarded) = start(original, 8);
        engine.receive(reliable(&forwarded, 41), addr(PEER), 20);
        reject_case(
            &mut engine,
            prack(2, 41),
            CALLER,
            21,
            &format!("initial option variant {index}"),
        );
    }
    for (index, options) in [
        "Require: \r\n",
        "Require: 100rel,\r\n",
        "Require: 100rel;bad\r\n",
        "Require: 100rel\r\nRequire: \r\n",
    ]
    .into_iter()
    .enumerate()
    {
        let (mut engine, _, forwarded) = start(invite(), 8);
        let invalid = changed(&reliable(&forwarded, 41), "Require: 100rel\r\n", options);
        engine.receive(invalid, addr(PEER), 20);
        reject_case(
            &mut engine,
            prack(2, 41),
            CALLER,
            21,
            &format!("provisional option variant {index}"),
        );
    }
    // Empty Supported is legal; it does not suppress a valid Require claim.
    let original = changed(
        &invite(),
        "Supported: 100rel\r\n",
        "Supported: \r\nRequire: 100rel\r\n",
    );
    let (mut engine, _, forwarded) = start(original, 8);
    engine.receive(reliable(&forwarded, 41), addr(PEER), 20);
    accept_prack(&mut engine, prack(2, 41), 21);
}

#[test]
fn plain_prack_preserves_valid_sdp_and_opaque_binary_bodies_with_cached_replies() {
    let sdp = b"v=0\r\no=- 1 1 IN IP4 192.0.2.1\r\ns=KSIP\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\nm=audio 12000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=sendrecv\r\n";
    for (content_type, body) in [
        ("application/sdp", sdp.as_slice()),
        ("application/octet-stream", &[0, 0xff, 13, 10][..]),
    ] {
        let (mut engine, _, forwarded_invite) = early(8);
        let original = with_body(&prack(2, 41), content_type, body);
        let (_, forwarded) = accept_prack(&mut engine, original.clone(), 21);
        assert_eq!(forwarded.body(), body);
        assert_eq!(
            forwarded.header_values("content-type").collect::<Vec<_>>(),
            [content_type]
        );
        assert!(
            engine
                .receive(original.clone(), addr(CALLER), 22)
                .actions
                .is_empty()
        );
        let reply_body = [0, 0xfe, 13, 10];
        let reply = with_body(
            &response(&forwarded, 200),
            "application/octet-stream",
            &reply_body,
        );
        let accepted = sent(&engine.receive(reply, addr(PEER), 23).actions, CALLER);
        assert_eq!(accepted.body(), reply_body);
        assert_eq!(
            sent(&engine.receive(original, addr(CALLER), 24).actions, CALLER),
            accepted
        );
        finish_dialog(&mut engine, &forwarded_invite, 2, 30);
        assert!(engine.tick(40_000).is_empty());
        assert!(engine.quiescence_snapshot().is_quiescent());
    }
}

#[test]
fn next_reliable_provisional_can_arrive_before_first_prack_response_without_cseq_replay() {
    let (mut engine, _, forwarded_invite) = early(8);
    let repeat = engine.receive(reliable(&forwarded_invite, 41), addr(PEER), 21);
    sent(&repeat.actions, CALLER);
    assert_eq!(engine.quiescence_snapshot().transactions, 1);
    let (_, first) = accept_prack(&mut engine, prack(2, 41), 22);
    sent(
        &engine
            .receive(reliable(&forwarded_invite, 42), addr(PEER), 23)
            .actions,
        CALLER,
    );
    sent(
        &engine
            .receive(reliable(&forwarded_invite, 41), addr(PEER), 24)
            .actions,
        CALLER,
    );
    reject_without_mutation(&mut engine, prack(4, 41), CALLER, 25);
    reject_without_mutation(&mut engine, prack(2, 42), CALLER, 26);
    let (_, second) = accept_prack(&mut engine, prack(3, 42), 27);
    sent(
        &engine
            .receive(reliable(&forwarded_invite, 42), addr(PEER), 28)
            .actions,
        CALLER,
    );
    reject_without_mutation(&mut engine, prack(4, 42), CALLER, 29);
    sent(
        &engine
            .receive(response(&second, 200), addr(PEER), 30)
            .actions,
        CALLER,
    );
    sent(
        &engine
            .receive(response(&first, 200), addr(PEER), 31)
            .actions,
        CALLER,
    );
    let duplicate = engine.receive(prack(2, 41), addr(CALLER), 32);
    assert!(matches!(
        sent(&duplicate.actions, CALLER).start_line(),
        StartLine::Response { status: 200, .. }
    ));
    reject_without_mutation(&mut engine, prack(4, 41), CALLER, 33);
    finish_dialog(&mut engine, &forwarded_invite, 3, 34);
    assert!(engine.tick(40_000).is_empty());
    assert!(engine.quiescence_snapshot().is_quiescent());
}

#[test]
fn learned_prack_can_cross_invite_success_and_updates_confirmed_dialog_cseq() {
    let (mut engine, _, forwarded_invite) = early(8);
    sent(
        &engine
            .receive(response(&forwarded_invite, 200), addr(PEER), 21)
            .actions,
        CALLER,
    );
    engine.receive(reliable(&forwarded_invite, 42), addr(PEER), 22);
    reject_without_mutation(&mut engine, prack(2, 42), CALLER, 23);
    let (_, forwarded) = accept_prack(&mut engine, prack(2, 41), 24);
    sent(
        &engine
            .receive(response(&forwarded, 200), addr(PEER), 25)
            .actions,
        CALLER,
    );
    finish_dialog(&mut engine, &forwarded_invite, 2, 26);
    assert!(engine.tick(40_000).is_empty());
    assert!(engine.quiescence_snapshot().is_quiescent());
}

#[test]
fn learned_prack_crosses_cancel_or_negative_final_without_replacing_invite_result() {
    for cancel in [false, true] {
        let (mut engine, _, forwarded_invite) = early(8);
        if cancel {
            let cancelled = engine.receive(invite().derive_cancel().unwrap(), addr(CALLER), 21);
            let requests = request_sends(&cancelled.actions, "CANCEL");
            assert_eq!(requests.len(), 1);
            engine.receive(response(&requests[0].1, 200), addr(PEER), 22);
        }
        let status = if cancel { 487 } else { 486 };
        engine.receive(response(&forwarded_invite, status), addr(PEER), 23);
        engine.receive(reliable(&forwarded_invite, 42), addr(PEER), 24);
        reject_without_mutation(&mut engine, prack(2, 42), CALLER, 25);
        let (_, forwarded) = accept_prack(&mut engine, prack(2, 41), 26);
        sent(
            &engine
                .receive(response(&forwarded, 200), addr(PEER), 27)
                .actions,
            CALLER,
        );
        let replay = engine.receive(invite(), addr(CALLER), 28);
        assert!(
            matches!(sent(&replay.actions, CALLER).start_line(), StartLine::Response { status: actual, .. } if *actual == status)
        );
        let ack = dialog_request("ACK", 1, "z9hG4bK-invite", None);
        assert!(engine.receive(ack, addr(CALLER), 29).actions.is_empty());
        assert!(engine.tick(40_000).is_empty());
        assert!(engine.quiescence_snapshot().is_quiescent());
    }
}

#[test]
fn expired_invite_cannot_authorize_old_prack_or_create_new_guest_work() {
    let (mut engine, initial, forwarded_invite) = early(8);
    engine.receive(response(&forwarded_invite, 486), addr(PEER), 21);
    engine.receive(
        dialog_request("ACK", 1, "z9hG4bK-invite", None),
        addr(CALLER),
        22,
    );
    assert!(engine.tick(40_000).is_empty());
    assert!(engine.transaction_generation(initial).is_none());
    assert!(engine.quiescence_snapshot().is_quiescent());
    reject_without_mutation(&mut engine, prack(2, 41), CALLER, 40_001);
    assert!(engine.live_generations().is_empty());
}

#[test]
fn prack_capacity_rejection_is_bounded_and_does_not_consume_the_retry_cseq() {
    let (mut engine, initial, forwarded_invite) = early(2);
    let (_, first) = accept_prack(&mut engine, prack(2, 41), 21);
    engine.receive(reliable(&forwarded_invite, 42), addr(PEER), 22);
    let rejected = engine.receive(prack(3, 42), addr(CALLER), 23);
    assert!(request_sends(&rejected.actions, "PRACK").is_empty());
    assert!(
        rejected
            .actions
            .iter()
            .all(|action| !matches!(action, Action::Route { .. }))
    );
    assert_eq!(engine.quiescence_snapshot().transactions, 2);
    sent(
        &engine
            .receive(response(&first, 200), addr(PEER), 24)
            .actions,
        CALLER,
    );
    assert!(engine.tick(40_000).is_empty());
    assert_eq!(engine.quiescence_snapshot().transactions, 1);
    assert_eq!(engine.transaction_generation(initial), Some(7));
    let (_, second) = accept_prack(&mut engine, prack(3, 42), 40_001);
    sent(
        &engine
            .receive(response(&second, 200), addr(PEER), 40_002)
            .actions,
        CALLER,
    );
    engine.receive(response(&forwarded_invite, 486), addr(PEER), 40_003);
    engine.receive(
        dialog_request("ACK", 1, "z9hG4bK-invite", None),
        addr(CALLER),
        40_004,
    );
    assert!(engine.tick(80_100).is_empty());
    assert!(engine.quiescence_snapshot().is_quiescent());
}
