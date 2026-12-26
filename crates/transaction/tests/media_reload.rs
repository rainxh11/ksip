//! Deterministic native generation fences for fixed plain media. Replacement
//! policy outcomes are supplied directly; live component reload is a separate gate.
use ksip_sip::{Message, ParseLimits, StartLine};
use ksip_transaction::{
    Action, Config, Engine, MediaPhase, MediaWork, RouteDecision, TransactionId,
};
use std::net::SocketAddr;

const CALLER: &str = "127.0.0.1:5061";
const PEER: &str = "127.0.0.1:5070";
const TARGET: &str = "sip:100@asterisk-a.invalid";
const SDP: &[u8] = b"v=0\r\no=- 1 1 IN IP4 192.0.2.1\r\ns=KSIP\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\nm=audio 12000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=sendrecv\r\n";

fn addr(value: &str) -> SocketAddr {
    value.parse().unwrap()
}

fn parse(bytes: &[u8]) -> Message {
    Message::parse_datagram(bytes, &ParseLimits::default()).unwrap()
}

fn with_sdp(message: Message) -> Message {
    let text = String::from_utf8(message.serialize()).unwrap().replace(
        "Content-Length: 0\r\n\r\n",
        &format!(
            "Content-Type: application/sdp\r\nContent-Length: {}\r\n\r\n",
            SDP.len()
        ),
    );
    let mut bytes = text.into_bytes();
    bytes.extend_from_slice(SDP);
    parse(&bytes)
}

fn request(call_id: &str, method: &str, tag: Option<&str>, cseq: u32, branch: &str) -> Message {
    let uri = if tag.is_some() {
        TARGET
    } else {
        "sip:100@sip.lab.invalid"
    };
    let to_tag = tag.map(|tag| format!(";tag={tag}")).unwrap_or_default();
    let route = if tag.is_some() {
        "Route: <sip:127.0.0.1:5060;lr>\r\n"
    } else {
        ""
    };
    parse(format!("{method} {uri} SIP/2.0\r\nVia: SIP/2.0/UDP client.invalid:5061;branch={branch}\r\nFrom: <sip:a@client.invalid>;tag=caller\r\nTo: <sip:100@sip.lab.invalid>{to_tag}\r\nCall-ID: {call_id}\r\nCSeq: {cseq} {method}\r\n{route}Max-Forwards: 70\r\nContact: <sip:a@client.invalid>\r\nContent-Length: 0\r\n\r\n").as_bytes())
}

fn invite(call_id: &str) -> Message {
    with_sdp(request(
        call_id,
        "INVITE",
        None,
        1,
        &format!("z9hG4bK-{call_id}"),
    ))
}

fn response(request: &Message, status: u16, media: bool) -> Message {
    let bytes = request.local_response(status, "Test Response").unwrap();
    if media {
        let text = String::from_utf8(bytes).unwrap().replace(
            "Content-Length:",
            &format!("Contact: <{TARGET}>\r\nContent-Length:"),
        );
        with_sdp(parse(text.as_bytes()))
    } else {
        parse(&bytes)
    }
}

fn engine() -> Engine {
    let mut engine = Engine::new(Config {
        advertised: addr("127.0.0.1:5060"),
        trusted_ingress: addr(CALLER),
        upstream: addr(PEER),
        alternate: None,
        domain: "sip.lab.invalid".into(),
        target_domain: "asterisk-a.invalid".into(),
        max_transactions: 8,
    });
    engine.set_active_generation(7);
    assert!(engine.enable_media());
    engine
}

fn route(engine: &mut Engine, message: Message, now: u64) -> (TransactionId, u64) {
    let outcome = engine.receive(message, addr(CALLER), now);
    let routes: Vec<_> = outcome
        .actions
        .iter()
        .filter_map(|action| match action {
            Action::Route { id, revision, .. } => Some((*id, *revision)),
            _ => None,
        })
        .collect();
    assert_eq!(routes.len(), 1);
    routes[0]
}

fn one_work(actions: &[Action], phase: MediaPhase) -> MediaWork {
    let work: Vec<_> = actions
        .iter()
        .filter_map(|action| match action {
            Action::Media(work) if work.phase == phase => Some(work.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(work.len(), 1, "expected one {phase:?}: {actions:?}");
    work.into_iter().next().unwrap()
}

fn sent(actions: &[Action], peer: &str) -> Message {
    let messages: Vec<_> = actions
        .iter()
        .filter_map(|action| match action {
            Action::Send {
                peer: target,
                bytes,
            } if *target == addr(peer) => Some(parse(bytes)),
            _ => None,
        })
        .collect();
    assert_eq!(
        messages.len(),
        1,
        "expected one send to {peer}: {actions:?}"
    );
    messages.into_iter().next().unwrap()
}

fn complete(engine: &mut Engine, work: &MediaWork, generation: u64, now: u64) -> Vec<Action> {
    engine.complete_media(
        work.id,
        work.revision,
        generation,
        work.phase,
        Ok(SDP.to_vec()),
        now,
    )
}

fn begin(engine: &mut Engine, call_id: &str, now: u64) -> MediaWork {
    let (id, revision) = route(engine, invite(call_id), now);
    let actions = engine.complete_route(
        id,
        revision,
        RouteDecision::Relay { uri: TARGET.into() },
        now + 1,
    );
    assert_eq!(actions.len(), 1);
    one_work(&actions, MediaPhase::Offer)
}

fn deny_new_generation(engine: &mut Engine, call_id: &str, generation: u64, now: u64) {
    let (id, revision) = route(engine, invite(call_id), now);
    assert_eq!(engine.transaction_generation(id), Some(generation));
    // Model the replacement policy denying new calls while old native work drains.
    let actions = engine.complete_route(
        id,
        revision,
        RouteDecision::Reply {
            status: 403,
            reason: "New Policy".into(),
        },
        now + 1,
    );
    assert_eq!(actions.len(), 1);
    let denied = sent(&actions, CALLER);
    assert!(matches!(
        denied.start_line(),
        StartLine::Response { status: 403, .. }
    ));
    let tag = denied.transaction_fields().unwrap().to_tag.unwrap();
    let ack = request(call_id, "ACK", Some(tag), 1, &format!("z9hG4bK-{call_id}"));
    assert!(
        engine
            .receive(ack, addr(CALLER), now + 2)
            .actions
            .is_empty()
    );
}

fn acknowledge(engine: &mut Engine, call_id: &str, tag: &str, now: u64) {
    let ack = request(
        call_id,
        "ACK",
        Some(tag),
        1,
        &format!("z9hG4bK-ack-{call_id}"),
    );
    let outcome = engine.receive(ack, addr(CALLER), now);
    assert_eq!(outcome.actions.len(), 1);
    assert!(
        matches!(sent(&outcome.actions, PEER).start_line(), StartLine::Request { method, .. } if method == "ACK")
    );
}

fn teardown(engine: &mut Engine, call_id: &str, tag: &str, offer: &MediaWork, now: u64) {
    let bye = request(
        call_id,
        "BYE",
        Some(tag),
        2,
        &format!("z9hG4bK-bye-{call_id}"),
    );
    let forwarded = sent(&engine.receive(bye, addr(CALLER), now).actions, PEER);
    let id = engine
        .emitted_transaction(
            ksip_transaction::flow::Endpoint::Udp(addr(PEER)),
            &forwarded.serialize(),
        )
        .unwrap();
    assert_eq!(engine.transaction_generation(id), Some(offer.generation));
    let ok = response(&forwarded, 200, false);
    let ended = engine.receive(ok.clone(), addr(PEER), now + 1);
    let delete = one_work(&ended.actions, MediaPhase::Delete);
    assert_eq!(delete.generation, offer.generation);
    assert_eq!(delete.id, offer.id);
    assert_eq!(delete.relay_branch, offer.relay_branch);
    assert_eq!(delete.call_id, offer.call_id);
    assert_eq!(delete.to_tag.as_deref(), Some(tag));
    assert_eq!(engine.quiescence_snapshot().dialogs, 0);
    assert!(
        engine
            .receive(ok, addr(PEER), now + 2)
            .actions
            .iter()
            .all(|action| !matches!(action, Action::Media(_)))
    );
    assert!(
        engine
            .complete_media(
                delete.id,
                delete.revision,
                delete.generation,
                delete.phase,
                Ok(Vec::new()),
                now + 3
            )
            .is_empty()
    );
    assert!(engine.tick(now + 40_000).is_empty());
    assert!(engine.live_generations().is_empty());
    assert!(engine.quiescence_snapshot().is_quiescent());
}

#[test]
fn blocked_offer_keeps_generation_through_reload_transaction_drain_and_dialog_teardown() {
    let mut engine = engine();
    let call_id = "reload-offer";
    let offer = begin(&mut engine, call_id, 0);
    assert_eq!(offer.generation, 7);
    engine.set_active_generation(8);
    assert_eq!(engine.live_generations(), vec![7]);
    assert!(engine.media_work_current(&offer, 2));
    assert!(complete(&mut engine, &offer, 8, 2).is_empty());
    assert!(engine.media_work_current(&offer, 2));
    let duplicate = engine.receive(invite(call_id), addr(CALLER), 3);
    assert!(
        duplicate
            .actions
            .iter()
            .all(|action| !matches!(action, Action::Route { .. } | Action::Media(_)))
    );
    assert!(matches!(
        sent(&duplicate.actions, CALLER).start_line(),
        StartLine::Response { status: 100, .. }
    ));
    deny_new_generation(&mut engine, "new-policy-eight", 8, 4);
    assert_eq!(engine.live_generations(), vec![7, 8]);
    let forwarded = sent(&complete(&mut engine, &offer, 7, 10), PEER);
    assert!(complete(&mut engine, &offer, 7, 11).is_empty());
    let ok = response(&forwarded, 200, true);
    let tag = ok.transaction_fields().unwrap().to_tag.unwrap().to_owned();
    let answer = one_work(
        &engine.receive(ok, addr(PEER), 12).actions,
        MediaPhase::Answer,
    );
    assert_eq!(answer.generation, 7);
    assert!(matches!(
        sent(&complete(&mut engine, &answer, 7, 13), CALLER).start_line(),
        StartLine::Response { status: 200, .. }
    ));
    acknowledge(&mut engine, call_id, &tag, 14);
    assert!(engine.tick(40_000).is_empty());
    assert_eq!(engine.transaction_generation(offer.id), None);
    assert_eq!(engine.quiescence_snapshot().transactions, 0);
    assert_eq!(engine.live_generations(), vec![7]);
    engine.set_active_generation(9);
    acknowledge(&mut engine, call_id, &tag, 40_001);
    assert!(complete(&mut engine, &offer, 9, 40_002).is_empty());
    assert!(complete(&mut engine, &answer, 7, 40_002).is_empty());
    deny_new_generation(&mut engine, "new-policy-nine", 9, 40_003);
    assert_eq!(engine.live_generations(), vec![7, 9]);
    teardown(&mut engine, call_id, &tag, &offer, 40_010);
}

#[test]
fn reload_during_answer_preserves_accepted_leg_when_cancel_arrives_after_2xx() {
    let mut engine = engine();
    let call_id = "reload-answer";
    let offer = begin(&mut engine, call_id, 0);
    let forwarded = sent(&complete(&mut engine, &offer, 7, 2), PEER);
    let ok = response(&forwarded, 200, true);
    let tag = ok.transaction_fields().unwrap().to_tag.unwrap().to_owned();
    let answer = one_work(
        &engine.receive(ok.clone(), addr(PEER), 3).actions,
        MediaPhase::Answer,
    );
    engine.set_active_generation(8);
    assert_eq!(answer.generation, 7);
    assert!(complete(&mut engine, &answer, 8, 4).is_empty());
    assert!(engine.media_work_current(&answer, 4));
    assert!(engine.receive(ok.clone(), addr(PEER), 5).actions.is_empty());
    deny_new_generation(&mut engine, "replacement-denies", 8, 6);
    let cancel = engine.receive(invite(call_id).derive_cancel().unwrap(), addr(CALLER), 9);
    assert_eq!(cancel.actions.len(), 1);
    assert!(matches!(
        sent(&cancel.actions, CALLER).start_line(),
        StartLine::Response { status: 200, .. }
    ));
    assert!(engine.media_work_current(&answer, 9));
    let completed = complete(&mut engine, &answer, 7, 10);
    assert_eq!(completed.len(), 1);
    let rewritten = sent(&completed, CALLER);
    assert!(matches!(
        rewritten.start_line(),
        StartLine::Response { status: 200, .. }
    ));
    assert!(complete(&mut engine, &answer, 7, 11).is_empty());
    let retransmission = engine.receive(ok, addr(PEER), 12);
    assert_eq!(retransmission.actions.len(), 1);
    assert_eq!(sent(&retransmission.actions, CALLER), rewritten);
    acknowledge(&mut engine, call_id, &tag, 13);
    teardown(&mut engine, call_id, &tag, &offer, 14);
}

#[test]
fn cancel_after_reload_fences_blocked_offer_and_emits_only_original_generation_cleanup() {
    let mut engine = engine();
    let call_id = "reload-cancel-offer";
    let offer = begin(&mut engine, call_id, 0);
    engine.set_active_generation(8);
    let cancelled = engine.receive(invite(call_id).derive_cancel().unwrap(), addr(CALLER), 2);
    let delete = one_work(&cancelled.actions, MediaPhase::Delete);
    assert_eq!(delete.generation, 7);
    assert_eq!(delete.id, offer.id);
    assert_eq!(delete.relay_branch, offer.relay_branch);
    assert!(
        engine
            .complete_media(
                delete.id,
                delete.revision,
                delete.generation,
                delete.phase,
                Ok(Vec::new()),
                3
            )
            .is_empty()
    );
    let terminated = cancelled
        .actions
        .iter()
        .find_map(|action| match action {
            Action::Send { peer, bytes } if *peer == addr(CALLER) => {
                let response = parse(bytes);
                matches!(
                    response.start_line(),
                    StartLine::Response { status: 487, .. }
                )
                .then_some(response)
            }
            _ => None,
        })
        .expect("local 487");
    assert!(!engine.media_work_current(&offer, 3));
    for generation in [7, 8] {
        assert!(complete(&mut engine, &offer, generation, 3).is_empty());
    }
    let duplicate = engine.receive(invite(call_id), addr(CALLER), 4);
    assert_eq!(duplicate.actions.len(), 1);
    assert_eq!(sent(&duplicate.actions, CALLER), terminated);
    let cancel_again = engine.receive(invite(call_id).derive_cancel().unwrap(), addr(CALLER), 5);
    assert_eq!(cancel_again.actions.len(), 1);
    assert!(matches!(
        sent(&cancel_again.actions, CALLER).start_line(),
        StartLine::Response { status: 200, .. }
    ));
    let tag = terminated.transaction_fields().unwrap().to_tag.unwrap();
    let ack = request(call_id, "ACK", Some(tag), 1, &format!("z9hG4bK-{call_id}"));
    assert!(engine.receive(ack, addr(CALLER), 6).actions.is_empty());
    deny_new_generation(&mut engine, "after-cancel-new", 8, 7);
    assert_eq!(engine.live_generations(), vec![7, 8]);
    assert!(engine.tick(40_000).is_empty());
    assert!(complete(&mut engine, &offer, 7, 40_001).is_empty());
    assert!(engine.live_generations().is_empty());
    assert!(engine.quiescence_snapshot().is_quiescent());
}

#[test]
fn crossed_success_after_cancel_and_reload_still_uses_original_answer_and_teardown_generation() {
    let mut engine = engine();
    let call_id = "reload-crossed";
    let offer = begin(&mut engine, call_id, 0);
    let forwarded = sent(&complete(&mut engine, &offer, 7, 2), PEER);
    engine.receive(response(&forwarded, 180, false), addr(PEER), 3);
    engine.set_active_generation(8);
    let cancelled = engine.receive(invite(call_id).derive_cancel().unwrap(), addr(CALLER), 4);
    let cancel = sent(&cancelled.actions, PEER);
    assert!(matches!(cancel.start_line(), StartLine::Request { method, .. } if method == "CANCEL"));
    assert!(
        cancelled
            .actions
            .iter()
            .all(|action| !matches!(action, Action::Media(_)))
    );
    assert!(
        engine
            .receive(response(&cancel, 200, false), addr(PEER), 5)
            .actions
            .is_empty()
    );
    let ok = response(&forwarded, 200, true);
    let tag = ok.transaction_fields().unwrap().to_tag.unwrap().to_owned();
    let staged = engine.receive(ok, addr(PEER), 6);
    assert_eq!(staged.actions.len(), 1);
    let answer = one_work(&staged.actions, MediaPhase::Answer);
    assert_eq!(answer.generation, 7);
    assert!(complete(&mut engine, &answer, 8, 7).is_empty());
    let completed = complete(&mut engine, &answer, 7, 8);
    assert_eq!(completed.len(), 1);
    assert!(matches!(
        sent(&completed, CALLER).start_line(),
        StartLine::Response { status: 200, .. }
    ));
    assert!(complete(&mut engine, &answer, 7, 9).is_empty());
    acknowledge(&mut engine, call_id, &tag, 10);
    deny_new_generation(&mut engine, "after-crossed-new", 8, 11);
    teardown(&mut engine, call_id, &tag, &offer, 14);
}
