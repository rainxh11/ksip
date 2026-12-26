//! Reliable provisionals and bodyless PRACK across the native fork-media gates.
use super::*;

const CALLER: &str = "127.0.0.1:5061";
const A: &str = "127.0.0.1:5070";
const B: &str = "127.0.0.1:5071";

fn addr(value: &str) -> SocketAddr {
    value.parse().unwrap()
}

fn parse(text: &str) -> Message {
    Message::parse_datagram(text.as_bytes(), &ksip_sip::ParseLimits::default()).unwrap()
}

fn sdp(ip: &str, port: u16) -> Vec<u8> {
    format!("v=0\r\no=- 1 1 IN IP4 {ip}\r\ns=KSIP\r\nc=IN IP4 {ip}\r\nt=0 0\r\nm=audio {port} RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=sendrecv\r\n").into_bytes()
}

fn with_sdp(message: Message, body: &[u8]) -> Message {
    let text = String::from_utf8(message.serialize()).unwrap().replace(
        "Content-Length: 0\r\n\r\n",
        &format!(
            "Content-Type: application/sdp\r\nContent-Length: {}\r\n\r\n",
            body.len()
        ),
    );
    let mut bytes = text.into_bytes();
    bytes.extend_from_slice(body);
    Message::parse_datagram(&bytes, &ksip_sip::ParseLimits::default()).unwrap()
}

fn uri(tag: &str) -> String {
    format!("sip:100@{tag}.invalid")
}

fn invite() -> Message {
    with_sdp(
        parse(
            "INVITE sip:100@sip.lab.invalid SIP/2.0\r\nVia: SIP/2.0/UDP client.invalid:5061;branch=z9hG4bK-media-prack\r\nFrom: <sip:a@client.invalid>;tag=caller\r\nTo: <sip:100@sip.lab.invalid>\r\nCall-ID: media-prack\r\nCSeq: 1 INVITE\r\nSupported: 100rel\r\nContact: <sip:a@client.invalid>\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n",
        ),
        &sdp("10.2.0.4", 12000),
    )
}

fn reply(request: &Message, status: u16, tag: &str, rseq: Option<u32>, with_body: bool) -> Message {
    let text = String::from_utf8(request.local_response(status, "Test Response").unwrap()).unwrap();
    let old = parse(&text)
        .transaction_fields()
        .unwrap()
        .to_tag
        .unwrap()
        .to_owned();
    let text = text.replace(&format!(";tag={old}"), &format!(";tag={tag}"));
    let contact = if matches!(request.start_line(), StartLine::Request { method, .. } if method == "INVITE")
    {
        format!("Contact: <{}>\r\n", uri(tag))
    } else {
        String::new()
    };
    let reliable = rseq
        .map(|rseq| format!("Require: 100rel\r\nRSeq: {rseq}\r\n"))
        .unwrap_or_default();
    let message = parse(&text.replace(
        "Content-Length:",
        &format!("{contact}{reliable}Content-Length:"),
    ));
    if with_body {
        with_sdp(message, &sdp("10.2.0.11", 14000))
    } else {
        message
    }
}

fn request(method: &str, tag: &str, cseq: u32, rseq: Option<u32>) -> Message {
    let rack = rseq
        .map(|rseq| format!("RAck: {rseq} 1 INVITE\r\n"))
        .unwrap_or_default();
    parse(&format!(
        "{method} {} SIP/2.0\r\nVia: SIP/2.0/UDP client.invalid:5061;branch=z9hG4bK-{method}-{tag}-{cseq}\r\nFrom: <sip:a@client.invalid>;tag=caller\r\nTo: <sip:100@sip.lab.invalid>;tag={tag}\r\nCall-ID: media-prack\r\nCSeq: {cseq} {method}\r\nRoute: <sip:127.0.0.1:5060;lr>\r\nMax-Forwards: 70\r\n{rack}Content-Length: 0\r\n\r\n",
        uri(tag)
    ))
}

fn media(actions: &[Action], phase: MediaPhase) -> Vec<MediaWork> {
    actions
        .iter()
        .filter_map(|action| match action {
            Action::Media(work) if work.phase == phase => Some(work.clone()),
            _ => None,
        })
        .collect()
}

fn one_media(actions: &[Action], phase: MediaPhase) -> MediaWork {
    let work = media(actions, phase);
    assert_eq!(work.len(), 1);
    work.into_iter().next().unwrap()
}

fn sent(actions: &[Action], peer: &str) -> Vec<Message> {
    actions
        .iter()
        .filter_map(|action| match action {
            Action::Send {
                peer: destination,
                bytes,
            } if *destination == addr(peer) => {
                Some(Message::parse_datagram(bytes, &ksip_sip::ParseLimits::default()).unwrap())
            }
            _ => None,
        })
        .collect()
}

fn response_to_caller(actions: &[Action], status: u16) -> Message {
    let responses: Vec<_> = sent(actions, CALLER).into_iter().filter(|message| matches!(message.start_line(), StartLine::Response { status: actual, .. } if *actual == status)).collect();
    assert_eq!(responses.len(), 1);
    responses.into_iter().next().unwrap()
}

fn complete(
    engine: &mut Engine,
    work: &MediaWork,
    result: Result<Vec<u8>, ()>,
    now: u64,
) -> Vec<Action> {
    engine.complete_media(
        work.id,
        work.revision,
        work.generation,
        work.phase,
        result,
        now,
    )
}

fn fixture() -> (Engine, Message, Message) {
    let mut engine = Engine::new(Config {
        advertised: addr("127.0.0.1:5060"),
        trusted_ingress: addr(CALLER),
        upstream: addr(A),
        alternate: Some(addr(B)),
        domain: "sip.lab.invalid".into(),
        target_domain: "asterisk-a.invalid".into(),
        max_transactions: 32,
    });
    engine.set_active_generation(7);
    assert!(engine.enable_fork_media());
    let incoming = engine.receive(invite(), addr(CALLER), 0);
    let (id, revision) = incoming
        .actions
        .iter()
        .find_map(|action| match action {
            Action::Route { id, revision, .. } => Some((*id, *revision)),
            _ => None,
        })
        .unwrap();
    let staged = engine.complete_route(
        id,
        revision,
        RouteDecision::Fork {
            uri: "sip:100@asterisk-a.invalid".into(),
            parallel: true,
        },
        10,
    );
    assert!(sent(&staged, A).is_empty() && sent(&staged, B).is_empty());
    let offers = media(&staged, MediaPhase::Offer);
    assert_eq!(offers.len(), 2);
    let mut emitted = Vec::new();
    for (index, offer) in offers.iter().enumerate() {
        emitted.extend(complete(
            &mut engine,
            offer,
            Ok(sdp("10.2.0.12", 30000 + 2 * index as u16)),
            11 + index as u64,
        ));
    }
    let mut a = sent(&emitted, A);
    let mut b = sent(&emitted, B);
    assert_eq!((a.len(), b.len()), (1, 1));
    assert_eq!(engine.quiescence_snapshot().pending_media, 0);
    (engine, a.remove(0), b.remove(0))
}

fn reject(engine: &mut Engine, message: Message, now: u64) {
    let before = engine.quiescence_snapshot();
    assert!(
        engine
            .receive(message, addr(CALLER), now)
            .actions
            .is_empty()
    );
    assert_eq!(engine.quiescence_snapshot(), before);
}

fn prack(engine: &mut Engine, tag: &str, peer: &str, cseq: u32, rseq: u32, now: u64) -> Message {
    let outcome = engine.receive(request("PRACK", tag, cseq, Some(rseq)), addr(CALLER), now);
    assert_eq!(outcome.actions.len(), 1);
    assert!(
        media(&outcome.actions, MediaPhase::Offer).is_empty()
            && media(&outcome.actions, MediaPhase::Answer).is_empty()
    );
    let mut messages = sent(&outcome.actions, peer);
    assert_eq!(messages.len(), 1);
    let forwarded = messages.remove(0);
    assert!(
        matches!(forwarded.start_line(), StartLine::Request { method, .. } if method == "PRACK")
    );
    assert!(forwarded.body().is_empty());
    let id = engine
        .emitted_transaction(flow::Endpoint::Udp(addr(peer)), &forwarded.serialize())
        .unwrap();
    assert_eq!(engine.transaction_generation(id), Some(7));
    forwarded
}

fn settle(engine: &mut Engine, actions: &[Action], now: u64) {
    let mut pending = media(actions, MediaPhase::Delete);
    while let Some(work) = pending.pop() {
        assert!(engine.fork_media_cleanup_current(&work));
        pending.extend(media(
            &complete(engine, &work, Ok(Vec::new()), now),
            MediaPhase::Delete,
        ));
        assert!(!engine.fork_media_cleanup_current(&work));
    }
}

fn stop_cancels(engine: &mut Engine, actions: &[Action], now: u64) {
    for peer in [A, B] {
        for message in sent(actions, peer) {
            if matches!(message.start_line(), StartLine::Request { method, .. } if method == "CANCEL")
            {
                engine.receive(reply(&message, 200, "cancel", None, false), addr(peer), now);
            }
        }
    }
}

fn finish_dialog(engine: &mut Engine, tag: &str, peer: &str, high_water: u32, now: u64) {
    let ack = engine.receive(request("ACK", tag, 1, None), addr(CALLER), now);
    assert_eq!(sent(&ack.actions, peer).len(), 1);
    let stale = engine.receive(request("BYE", tag, high_water, None), addr(CALLER), now + 1);
    response_to_caller(&stale.actions, 500);
    let bye = engine.receive(
        request("BYE", tag, high_water + 1, None),
        addr(CALLER),
        now + 2,
    );
    let forwarded = sent(&bye.actions, peer).remove(0);
    let done = engine.receive(
        reply(&forwarded, 200, tag, None, false),
        addr(peer),
        now + 3,
    );
    response_to_caller(&done.actions, 200);
    let delete = one_media(&done.actions, MediaPhase::Delete);
    assert_eq!(delete.to_tag.as_deref(), Some(tag));
    settle(engine, &done.actions, now + 3);
}

fn drain(engine: &mut Engine) {
    let expired = engine.tick(40_000);
    assert!(sent(&expired, CALLER).is_empty());
    settle(engine, &expired, 40_000);
    assert!(engine.quiescence_snapshot().is_quiescent());
    assert!(engine.tick(40_001).is_empty());
}

#[test]
fn bodyless_reliable_180_supports_equal_tag_sequences_without_media_or_cseq_replay() {
    let (mut engine, a, b) = fixture();
    response_to_caller(
        &engine
            .receive(reply(&a, 180, "a", Some(41), false), addr(A), 20)
            .actions,
        180,
    );
    response_to_caller(
        &engine
            .receive(reply(&b, 180, "b", Some(41), false), addr(B), 21)
            .actions,
        180,
    );
    engine.set_active_generation(8);
    let raw = request("PRACK", "a", 2, Some(41));
    reject(
        &mut engine,
        with_sdp(raw.clone(), &sdp("10.2.0.4", 12000)),
        22,
    );
    let metadata = parse(&String::from_utf8(raw.serialize()).unwrap().replace(
        "Content-Length:",
        "Content-Type: application/sdp\r\nContent-Length:",
    ));
    reject(&mut engine, metadata, 23);
    let sent_a = prack(&mut engine, "a", A, 2, 41, 24);
    let sent_b = prack(&mut engine, "b", B, 2, 41, 25);
    assert!(
        engine
            .receive(reply(&sent_a, 200, "a", None, true), addr(A), 26)
            .actions
            .is_empty()
    );
    response_to_caller(
        &engine
            .receive(reply(&sent_a, 200, "a", None, false), addr(A), 27)
            .actions,
        200,
    );
    response_to_caller(
        &engine
            .receive(reply(&sent_b, 200, "b", None, false), addr(B), 28)
            .actions,
        200,
    );
    response_to_caller(
        &engine
            .receive(reply(&a, 180, "a", Some(42), false), addr(A), 29)
            .actions,
        180,
    );
    let next_a = prack(&mut engine, "a", A, 3, 42, 30);
    response_to_caller(
        &engine
            .receive(reply(&next_a, 200, "a", None, false), addr(A), 31)
            .actions,
        200,
    );
    let staged_a = engine.receive(reply(&a, 200, "a", None, true), addr(A), 40);
    let answer_a = one_media(&staged_a.actions, MediaPhase::Answer);
    let winner = complete(&mut engine, &answer_a, Ok(sdp("10.2.0.12", 30000)), 41);
    response_to_caller(&winner, 200);
    stop_cancels(&mut engine, &winner, 42);
    let staged_b = engine.receive(reply(&b, 200, "b", None, true), addr(B), 43);
    let answer_b = one_media(&staged_b.actions, MediaPhase::Answer);
    let late = complete(&mut engine, &answer_b, Ok(sdp("10.2.0.12", 30002)), 44);
    response_to_caller(&late, 200);
    assert_eq!(
        engine
            .dialogs
            .iter()
            .filter(|dialog| dialog.media_ready)
            .count(),
        2
    );
    finish_dialog(&mut engine, "a", A, 3, 50);
    finish_dialog(&mut engine, "b", B, 2, 54);
    drain(&mut engine);
}

#[test]
fn early_sdp_learns_only_after_rewritten_send_and_replays_new_headers_without_new_relay_work() {
    let (mut engine, a, b) = fixture();
    let early = reply(&a, 183, "a", Some(41), true);
    let staged = engine.receive(early.clone(), addr(A), 20);
    let answer = one_media(&staged.actions, MediaPhase::Answer);
    assert!(sent(&staged.actions, CALLER).is_empty());
    reject(&mut engine, request("PRACK", "a", 2, Some(41)), 21);
    assert!(
        engine
            .receive(early.clone(), addr(A), 22)
            .actions
            .is_empty()
    );
    let rewritten = sdp("10.2.0.12", 30000);
    let ready = complete(&mut engine, &answer, Ok(rewritten.clone()), 23);
    let visible = response_to_caller(&ready, 183);
    assert_eq!(visible.body(), rewritten);
    assert_eq!(visible.header_values("rseq").collect::<Vec<_>>(), ["41"]);
    assert_eq!(visible.transaction_fields().unwrap().to_tag, Some("a"));
    assert_eq!(contact_target(&visible), Some(uri("a")));
    let duplicate = engine.receive(early, addr(A), 24);
    assert_eq!(duplicate.actions.len(), 1);
    assert_eq!(response_to_caller(&duplicate.actions, 183), visible);
    let forwarded = prack(&mut engine, "a", A, 2, 41, 25);
    let acknowledged = response_to_caller(
        &engine
            .receive(reply(&forwarded, 200, "a", None, false), addr(A), 26)
            .actions,
        200,
    );
    assert_eq!(
        response_to_caller(
            &engine
                .receive(request("PRACK", "a", 2, Some(41)), addr(CALLER), 27)
                .actions,
            200
        ),
        acknowledged
    );
    assert!(complete(&mut engine, &answer, Ok(sdp("10.2.0.12", 30002)), 28).is_empty());
    let next = engine.receive(reply(&a, 183, "a", Some(42), true), addr(A), 29);
    assert!(media(&next.actions, MediaPhase::Answer).is_empty());
    let next_visible = response_to_caller(&next.actions, 183);
    assert_eq!(next_visible.body(), rewritten);
    assert_eq!(
        next_visible.header_values("rseq").collect::<Vec<_>>(),
        ["42"]
    );
    let forwarded = prack(&mut engine, "a", A, 3, 42, 30);
    response_to_caller(
        &engine
            .receive(reply(&forwarded, 200, "a", None, false), addr(A), 31)
            .actions,
        200,
    );
    let final_response = engine.receive(reply(&a, 200, "a", None, true), addr(A), 32);
    assert!(media(&final_response.actions, MediaPhase::Answer).is_empty());
    assert_eq!(
        response_to_caller(&final_response.actions, 200).body(),
        rewritten
    );
    stop_cancels(&mut engine, &final_response.actions, 33);
    let failed_b = engine.receive(reply(&b, 487, "b", None, false), addr(B), 34);
    settle(&mut engine, &failed_b.actions, 34);
    finish_dialog(&mut engine, "a", A, 3, 40);
    drain(&mut engine);
}

#[test]
fn failed_or_expired_early_answer_never_learns_or_relearns_bodyless_prack() {
    for timeout in [false, true] {
        let (mut engine, a, b) = fixture();
        let early = reply(&a, 183, "a", Some(41), true);
        let staged = engine.receive(early.clone(), addr(A), 20);
        let answer = one_media(&staged.actions, MediaPhase::Answer);
        reject(&mut engine, request("PRACK", "a", 2, Some(41)), 21);
        let now = if timeout { 2020 } else { 22 };
        let failed = if timeout {
            engine.tick(now)
        } else {
            complete(&mut engine, &answer, Err(()), now)
        };
        assert!(failed.iter().any(|action| matches!(action, Action::MediaFailure { id, phase: MediaPhase::Answer, .. } if *id == answer.id)));
        assert!(
            sent(&failed, CALLER).is_empty(),
            "failed NG must expose no raw SDP"
        );
        let cleanup = one_media(&failed, MediaPhase::Delete);
        assert_eq!(cleanup.to_tag.as_deref(), Some("a"));
        assert_eq!(cleanup.relay_branch, answer.relay_branch);
        assert!(!engine.media_work_current(&answer, now));
        assert!(complete(&mut engine, &answer, Ok(sdp("10.2.0.12", 30000)), now + 1).is_empty());
        assert!(engine.receive(early, addr(A), now + 2).actions.is_empty());
        reject(&mut engine, request("PRACK", "a", 2, Some(41)), now + 3);
        engine.receive(reply(&a, 180, "a", Some(41), false), addr(A), now + 4);
        reject(&mut engine, request("PRACK", "a", 2, Some(41)), now + 5);
        response_to_caller(
            &engine
                .receive(reply(&b, 180, "b", Some(41), false), addr(B), now + 6)
                .actions,
            180,
        );
        prack(&mut engine, "b", B, 2, 41, now + 7);
    }
}

#[test]
fn cancelled_inflight_answer_cannot_authorize_new_prack_after_relay_completion() {
    let (mut engine, a, b) = fixture();
    let staged = engine.receive(reply(&a, 183, "a", Some(41), true), addr(A), 20);
    let answer = one_media(&staged.actions, MediaPhase::Answer);
    let cancelled = engine.receive(invite().derive_cancel().unwrap(), addr(CALLER), 21);
    stop_cancels(&mut engine, &cancelled.actions, 22);
    let rewritten = sdp("10.2.0.12", 30000);
    let completed = complete(&mut engine, &answer, Ok(rewritten.clone()), 23);
    for response in sent(&completed, CALLER) {
        assert_eq!(response.body(), rewritten);
    }
    reject(&mut engine, request("PRACK", "a", 2, Some(41)), 24);
    engine.receive(reply(&a, 180, "a", Some(41), false), addr(A), 25);
    reject(&mut engine, request("PRACK", "a", 2, Some(41)), 26);
    let ringing_b = engine.receive(reply(&b, 180, "b", Some(41), false), addr(B), 27);
    stop_cancels(&mut engine, &ringing_b.actions, 28);
    reject(&mut engine, request("PRACK", "b", 2, Some(41)), 29);
}

#[test]
fn postwinner_early_answer_and_retransmission_remain_suppressed_without_prack_learning() {
    let (mut engine, a, b) = fixture();
    let staged_a = engine.receive(reply(&a, 200, "a", None, true), addr(A), 20);
    let answer_a = one_media(&staged_a.actions, MediaPhase::Answer);
    let early_b = reply(&b, 183, "b", Some(41), true);
    let staged_b = engine.receive(early_b.clone(), addr(B), 21);
    let answer_b = one_media(&staged_b.actions, MediaPhase::Answer);
    reject(&mut engine, request("PRACK", "b", 2, Some(41)), 22);
    let winner = complete(&mut engine, &answer_a, Ok(sdp("10.2.0.12", 30000)), 23);
    response_to_caller(&winner, 200);
    stop_cancels(&mut engine, &winner, 24);
    let rewritten_b = sdp("10.2.0.12", 30002);
    let suppressed = complete(&mut engine, &answer_b, Ok(rewritten_b.clone()), 25);
    assert!(sent(&suppressed, CALLER).is_empty());
    assert!(media(&suppressed, MediaPhase::Answer).is_empty());
    let repeat = engine.receive(early_b, addr(B), 26);
    assert!(sent(&repeat.actions, CALLER).is_empty());
    assert!(media(&repeat.actions, MediaPhase::Answer).is_empty());
    reject(&mut engine, request("PRACK", "b", 2, Some(41)), 27);
    let late = engine.receive(reply(&b, 200, "b", None, true), addr(B), 28);
    assert!(media(&late.actions, MediaPhase::Answer).is_empty());
    assert_eq!(response_to_caller(&late.actions, 200).body(), rewritten_b);
    reject(&mut engine, request("PRACK", "b", 2, Some(41)), 29);
    finish_dialog(&mut engine, "a", A, 1, 30);
    finish_dialog(&mut engine, "b", B, 1, 34);
    drain(&mut engine);
}

#[test]
fn changed_reliable_sdp_is_not_hidden_by_stale_replay_or_a_new_relay_effect() {
    let (mut engine, a, _) = fixture();
    let staged = engine.receive(reply(&a, 183, "a", Some(41), true), addr(A), 20);
    let answer = one_media(&staged.actions, MediaPhase::Answer);
    complete(&mut engine, &answer, Ok(sdp("10.2.0.12", 30000)), 21);
    let acknowledged = prack(&mut engine, "a", A, 2, 41, 22);
    engine.receive(reply(&acknowledged, 200, "a", None, false), addr(A), 23);
    let changed = with_sdp(
        reply(&a, 183, "a", Some(42), false),
        &sdp("10.2.0.99", 14002),
    );
    let rejected = engine.receive(changed, addr(A), 24);
    assert!(sent(&rejected.actions, CALLER).is_empty());
    assert!(media(&rejected.actions, MediaPhase::Answer).is_empty());
    reject(&mut engine, request("PRACK", "a", 3, Some(42)), 25);
}
