//! Fake-clock UDP PRACK through the actual authorized two-branch transaction paths.
use ksip_sip::{Message, ParseLimits, StartLine};
use ksip_transaction::flow::Endpoint;
use ksip_transaction::{Action, Config, Engine, RouteDecision, TransactionId};
use std::net::SocketAddr;

const CALLER: &str = "127.0.0.1:5061";
const A: &str = "127.0.0.1:5070";
const B: &str = "127.0.0.1:5071";
const URI_A: &str = "sip:100@a.invalid";
const URI_B: &str = "sip:100@b.invalid";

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
    assert!(wire.contains(from));
    parse(&wire.replace(from, to))
}

fn invite() -> Message {
    parse(
        "INVITE sip:100@sip.lab.invalid SIP/2.0\r\nVia: SIP/2.0/UDP client.invalid:5061;branch=z9hG4bK-original\r\nFrom: <sip:a@client.invalid>;tag=caller\r\nTo: <sip:100@sip.lab.invalid>\r\nCall-ID: prack-fork\r\nCSeq: 1 INVITE\r\nSupported: 100rel\r\nContact: <sip:a@client.invalid>\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n",
    )
}

fn response(request: &Message, status: u16, tag: &str, contact: &str) -> Message {
    let wire = String::from_utf8(request.local_response(status, "Test Response").unwrap()).unwrap();
    let generated = parse(&wire)
        .transaction_fields()
        .unwrap()
        .to_tag
        .unwrap()
        .to_owned();
    let wire = wire.replace(&format!(";tag={generated}"), &format!(";tag={tag}"));
    let invite =
        matches!(request.start_line(), StartLine::Request { method, .. } if method == "INVITE");
    parse(&if invite {
        wire.replace(
            "Content-Length:",
            &format!("Contact: <{contact}>\r\nContent-Length:"),
        )
    } else {
        wire
    })
}

fn reliable(request: &Message, tag: &str, contact: &str, rseq: u32) -> Message {
    changed(
        &response(request, 183, tag, contact),
        "Content-Length:",
        &format!("Require: 100rel\r\nRSeq: {rseq}\r\nContent-Length:"),
    )
}

fn dialog_request(
    method: &str,
    tag: &str,
    uri: &str,
    cseq: u32,
    branch: &str,
    rseq: Option<u32>,
) -> Message {
    let rack = rseq
        .map(|rseq| format!("RAck: {rseq} 1 INVITE\r\n"))
        .unwrap_or_default();
    parse(&format!(
        "{method} {uri} SIP/2.0\r\nVia: SIP/2.0/UDP client.invalid:5061;branch={branch}\r\nFrom: <sip:a@client.invalid>;tag=caller\r\nTo: <sip:100@sip.lab.invalid>;tag={tag}\r\nCall-ID: prack-fork\r\nCSeq: {cseq} {method}\r\nRoute: <sip:127.0.0.1:5060;lr>\r\nMax-Forwards: 70\r\n{rack}Content-Length: 0\r\n\r\n"
    ))
}

fn prack(tag: &str, uri: &str, cseq: u32, rseq: u32) -> Message {
    dialog_request(
        "PRACK",
        tag,
        uri,
        cseq,
        &format!("z9hG4bK-prack-{tag}-{cseq}"),
        Some(rseq),
    )
}

fn sends(actions: &[Action]) -> Vec<(SocketAddr, Message)> {
    actions
        .iter()
        .filter_map(|action| match action {
            Action::Send { peer, bytes } => Some((
                *peer,
                Message::parse_datagram(bytes, &ParseLimits::default()).unwrap(),
            )),
            _ => None,
        })
        .collect()
}

fn requests(actions: &[Action], method: &str) -> Vec<(SocketAddr, Message)> {
    sends(actions).into_iter().filter(|(_, message)| matches!(message.start_line(), StartLine::Request { method: actual, .. } if actual == method)).collect()
}

fn responses(actions: &[Action]) -> Vec<Message> {
    sends(actions)
        .into_iter()
        .filter_map(|(peer, message)| {
            (peer == addr(CALLER) && matches!(message.start_line(), StartLine::Response { .. }))
                .then_some(message)
        })
        .collect()
}

fn only_request(actions: &[Action], method: &str, peer: &str) -> Message {
    let requests = requests(actions, method);
    assert_eq!(requests.len(), 1, "expected one {method}");
    assert_eq!(requests[0].0, addr(peer));
    requests.into_iter().next().unwrap().1
}

fn only_response(actions: &[Action], status: u16) -> Message {
    let responses = responses(actions);
    assert_eq!(responses.len(), 1);
    assert!(
        matches!(responses[0].start_line(), StartLine::Response { status: actual, .. } if *actual == status)
    );
    responses.into_iter().next().unwrap()
}

fn start(decision: RouteDecision) -> (Engine, Vec<(SocketAddr, Message)>) {
    let mut engine = Engine::new(Config {
        advertised: addr("127.0.0.1:5060"),
        trusted_ingress: addr(CALLER),
        upstream: addr(A),
        alternate: Some(addr(B)),
        domain: "sip.lab.invalid".into(),
        target_domain: "asterisk-a.invalid".into(),
        max_transactions: 16,
    });
    engine.set_active_generation(7);
    let initial = engine.receive(invite(), addr(CALLER), 0);
    let (id, revision) = initial
        .actions
        .iter()
        .find_map(|action| match action {
            Action::Route { id, revision, .. } => Some((*id, *revision)),
            _ => None,
        })
        .unwrap();
    let actions = engine.complete_route(id, revision, decision, 10);
    let legs = requests(&actions, "INVITE");
    assert!(
        actions
            .iter()
            .all(|action| !matches!(action, Action::Route { .. } | Action::Media(_)))
    );
    (engine, legs)
}

fn parallel() -> (Engine, Message, Message) {
    let (engine, legs) = start(RouteDecision::Fork {
        uri: "sip:100@asterisk-a.invalid".into(),
        parallel: true,
    });
    assert_eq!(legs.len(), 2);
    let a = legs
        .iter()
        .find(|(peer, _)| *peer == addr(A))
        .unwrap()
        .1
        .clone();
    let b = legs
        .iter()
        .find(|(peer, _)| *peer == addr(B))
        .unwrap()
        .1
        .clone();
    assert_ne!(
        a.transaction_fields().unwrap().via.branch,
        b.transaction_fields().unwrap().via.branch
    );
    (engine, a, b)
}

fn learn(
    engine: &mut Engine,
    request: &Message,
    peer: &str,
    tag: &str,
    uri: &str,
    rseq: u32,
    now: u64,
) {
    let observed = engine.receive(reliable(request, tag, uri, rseq), addr(peer), now);
    let forwarded = only_response(&observed.actions, 183);
    assert_eq!(forwarded.transaction_fields().unwrap().to_tag, Some(tag));
}

fn accept(engine: &mut Engine, request: Message, peer: &str, now: u64) -> (TransactionId, Message) {
    let outcome = engine.receive(request, addr(CALLER), now);
    assert!(outcome.handled);
    assert!(
        outcome
            .actions
            .iter()
            .all(|action| !matches!(action, Action::Route { .. }))
    );
    let forwarded = only_request(&outcome.actions, "PRACK", peer);
    assert_eq!(outcome.actions.len(), 1);
    assert!(forwarded.header_values("route").next().is_none());
    let id = engine
        .emitted_transaction(Endpoint::Udp(addr(peer)), &forwarded.serialize())
        .unwrap();
    assert_eq!(engine.transaction_generation(id), Some(7));
    (id, forwarded)
}

fn reject(engine: &mut Engine, request: Message, now: u64) {
    let before = engine.quiescence_snapshot();
    assert!(
        engine
            .receive(request, addr(CALLER), now)
            .actions
            .is_empty()
    );
    assert_eq!(engine.quiescence_snapshot(), before);
}

fn finish_leg(engine: &mut Engine, tag: &str, uri: &str, peer: &str, high_water: u32, now: u64) {
    let ack = dialog_request("ACK", tag, uri, 1, &format!("z9hG4bK-ack-{tag}"), None);
    only_request(&engine.receive(ack, addr(CALLER), now).actions, "ACK", peer);
    let stale = dialog_request(
        "BYE",
        tag,
        uri,
        high_water,
        &format!("z9hG4bK-stale-{tag}"),
        None,
    );
    only_response(&engine.receive(stale, addr(CALLER), now + 1).actions, 500);
    let bye = dialog_request(
        "BYE",
        tag,
        uri,
        high_water + 1,
        &format!("z9hG4bK-bye-{tag}"),
        None,
    );
    let forwarded = only_request(
        &engine.receive(bye, addr(CALLER), now + 2).actions,
        "BYE",
        peer,
    );
    only_response(
        &engine
            .receive(response(&forwarded, 200, tag, uri), addr(peer), now + 3)
            .actions,
        200,
    );
}

fn stop_cancels(engine: &mut Engine, actions: &[Action], now: u64) {
    for (peer, request) in requests(actions, "CANCEL") {
        engine.receive(
            response(&request, 200, "cancel", "sip:100@unused.invalid"),
            peer,
            now,
        );
    }
}

fn drain(engine: &mut Engine, now: u64) {
    assert!(engine.tick(now).is_empty());
    assert!(engine.quiescence_snapshot().is_quiescent());
    assert!(engine.live_generations().is_empty());
    assert_eq!(engine.next_deadline(), None);
}

#[test]
fn parallel_equal_rseq_and_cseq_stay_independent_through_late_success_and_dialog_drain() {
    let (mut engine, a, b) = parallel();
    learn(&mut engine, &a, A, "a", URI_A, 41, 20);
    learn(&mut engine, &b, B, "b", URI_B, 41, 21);
    engine.set_active_generation(8);
    let original_a = prack("a", URI_A, 2, 41);
    let original_b = prack("b", URI_B, 2, 41);
    let (id_a, sent_a) = accept(&mut engine, original_a.clone(), A, 22);
    let altered_a = changed(&changed(&original_a, ";tag=a", ";tag=b"), URI_A, URI_B);
    reject(&mut engine, altered_a.clone(), 23);
    let (id_b, sent_b) = accept(&mut engine, original_b.clone(), B, 24);
    assert_ne!(id_a, id_b);
    assert_ne!(
        sent_a.transaction_fields().unwrap().via.branch,
        sent_b.transaction_fields().unwrap().via.branch
    );
    assert!(
        engine
            .receive(response(&sent_a, 200, "a", URI_A), addr(B), 25)
            .actions
            .is_empty()
    );
    assert!(
        engine
            .receive(response(&sent_b, 200, "b", URI_B), addr(A), 26)
            .actions
            .is_empty()
    );
    let reply_a = only_response(
        &engine
            .receive(response(&sent_a, 200, "a", URI_A), addr(A), 27)
            .actions,
        200,
    );
    let reply_b = only_response(
        &engine
            .receive(response(&sent_b, 200, "b", URI_B), addr(B), 28)
            .actions,
        200,
    );
    reject(&mut engine, altered_a, 29);
    assert_eq!(
        only_response(&engine.receive(original_a, addr(CALLER), 30).actions, 200),
        reply_a
    );
    assert_eq!(
        only_response(&engine.receive(original_b, addr(CALLER), 31).actions, 200),
        reply_b
    );
    let cached = only_response(&engine.receive(invite(), addr(CALLER), 32).actions, 183);
    assert_eq!(cached.transaction_fields().unwrap().cseq_method, "INVITE");
    learn(&mut engine, &a, A, "a", URI_A, 42, 33);
    let (_, next_a) = accept(&mut engine, prack("a", URI_A, 3, 42), A, 34);
    only_response(
        &engine
            .receive(response(&next_a, 200, "a", URI_A), addr(A), 35)
            .actions,
        200,
    );
    let winner = engine.receive(response(&a, 200, "a", URI_A), addr(A), 40);
    only_response(&winner.actions, 200);
    stop_cancels(&mut engine, &winner.actions, 41);
    only_response(
        &engine
            .receive(response(&b, 200, "b", URI_B), addr(B), 42)
            .actions,
        200,
    );
    assert_eq!(engine.quiescence_snapshot().dialogs, 2);
    finish_leg(&mut engine, "a", URI_A, A, 3, 43);
    finish_leg(&mut engine, "b", URI_B, B, 2, 47);
    drain(&mut engine, 40_000);
}

#[test]
fn same_early_tag_on_distinct_branches_is_ambiguous_even_with_distinct_contacts() {
    let (mut engine, a, b) = parallel();
    learn(&mut engine, &a, A, "shared", URI_A, 41, 20);
    learn(&mut engine, &b, B, "shared", URI_B, 41, 21);
    reject(&mut engine, prack("shared", URI_A, 2, 41), 22);
    reject(&mut engine, prack("shared", URI_B, 2, 41), 23);
    assert_eq!(engine.quiescence_snapshot().transactions, 2);
    engine.receive(response(&a, 486, "shared", URI_A), addr(A), 24);
    let final_response = engine.receive(response(&b, 486, "shared", URI_B), addr(B), 25);
    let final_response = only_response(&final_response.actions, 486);
    let tag = final_response.transaction_fields().unwrap().to_tag.unwrap();
    engine.receive(
        dialog_request("ACK", tag, URI_A, 1, "z9hG4bK-original", None),
        addr(CALLER),
        26,
    );
    drain(&mut engine, 40_000);
}

#[test]
fn changed_tag_cannot_be_reintroduced_by_sibling_in_either_arrival_order() {
    for sibling_first in [true, false] {
        let (mut engine, a, b) = parallel();
        learn(&mut engine, &a, A, "a", URI_A, 41, 20);
        if sibling_first {
            learn(&mut engine, &b, B, "shared", URI_B, 41, 21);
        }
        // A second tag on A has the same URI and sequences as B. Remembering
        // only A's original tag must never let B claim this early dialog.
        learn(&mut engine, &a, A, "shared", URI_B, 41, 22);
        if !sibling_first {
            learn(&mut engine, &b, B, "shared", URI_B, 41, 23);
        }
        reject(&mut engine, prack("shared", URI_B, 2, 41), 24);
        reject(&mut engine, prack("a", URI_A, 2, 41), 25);
        assert_eq!(engine.quiescence_snapshot().transactions, 2);
    }
}

#[test]
fn previously_distinct_sibling_survives_an_unrelated_tag_change() {
    let (mut engine, a, b) = parallel();
    learn(&mut engine, &a, A, "a", URI_A, 41, 20);
    learn(&mut engine, &b, B, "b", URI_B, 41, 21);
    learn(&mut engine, &a, A, "other", URI_A, 41, 22);
    learn(&mut engine, &b, B, "b", URI_B, 41, 23);
    reject(&mut engine, prack("a", URI_A, 2, 41), 24);
    accept(&mut engine, prack("b", URI_B, 2, 41), B, 25);
}

#[test]
fn learned_pracks_cross_group_cancel_and_aggregate_finals_without_replacing_invite_result() {
    let (mut engine, a, b) = parallel();
    learn(&mut engine, &a, A, "a", URI_A, 41, 20);
    learn(&mut engine, &b, B, "b", URI_B, 41, 21);
    let cancelled = engine.receive(invite().derive_cancel().unwrap(), addr(CALLER), 22);
    assert_eq!(requests(&cancelled.actions, "CANCEL").len(), 2);
    only_response(&cancelled.actions, 200);
    stop_cancels(&mut engine, &cancelled.actions, 23);
    engine.receive(reliable(&a, "a", URI_A, 42), addr(A), 24);
    reject(&mut engine, prack("a", URI_A, 3, 42), 25);
    let (_, sent_a) = accept(&mut engine, prack("a", URI_A, 2, 41), A, 26);
    let (_, sent_b) = accept(&mut engine, prack("b", URI_B, 2, 41), B, 27);
    engine.receive(response(&a, 487, "a", URI_A), addr(A), 28);
    let final_response = only_response(
        &engine
            .receive(response(&b, 487, "b", URI_B), addr(B), 29)
            .actions,
        487,
    );
    only_response(
        &engine
            .receive(response(&sent_a, 200, "a", URI_A), addr(A), 30)
            .actions,
        200,
    );
    only_response(
        &engine
            .receive(response(&sent_b, 200, "b", URI_B), addr(B), 31)
            .actions,
        200,
    );
    assert_eq!(
        only_response(&engine.receive(invite(), addr(CALLER), 32).actions, 487),
        final_response
    );
    let tag = final_response.transaction_fields().unwrap().to_tag.unwrap();
    engine.receive(
        dialog_request("ACK", tag, URI_A, 1, "z9hG4bK-original", None),
        addr(CALLER),
        33,
    );
    drain(&mut engine, 40_000);
}

#[test]
fn suppressed_postwinner_provisional_cannot_learn_prack_or_advance_late_dialog_cseq() {
    let (mut engine, a, b) = parallel();
    learn(&mut engine, &a, A, "a", URI_A, 41, 20);
    let winner = engine.receive(response(&a, 200, "a", URI_A), addr(A), 21);
    only_response(&winner.actions, 200);
    stop_cancels(&mut engine, &winner.actions, 22);
    let suppressed = engine.receive(reliable(&b, "b", URI_B, 41), addr(B), 23);
    assert!(responses(&suppressed.actions).is_empty());
    stop_cancels(&mut engine, &suppressed.actions, 24);
    reject(&mut engine, prack("b", URI_B, 2, 41), 25);
    let (_, pending) = accept(&mut engine, prack("a", URI_A, 2, 41), A, 26);
    only_response(
        &engine
            .receive(response(&pending, 200, "a", URI_A), addr(A), 27)
            .actions,
        200,
    );
    only_response(
        &engine
            .receive(response(&b, 200, "b", URI_B), addr(B), 28)
            .actions,
        200,
    );
    finish_leg(&mut engine, "a", URI_A, A, 2, 30);
    finish_leg(&mut engine, "b", URI_B, B, 1, 34);
    drain(&mut engine, 40_000);
}

#[test]
fn normal_single_target_relay_with_group_configured_keeps_its_own_prack_route() {
    let (mut engine, legs) = start(RouteDecision::Relay {
        uri: "sip:100@asterisk-a.invalid".into(),
    });
    assert_eq!(legs.len(), 1);
    let a = &legs[0].1;
    assert!(
        engine
            .receive(reliable(a, "b", URI_B, 41), addr(B), 20)
            .actions
            .is_empty()
    );
    reject(&mut engine, prack("b", URI_B, 2, 41), 21);
    learn(&mut engine, a, A, "a", URI_A, 41, 22);
    engine.set_active_generation(8);
    let (_, forwarded) = accept(&mut engine, prack("a", URI_A, 2, 41), A, 23);
    only_response(
        &engine
            .receive(response(&forwarded, 200, "a", URI_A), addr(A), 24)
            .actions,
        200,
    );
    only_response(
        &engine
            .receive(response(a, 200, "a", URI_A), addr(A), 25)
            .actions,
        200,
    );
    finish_leg(&mut engine, "a", URI_A, A, 2, 26);
    drain(&mut engine, 40_000);
}

#[test]
fn serial_failover_preserves_old_outstanding_prack_and_alternate_with_same_sequence_numbers() {
    let (mut engine, legs) = start(RouteDecision::Fork {
        uri: "sip:100@asterisk-a.invalid".into(),
        parallel: false,
    });
    assert_eq!(legs.len(), 1);
    let a = &legs[0].1;
    learn(&mut engine, a, A, "a", URI_A, 41, 20);
    engine.set_active_generation(8);
    let unavailable = response(a, 503, "a", URI_A);
    let failed = engine.receive(unavailable.clone(), addr(A), 21);
    let b = only_request(&failed.actions, "INVITE", B);
    assert!(responses(&failed.actions).is_empty());
    let (_, old) = accept(&mut engine, prack("a", URI_A, 2, 41), A, 22);
    learn(&mut engine, &b, B, "b", URI_B, 41, 23);
    let (_, next) = accept(&mut engine, prack("b", URI_B, 2, 41), B, 24);
    only_response(
        &engine
            .receive(response(&old, 200, "a", URI_A), addr(A), 25)
            .actions,
        200,
    );
    only_response(
        &engine
            .receive(response(&next, 200, "b", URI_B), addr(B), 26)
            .actions,
        200,
    );
    assert!(requests(&engine.receive(unavailable, addr(A), 27).actions, "INVITE").is_empty());
    only_response(
        &engine
            .receive(response(&b, 200, "b", URI_B), addr(B), 28)
            .actions,
        200,
    );
    only_response(
        &engine
            .receive(response(a, 200, "a", URI_A), addr(A), 29)
            .actions,
        200,
    );
    finish_leg(&mut engine, "a", URI_A, A, 2, 30);
    finish_leg(&mut engine, "b", URI_B, B, 2, 34);
    drain(&mut engine, 40_000);
}

#[test]
fn authorized_redirect_routes_independent_early_pracks_to_the_original_and_replacement_peers() {
    let (mut engine, legs) = start(RouteDecision::Redirect {
        uri: "sip:100@asterisk-a.invalid".into(),
    });
    assert_eq!(legs.len(), 1);
    let a = &legs[0].1;
    learn(&mut engine, a, A, "a", URI_A, 41, 20);
    let target = "sip:100@127.0.0.1:5071";
    let moved = engine.receive(response(a, 302, "a", target), addr(A), 21);
    let b = only_request(&moved.actions, "INVITE", B);
    assert!(responses(&moved.actions).is_empty());
    let (_, old) = accept(&mut engine, prack("a", URI_A, 2, 41), A, 22);
    learn(&mut engine, &b, B, "b", target, 41, 23);
    let (_, next) = accept(&mut engine, prack("b", target, 2, 41), B, 24);
    only_response(
        &engine
            .receive(response(&old, 200, "a", URI_A), addr(A), 25)
            .actions,
        200,
    );
    only_response(
        &engine
            .receive(response(&next, 200, "b", target), addr(B), 26)
            .actions,
        200,
    );
    only_response(
        &engine
            .receive(response(&b, 200, "b", target), addr(B), 27)
            .actions,
        200,
    );
    finish_leg(&mut engine, "b", target, B, 2, 28);
    drain(&mut engine, 40_000);
}
