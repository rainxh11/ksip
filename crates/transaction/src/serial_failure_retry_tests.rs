use crate::{Action, Config, Engine, RouteDecision};
use ksip_sip::{Message, ParseLimits, StartLine};
use std::net::SocketAddr;
fn addr(s: &str) -> SocketAddr {
    s.parse().unwrap()
}
fn ingress() -> SocketAddr {
    addr("127.0.0.1:5061")
}
fn first() -> SocketAddr {
    addr("127.0.0.1:5070")
}
fn second() -> SocketAddr {
    addr("127.0.0.1:5071")
}
fn engine() -> Engine {
    Engine::new(Config {
        advertised: addr("127.0.0.1:5060"),
        trusted_ingress: ingress(),
        upstream: first(),
        alternate: Some(second()),
        domain: "sip.lab.invalid".into(),
        target_domain: "asterisk-a.invalid".into(),
        max_transactions: 8,
    })
}
fn msg(s: &str) -> Message {
    Message::parse_datagram(s.as_bytes(), &ParseLimits::default()).unwrap()
}
fn invite(user: &str) -> Message {
    msg(&format!(
        "INVITE sip:{user}@sip.lab.invalid SIP/2.0\r\nVia: SIP/2.0/UDP client.invalid:5061;branch=z9hG4bK-fork\r\nFrom: <sip:a@client.invalid>;tag=caller\r\nTo: <sip:{user}@sip.lab.invalid>\r\nCall-ID: fork1\r\nCSeq: 1 INVITE\r\nMax-Forwards: 70\r\nContact: <sip:a@client.invalid>\r\nContent-Length: 0\r\n\r\n"
    ))
}
fn sent(action: &Action) -> Option<(SocketAddr, Message)> {
    match action {
        Action::Send { peer, bytes } => Some((
            *peer,
            Message::parse_datagram(bytes, &ParseLimits::default()).unwrap(),
        )),
        _ => None,
    }
}
fn requests(actions: &[Action], method: &str) -> Vec<(SocketAddr, Message)> {
    actions
        .iter()
        .filter_map(sent)
        .filter(
            |(_, m)| matches!(m.start_line(), StartLine::Request { method: m, .. } if m == method),
        )
        .collect()
}
fn statuses(actions: &[Action]) -> Vec<(SocketAddr, u16)> {
    actions
        .iter()
        .filter_map(sent)
        .filter_map(|(peer, m)| match m.start_line() {
            StartLine::Response { status, .. } => Some((peer, *status)),
            _ => None,
        })
        .collect()
}
fn begin(e: &mut Engine, user: &str, parallel: bool) -> Vec<(SocketAddr, Message)> {
    let out = e.receive(invite(user), ingress(), 0);
    let (id, revision) = out
        .actions
        .iter()
        .find_map(|a| match a {
            Action::Route { id, revision, .. } => Some((*id, *revision)),
            _ => None,
        })
        .unwrap();
    let actions = e.complete_route(
        id,
        revision,
        RouteDecision::Fork {
            uri: format!("sip:{user}@asterisk-a.invalid"),
            parallel,
        },
        1,
    );
    requests(&actions, "INVITE")
}
fn response(req: &Message, status: u16, reason: &str, tag: &str, contact: &str) -> Message {
    let wire = String::from_utf8(req.local_response(status, reason).unwrap()).unwrap();
    let parsed = msg(&wire);
    let current = parsed
        .transaction_fields()
        .unwrap()
        .to_tag
        .map(str::to_owned);
    let wire = if let Some(old) = current {
        wire.replace(&format!(";tag={old}"), &format!(";tag={tag}"))
    } else {
        wire
    };
    msg(&wire.replace(
        "Content-Length:",
        &format!("Contact: <{contact}>\r\nContent-Length:"),
    ))
}

#[test]
fn serial_failure_retry_is_opt_in_and_requires_an_eligible_profile() {
    for status in [408, 500] {
        let mut e = engine();
        let leg = begin(&mut e, "110", false).remove(0);
        let out = e.receive(
            response(&leg.1, status, "Failure", "a", "sip:110@a.invalid"),
            first(),
            10,
        );
        assert!(requests(&out.actions, "INVITE").is_empty());
        assert_eq!(statuses(&out.actions), vec![(ingress(), status)]);
    }
    assert!(
        !Engine::new_registered(addr("127.0.0.1:5060"), "sip.lab.invalid".into(), 8)
            .enable_serial_failure_retry()
    );
    let mut e = engine();
    let _ = begin(&mut e, "110", false);
    assert!(!e.enable_serial_failure_retry());
    let mut e = engine();
    assert!(e.enable_fork_media());
    assert!(!e.enable_serial_failure_retry());
    let mut e = engine();
    assert!(e.enable_serial_failure_retry());
    assert!(!e.enable_fork_media());
}

#[test]
fn matched_failures_retry_once_and_correlate_acks_and_late_finals() {
    for status in [408, 500, 503] {
        let mut e = engine();
        assert!(e.enable_serial_failure_retry());
        let leg = begin(&mut e, "110", false).remove(0);
        let final_response = response(&leg.1, status, "Failure", "a", "sip:110@a.invalid");
        let wrong_peer = e.receive(final_response.clone(), second(), 9);
        assert!(requests(&wrong_peer.actions, "INVITE").is_empty());
        let out = e.receive(final_response.clone(), first(), 10);
        assert_eq!(requests(&out.actions, "ACK").len(), 1);
        assert_eq!(requests(&out.actions, "ACK")[0].0, first());
        let next = requests(&out.actions, "INVITE");
        assert_eq!(next.len(), 1);
        assert_eq!(next[0].0, second());
        assert_ne!(
            leg.1.transaction_fields().unwrap().via.branch,
            next[0].1.transaction_fields().unwrap().via.branch
        );
        assert!(statuses(&out.actions).is_empty());
        let late = e.receive(final_response, first(), 11);
        assert!(requests(&late.actions, "INVITE").is_empty());
        assert_eq!(requests(&late.actions, "ACK").len(), 1);
        let failed = e.receive(
            response(&next[0].1, 486, "Busy Here", "b", "sip:110@b.invalid"),
            second(),
            12,
        );
        assert_eq!(requests(&failed.actions, "ACK").len(), 1);
        assert!(requests(&failed.actions, "INVITE").is_empty());
        assert_eq!(statuses(&failed.actions).len(), 1);
    }
}

#[test]
fn serial_retry_never_follows_denial_cancel_success_or_silent_timeout() {
    let mut e = engine();
    assert!(e.enable_serial_failure_retry());
    let leg = begin(&mut e, "110", false).remove(0);
    let denied = e.receive(
        response(&leg.1, 403, "Forbidden", "a", "sip:110@a.invalid"),
        first(),
        10,
    );
    assert!(requests(&denied.actions, "INVITE").is_empty());
    assert_eq!(statuses(&denied.actions), vec![(ingress(), 403)]);
    let mut e = engine();
    assert!(e.enable_serial_failure_retry());
    let leg = begin(&mut e, "110", false).remove(0);
    e.receive(invite("110").derive_cancel().unwrap(), ingress(), 2);
    let cancelled = e.receive(
        response(&leg.1, 500, "Failure", "a", "sip:110@a.invalid"),
        first(),
        10,
    );
    assert!(requests(&cancelled.actions, "INVITE").is_empty());
    let mut e = engine();
    assert!(e.enable_serial_failure_retry());
    let leg = begin(&mut e, "110", false).remove(0);
    e.receive(
        response(&leg.1, 200, "OK", "a", "sip:110@a.invalid"),
        first(),
        10,
    );
    let late = e.receive(
        response(&leg.1, 500, "Failure", "a", "sip:110@a.invalid"),
        first(),
        11,
    );
    assert!(requests(&late.actions, "INVITE").is_empty());
    let mut e = engine();
    assert!(e.enable_serial_failure_retry());
    begin(&mut e, "110", false);
    let timeout = e.tick(32_000);
    assert!(
        requests(&timeout, "INVITE")
            .iter()
            .all(|(peer, _)| *peer != second())
    );
    assert!(statuses(&timeout).iter().any(|(_, code)| *code == 408));
}

#[test]
fn opt_in_does_not_change_parallel_forking() {
    let mut e = engine();
    assert!(e.enable_serial_failure_retry());
    let legs = begin(&mut e, "110", true);
    assert_eq!(legs.len(), 2);
    let result = e.receive(
        response(&legs[0].1, 500, "Failure", "a", "sip:110@a.invalid"),
        legs[0].0,
        10,
    );
    assert!(requests(&result.actions, "INVITE").is_empty());
    assert!(statuses(&result.actions).is_empty());
}
