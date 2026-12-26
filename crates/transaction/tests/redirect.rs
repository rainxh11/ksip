use ksip_sip::{Message, ParseLimits, StartLine};
use ksip_transaction::{Action, Config, Engine, RouteDecision};
use std::net::SocketAddr;

fn addr(s: &str) -> SocketAddr {
    s.parse().unwrap()
}
fn caller() -> SocketAddr {
    addr("127.0.0.1:5061")
}
fn primary() -> SocketAddr {
    addr("127.0.0.1:5070")
}
fn alternate() -> SocketAddr {
    addr("127.0.0.1:5071")
}
fn engine(has_alternate: bool) -> Engine {
    Engine::new(Config {
        advertised: addr("127.0.0.1:5060"),
        trusted_ingress: caller(),
        upstream: primary(),
        alternate: has_alternate.then(alternate),
        domain: "sip.lab.invalid".into(),
        target_domain: "asterisk-a.invalid".into(),
        max_transactions: 8,
    })
}
fn msg(s: &str) -> Message {
    Message::parse_datagram(s.as_bytes(), &ParseLimits::default()).unwrap()
}
fn invite() -> Message {
    msg(
        "INVITE sip:100@sip.lab.invalid SIP/2.0\r\nVia: SIP/2.0/UDP client.invalid:5061;branch=z9hG4bK-redirect\r\nFrom: <sip:a@client.invalid>;tag=caller\r\nTo: <sip:100@sip.lab.invalid>\r\nCall-ID: redirect-1\r\nCSeq: 1 INVITE\r\nMax-Forwards: 70\r\nContact: <sip:a@client.invalid>\r\nContent-Length: 0\r\n\r\n",
    )
}
fn sends(actions: &[Action]) -> Vec<(SocketAddr, Message)> {
    actions
        .iter()
        .filter_map(|a| match a {
            Action::Send { peer, bytes } => Some((
                *peer,
                Message::parse_datagram(bytes, &ParseLimits::default()).unwrap(),
            )),
            _ => None,
        })
        .collect()
}
fn requests(actions: &[Action], method: &str) -> Vec<(SocketAddr, Message)> {
    sends(actions).into_iter().filter(|(_, m)| matches!(m.start_line(), StartLine::Request { method: actual, .. } if actual == method)).collect()
}
fn responses(actions: &[Action]) -> Vec<Message> {
    sends(actions)
        .into_iter()
        .filter_map(|(peer, m)| {
            (peer == caller() && matches!(m.start_line(), StartLine::Response { .. })).then_some(m)
        })
        .collect()
}
fn status(m: &Message) -> u16 {
    match m.start_line() {
        StartLine::Response { status, .. } => *status,
        _ => panic!("expected response"),
    }
}
fn begin(e: &mut Engine, decision: RouteDecision) -> Vec<Action> {
    let result = e.receive(invite(), caller(), 0);
    let (id, revision) = result
        .actions
        .iter()
        .find_map(|a| match a {
            Action::Route { id, revision, .. } => Some((*id, *revision)),
            _ => None,
        })
        .unwrap();
    e.complete_route(id, revision, decision, 1)
}
fn redirect() -> RouteDecision {
    RouteDecision::Redirect {
        uri: "sip:100@asterisk-a.invalid".into(),
    }
}
fn reply(req: &Message, code: u16, extra: &str) -> Message {
    let wire = String::from_utf8(req.local_response(code, "Test").unwrap()).unwrap();
    msg(&wire.replace(
        "Content-Length: 0\r\n\r\n",
        &format!("{extra}Content-Length: 0\r\n\r\n"),
    ))
}
fn contact() -> &'static str {
    "Contact: <sip:100@127.0.0.1:5071>\r\n"
}
fn start_redirect(e: &mut Engine) -> (Message, Message) {
    let first = requests(&begin(e, redirect()), "INVITE");
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].0, primary());
    let moved = reply(&first[0].1, 302, contact());
    let out = e.receive(moved.clone(), primary(), 10);
    assert!(responses(&out.actions).is_empty());
    let ack = requests(&out.actions, "ACK");
    assert_eq!(ack.len(), 1);
    assert_eq!(ack[0].0, primary());
    let next = requests(&out.actions, "INVITE");
    assert_eq!(next.len(), 1);
    assert_eq!(next[0].0, alternate());
    assert!(
        matches!(next[0].1.start_line(), StartLine::Request { uri, .. } if uri == "sip:100@127.0.0.1:5071")
    );
    assert_ne!(
        first[0].1.transaction_fields().unwrap().via.branch,
        next[0].1.transaction_fields().unwrap().via.branch
    );
    let duplicate = e.receive(moved, primary(), 11);
    assert_eq!(requests(&duplicate.actions, "ACK").len(), 1);
    assert!(requests(&duplicate.actions, "INVITE").is_empty());
    (first[0].1.clone(), next[0].1.clone())
}

#[test]
fn redirected_busy_is_cached_without_relaunch() {
    let mut e = engine(true);
    let (_, next) = start_redirect(&mut e);
    let result = e.receive(reply(&next, 486, ""), alternate(), 12);
    assert_eq!(requests(&result.actions, "ACK").len(), 1);
    let finals = responses(&result.actions);
    assert_eq!(finals.len(), 1);
    assert_eq!(status(&finals[0]), 486);
    let replay = e.receive(invite(), caller(), 13);
    assert!(requests(&replay.actions, "INVITE").is_empty());
    assert_eq!(
        responses(&replay.actions)[0].serialize(),
        finals[0].serialize()
    );
}

#[test]
fn invalid_redirects_are_clean_cached_502() {
    for headers in [
        "",
        "Contact: <sip:101@127.0.0.1:5071>\r\n",
        "Contact: <sip:100@127.0.0.1:5072>\r\n",
        "Contact: <sip:100@127.0.0.1:5071;transport=tcp>\r\n",
        "Contact: <sip:100@127.0.0.1:5071>, <sip:100@127.0.0.1:5071>\r\n",
    ] {
        let mut e = engine(true);
        let first = requests(&begin(&mut e, redirect()), "INVITE").remove(0).1;
        let bad = reply(
            &first,
            302,
            &format!("{headers}X-Downstream-Secret: leak\r\n"),
        );
        let result = e.receive(bad, primary(), 10);
        assert!(
            requests(&result.actions, "INVITE").is_empty(),
            "{headers:?}"
        );
        assert_eq!(requests(&result.actions, "ACK").len(), 1);
        let finals = responses(&result.actions);
        assert_eq!(finals.len(), 1);
        assert_eq!(status(&finals[0]), 502);
        let wire = String::from_utf8(finals[0].serialize())
            .unwrap()
            .to_ascii_lowercase();
        assert!(!wire.contains("contact:"));
        assert!(!wire.contains("leak"));
        assert_eq!(
            responses(&e.receive(invite(), caller(), 11).actions)[0].serialize(),
            finals[0].serialize()
        );
    }
}

#[test]
fn second_redirect_fails_closed_and_is_cached() {
    let mut e = engine(true);
    let (_, next) = start_redirect(&mut e);
    let out = e.receive(reply(&next, 302, contact()), alternate(), 12);
    assert_eq!(requests(&out.actions, "ACK").len(), 1);
    assert!(requests(&out.actions, "INVITE").is_empty());
    let finals = responses(&out.actions);
    assert_eq!(finals.len(), 1);
    assert_eq!(status(&finals[0]), 502);
    assert!(
        !String::from_utf8(finals[0].serialize())
            .unwrap()
            .to_ascii_lowercase()
            .contains("contact:")
    );
    assert_eq!(
        responses(&e.receive(invite(), caller(), 13).actions)[0].serialize(),
        finals[0].serialize()
    );
}

#[test]
fn serial_fork_does_not_follow_redirect_and_invalid_policy_is_denied() {
    let mut e = engine(true);
    let first = requests(
        &begin(
            &mut e,
            RouteDecision::Fork {
                uri: "sip:100@asterisk-a.invalid".into(),
                parallel: false,
            },
        ),
        "INVITE",
    )
    .remove(0)
    .1;
    let out = e.receive(reply(&first, 302, contact()), primary(), 10);
    assert!(requests(&out.actions, "INVITE").is_empty());
    assert_eq!(status(&responses(&out.actions)[0]), 302);
    for uri in ["sip:101@asterisk-a.invalid", "sip:100@other.invalid"] {
        let mut e = engine(true);
        let out = begin(&mut e, RouteDecision::Redirect { uri: uri.into() });
        assert!(requests(&out, "INVITE").is_empty());
        assert_eq!(status(&responses(&out)[0]), 403);
    }
}

#[test]
fn missing_alternate_is_rejected_before_any_upstream_send() {
    let mut e = engine(false);
    let out = begin(&mut e, redirect());
    assert!(sends(&out).iter().all(|(peer, _)| *peer == caller()));
    let finals = responses(&out);
    assert_eq!(finals.len(), 1);
    assert_eq!(status(&finals[0]), 503);
    let replay = e.receive(invite(), caller(), 2);
    assert!(
        sends(&replay.actions)
            .iter()
            .all(|(peer, _)| *peer == caller())
    );
    assert_eq!(responses(&replay.actions).len(), 1);
    assert_eq!(
        responses(&replay.actions)[0].serialize(),
        finals[0].serialize()
    );
}

#[test]
fn primary_503_is_clean_cached_500_without_redirect() {
    let mut e = engine(true);
    let first = requests(&begin(&mut e, redirect()), "INVITE").remove(0).1;
    let out = e.receive(
        reply(
            &first,
            503,
            "Retry-After: 60\r\nX-Downstream-Secret: leak\r\n",
        ),
        primary(),
        10,
    );
    assert!(requests(&out.actions, "INVITE").is_empty());
    let ack = requests(&out.actions, "ACK");
    assert_eq!(ack.len(), 1);
    assert_eq!(ack[0].0, primary());
    assert!(
        sends(&out.actions)
            .iter()
            .all(|(peer, _)| *peer != alternate())
    );
    let finals = responses(&out.actions);
    assert_eq!(finals.len(), 1);
    assert_eq!(status(&finals[0]), 500);
    let wire = String::from_utf8(finals[0].serialize())
        .unwrap()
        .to_ascii_lowercase();
    assert!(!wire.contains("retry-after") && !wire.contains("leak"));
    let replay = e.receive(invite(), caller(), 11);
    assert!(requests(&replay.actions, "INVITE").is_empty());
    assert_eq!(responses(&replay.actions).len(), 1);
    assert_eq!(
        responses(&replay.actions)[0].serialize(),
        finals[0].serialize()
    );
}

#[test]
fn primary_timeout_is_cached_without_starting_alternate() {
    let mut e = engine(true);
    let first = requests(&begin(&mut e, redirect()), "INVITE");
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].0, primary());
    // The primary retains the lifetime assigned on admission at time 0.
    let out = e.tick(32_000);
    assert!(requests(&out, "INVITE").is_empty());
    assert!(sends(&out).iter().all(|(peer, _)| *peer == caller()));
    let finals = responses(&out);
    assert_eq!(finals.len(), 1);
    assert_eq!(status(&finals[0]), 408);
    let replay = e.receive(invite(), caller(), 32_002);
    assert!(requests(&replay.actions, "INVITE").is_empty());
    assert_eq!(responses(&replay.actions).len(), 1);
    assert_eq!(
        responses(&replay.actions)[0].serialize(),
        finals[0].serialize()
    );
}

#[test]
fn alternate_timeout_after_consumed_redirect_is_cached_408() {
    let mut e = engine(true);
    let (first, _) = start_redirect(&mut e);
    // The alternate starts at time 10; the consumed primary 302 must not
    // participate in final selection or become the retransmitted final.
    let out = e.tick(32_010);
    assert!(requests(&out, "INVITE").is_empty());
    assert!(sends(&out).iter().all(|(peer, _)| *peer == caller()));
    let finals = responses(&out);
    assert_eq!(finals.len(), 1);
    assert_eq!(status(&finals[0]), 408);
    assert!(finals[0].header_values("Contact").next().is_none());
    let replay = e.receive(invite(), caller(), 32_011);
    assert!(requests(&replay.actions, "INVITE").is_empty());
    assert_eq!(responses(&replay.actions).len(), 1);
    assert_eq!(
        responses(&replay.actions)[0].serialize(),
        finals[0].serialize()
    );
    let duplicate = e.receive(reply(&first, 302, contact()), primary(), 32_012);
    let ack = requests(&duplicate.actions, "ACK");
    assert_eq!(ack.len(), 1);
    assert_eq!(ack[0].0, primary());
    assert!(requests(&duplicate.actions, "INVITE").is_empty());
    assert!(responses(&duplicate.actions).is_empty());
    let retransmit = e.tick(32_510);
    assert!(requests(&retransmit, "INVITE").is_empty());
    assert_eq!(responses(&retransmit).len(), 1);
    assert!(
        sends(&retransmit)
            .iter()
            .all(|(peer, _)| *peer == caller())
    );
    assert_eq!(
        responses(&retransmit)[0].serialize(),
        finals[0].serialize()
    );
}

#[test]
fn cancel_before_redirect_suppresses_alternate() {
    let mut e = engine(true);
    let first = requests(&begin(&mut e, redirect()), "INVITE").remove(0).1;
    let cancelled = e.receive(invite().derive_cancel().unwrap(), caller(), 2);
    assert_eq!(status(&responses(&cancelled.actions)[0]), 200);
    let out = e.receive(reply(&first, 302, contact()), primary(), 10);
    assert!(requests(&out.actions, "INVITE").is_empty());
    assert_eq!(requests(&out.actions, "ACK").len(), 1);
    assert_eq!(status(&responses(&out.actions)[0]), 487);
}

#[test]
fn cancel_after_redirect_targets_only_alternate() {
    let mut e = engine(true);
    let (_, next) = start_redirect(&mut e);
    e.receive(reply(&next, 180, ""), alternate(), 12);
    let out = e.receive(invite().derive_cancel().unwrap(), caller(), 13);
    assert_eq!(status(&responses(&out.actions)[0]), 200);
    let cancels = requests(&out.actions, "CANCEL");
    assert_eq!(cancels.len(), 1);
    assert_eq!(cancels[0].0, alternate());
    let done = e.receive(reply(&next, 487, ""), alternate(), 14);
    assert_eq!(requests(&done.actions, "ACK")[0].0, alternate());
    assert_eq!(status(&responses(&done.actions)[0]), 487);
}

#[test]
fn redirected_success_pins_dialog_to_alternate() {
    let mut e = engine(true);
    let (_, next) = start_redirect(&mut e);
    let ok = reply(&next, 200, contact());
    let tag = ok.transaction_fields().unwrap().to_tag.unwrap().to_owned();
    let out = e.receive(ok, alternate(), 12);
    assert_eq!(status(&responses(&out.actions)[0]), 200);
    for (method, cseq, branch) in [("ACK", 1, "ack"), ("BYE", 2, "bye")] {
        let request = msg(&format!(
            "{method} sip:100@127.0.0.1:5071 SIP/2.0\r\nVia: SIP/2.0/UDP client.invalid:5061;branch=z9hG4bK-{branch}\r\nFrom: <sip:a@client.invalid>;tag=caller\r\nTo: <sip:100@sip.lab.invalid>;tag={tag}\r\nCall-ID: redirect-1\r\nCSeq: {cseq} {method}\r\nRoute: <sip:127.0.0.1:5060;lr>\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n"
        ));
        let out = e.receive(request, caller(), 13 + cseq);
        let sent = requests(&out.actions, method);
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].0, alternate());
        assert!(
            matches!(sent[0].1.start_line(), StartLine::Request { uri, .. } if uri == "sip:100@127.0.0.1:5071")
        );
    }
}
