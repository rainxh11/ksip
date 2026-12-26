use ksip_sip::{Message, ParseLimits, StartLine};
use ksip_transaction::{Action, Config, Engine, RouteDecision};
use std::net::SocketAddr;

fn addr(value: &str) -> SocketAddr {
    value.parse().unwrap()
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
fn engine(fork: bool) -> Engine {
    Engine::new(Config {
        advertised: addr("127.0.0.1:5060"),
        trusted_ingress: caller(),
        upstream: primary(),
        alternate: fork.then(alternate),
        domain: "sip.lab.invalid".into(),
        target_domain: "asterisk-a.invalid".into(),
        max_transactions: 8,
    })
}
fn msg(wire: &str) -> Message {
    Message::parse_datagram(wire.as_bytes(), &ParseLimits::default()).unwrap()
}
fn request(method: &str) -> Message {
    msg(&format!(
        "{method} sip:100@sip.lab.invalid SIP/2.0\r\nVia: SIP/2.0/UDP client.invalid:5061;branch=z9hG4bK-client\r\nFrom: <sip:a@client.invalid>;tag=caller\r\nTo: <sip:100@sip.lab.invalid>\r\nCall-ID: unavailable-1\r\nCSeq: 1 {method}\r\nMax-Forwards: 70\r\nContact: <sip:a@client.invalid>\r\nContent-Length: 0\r\n\r\n"
    ))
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
fn begin(e: &mut Engine, original: &Message, decision: RouteDecision) -> Vec<Action> {
    let initial = e.receive(original.clone(), caller(), 0);
    let (id, revision) = initial
        .actions
        .iter()
        .find_map(|a| match a {
            Action::Route { id, revision, .. } => Some((*id, *revision)),
            _ => None,
        })
        .unwrap();
    e.complete_route(id, revision, decision, 1)
}
fn relay() -> RouteDecision {
    RouteDecision::Relay {
        uri: "sip:100@asterisk-a.invalid".into(),
    }
}
fn fork(parallel: bool) -> RouteDecision {
    RouteDecision::Fork {
        uri: "sip:100@asterisk-a.invalid".into(),
        parallel,
    }
}
fn reply(req: &Message, status: u16, tag: &str) -> Message {
    let reason = if status == 503 {
        "Service Unavailable"
    } else {
        "Server Time-out"
    };
    let wire = String::from_utf8(req.local_response(status, reason).unwrap()).unwrap();
    let old_tag = msg(&wire)
        .transaction_fields()
        .unwrap()
        .to_tag
        .unwrap()
        .to_owned();
    let wire = wire.replace(&format!(";tag={old_tag}"), &format!(";tag={tag}"));
    msg(&wire.replace("Content-Length: 0\r\n\r\n", "Retry-After: 60\r\nX-Downstream-Secret: leak\r\nContent-Type: text/plain\r\nContent-Length: 4\r\n\r\nleak"))
}
fn assert_clean_500(response: &Message, tag: &str) {
    assert_eq!(
        response.start_line(),
        &StartLine::Response {
            status: 500,
            reason: "Server Internal Error".into()
        }
    );
    assert_eq!(response.transaction_fields().unwrap().to_tag, Some(tag));
    let wire = String::from_utf8(response.serialize()).unwrap();
    let lower = wire.to_ascii_lowercase();
    assert!(!lower.contains("retry-after"));
    assert!(!lower.contains("x-downstream-secret"));
    assert!(!lower.contains("content-type"));
    assert!(!lower.contains("leak"));
    assert!(lower.contains("content-length: 0\r\n"));
}

#[test]
fn relay_503_is_clean_cached_and_acknowledged() {
    let mut e = engine(false);
    let original = request("INVITE");
    let forward = requests(&begin(&mut e, &original, relay()), "INVITE")
        .remove(0)
        .1;
    let unavailable = reply(&forward, 503, "upstream-tag");
    let out = e.receive(unavailable.clone(), primary(), 10);
    let final_response = responses(&out.actions);
    assert_eq!(final_response.len(), 1);
    assert_clean_500(&final_response[0], "upstream-tag");
    assert_eq!(requests(&out.actions, "ACK").len(), 1);
    let retry = e.receive(unavailable.clone(), primary(), 11);
    assert_eq!(requests(&retry.actions, "ACK").len(), 1);
    assert!(responses(&retry.actions).is_empty());
    let changed = msg(&String::from_utf8(unavailable.serialize())
        .unwrap()
        .replace("Retry-After: 60", "Retry-After: 61"));
    assert!(e.receive(changed, primary(), 12).actions.is_empty());
    let replay = e.receive(original.clone(), caller(), 13);
    assert_eq!(
        responses(&replay.actions)[0].serialize(),
        final_response[0].serialize()
    );
    assert_eq!(
        responses(&e.tick(510))[0].serialize(),
        final_response[0].serialize()
    );
    let ack = msg(&String::from_utf8(original.serialize())
        .unwrap()
        .replace("INVITE sip:", "ACK sip:")
        .replace("CSeq: 1 INVITE", "CSeq: 1 ACK")
        .replace(
            "To: <sip:100@sip.lab.invalid>",
            "To: <sip:100@sip.lab.invalid>;tag=upstream-tag",
        ));
    assert!(e.receive(ack, caller(), 511).actions.is_empty());
    assert!(responses(&e.tick(1510)).is_empty());
}

#[test]
fn serial_503_retries_once_then_returns_clean_500() {
    let mut e = engine(true);
    let original = request("INVITE");
    let first = requests(&begin(&mut e, &original, fork(false)), "INVITE")
        .remove(0)
        .1;
    let unavailable = reply(&first, 503, "first-tag");
    let out = e.receive(unavailable.clone(), primary(), 10);
    assert!(responses(&out.actions).is_empty());
    assert_eq!(requests(&out.actions, "ACK").len(), 1);
    let next = requests(&out.actions, "INVITE");
    assert_eq!(next.len(), 1);
    assert_eq!(next[0].0, alternate());
    assert_ne!(
        first.transaction_fields().unwrap().via.branch,
        next[0].1.transaction_fields().unwrap().via.branch
    );
    let duplicate = e.receive(unavailable, primary(), 11);
    assert!(requests(&duplicate.actions, "INVITE").is_empty());
    let last = e.receive(reply(&next[0].1, 503, "second-tag"), alternate(), 12);
    assert!(requests(&last.actions, "INVITE").is_empty());
    assert_eq!(requests(&last.actions, "ACK").len(), 1);
    let finals = responses(&last.actions);
    assert_eq!(finals.len(), 1);
    let tag = finals[0].transaction_fields().unwrap().to_tag.unwrap();
    assert!(tag == "first-tag" || tag == "second-tag");
    assert_clean_500(&finals[0], tag);
}

#[test]
fn parallel_503_does_not_outrank_504_and_two_503s_yield_one_500() {
    for second_status in [504, 503] {
        let mut e = engine(true);
        let original = request("INVITE");
        let legs = requests(&begin(&mut e, &original, fork(true)), "INVITE");
        assert_eq!(legs.len(), 2);
        let first = e.receive(reply(&legs[0].1, 503, "first-tag"), legs[0].0, 10);
        assert!(responses(&first.actions).is_empty());
        assert_eq!(requests(&first.actions, "ACK").len(), 1);
        let last = e.receive(
            reply(&legs[1].1, second_status, "second-tag"),
            legs[1].0,
            11,
        );
        assert_eq!(requests(&last.actions, "ACK").len(), 1);
        let finals = responses(&last.actions);
        assert_eq!(finals.len(), 1);
        if second_status == 504 {
            assert!(matches!(
                finals[0].start_line(),
                StartLine::Response { status: 504, .. }
            ));
        } else {
            let tag = finals[0].transaction_fields().unwrap().to_tag.unwrap();
            assert!(tag == "first-tag" || tag == "second-tag");
            assert_clean_500(&finals[0], tag);
        }
    }
}

#[test]
fn non_invite_503_becomes_500_but_local_503_stays_503() {
    let mut e = engine(false);
    let invite = request("INVITE");
    let forwarded_invite = requests(&begin(&mut e, &invite, relay()), "INVITE")
        .remove(0)
        .1;
    let ok = String::from_utf8(forwarded_invite.local_response(200, "OK").unwrap())
        .unwrap()
        .replace(
            "Content-Length:",
            "Contact: <sip:100@asterisk-a.invalid>\r\nContent-Length:",
        );
    let ok = msg(&ok);
    let tag = ok.transaction_fields().unwrap().to_tag.unwrap().to_owned();
    assert_eq!(responses(&e.receive(ok, primary(), 10).actions).len(), 1);
    let bye = msg(&format!(
        "BYE sip:100@asterisk-a.invalid SIP/2.0\r\nVia: SIP/2.0/UDP client.invalid:5061;branch=z9hG4bK-bye\r\nFrom: <sip:a@client.invalid>;tag=caller\r\nTo: <sip:100@sip.lab.invalid>;tag={tag}\r\nCall-ID: unavailable-1\r\nCSeq: 2 BYE\r\nRoute: <sip:127.0.0.1:5060;lr>\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n"
    ));
    let forwarded = requests(&e.receive(bye, caller(), 11).actions, "BYE")
        .remove(0)
        .1;
    let result = e.receive(reply(&forwarded, 503, &tag), primary(), 12);
    let finals = responses(&result.actions);
    assert_eq!(finals.len(), 1);
    assert_clean_500(&finals[0], &tag);
    assert!(requests(&result.actions, "ACK").is_empty());

    let mut e = engine(false);
    let out = begin(
        &mut e,
        &request("INVITE"),
        RouteDecision::Reply {
            status: 503,
            reason: "Service Unavailable".into(),
        },
    );
    assert!(matches!(
        responses(&out)[0].start_line(),
        StartLine::Response { status: 503, .. }
    ));
}

#[test]
fn reliable_caller_does_not_receive_retransmitted_synthetic_500() {
    let mut e = engine(false);
    let invite = msg(&String::from_utf8(request("INVITE").serialize())
        .unwrap()
        .replace("SIP/2.0/UDP client.invalid", "SIP/2.0/TCP client.invalid"));
    let initial = e.receive_stream(invite, caller(), 0, false);
    let (id, revision) = initial
        .actions
        .iter()
        .find_map(|action| match action {
            Action::Route { id, revision, .. } => Some((*id, *revision)),
            _ => None,
        })
        .unwrap();
    let forwarded = requests(&e.complete_route(id, revision, relay(), 1), "INVITE")
        .remove(0)
        .1;
    let result = e.receive(reply(&forwarded, 503, "reliable-tag"), primary(), 10);
    let finals = responses(&result.actions);
    assert_eq!(finals.len(), 1);
    assert_clean_500(&finals[0], "reliable-tag");
    assert_eq!(requests(&result.actions, "ACK").len(), 1);
    assert!(responses(&e.tick(510)).is_empty());
    assert!(responses(&e.tick(1510)).is_empty());
}
