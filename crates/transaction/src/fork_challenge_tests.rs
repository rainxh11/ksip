//! Engine-level regression tests for parallel fork failure aggregation.
use super::{Action, Config, Engine, RouteDecision};
use ksip_sip::{Message, ParseLimits, StartLine};
use std::net::SocketAddr;

fn addr(s: &str) -> SocketAddr {
    s.parse().unwrap()
}
fn parse(s: &str) -> Message {
    Message::parse_datagram(s.as_bytes(), &ParseLimits::default()).unwrap()
}
fn invite() -> Message {
    parse(
        "INVITE sip:100@sip.lab.invalid SIP/2.0\r\nVia: SIP/2.0/UDP client.invalid:5061;branch=z9hG4bK-challenge\r\nFrom: <sip:a@client.invalid>;tag=caller\r\nTo: <sip:100@sip.lab.invalid>\r\nCall-ID: fork-challenge\r\nCSeq: 1 INVITE\r\nMax-Forwards: 70\r\nContact: <sip:a@client.invalid>\r\nContent-Length: 0\r\n\r\n",
    )
}
fn begin() -> (Engine, [(SocketAddr, Message); 2]) {
    let mut e = Engine::new(Config {
        advertised: addr("127.0.0.1:5060"),
        trusted_ingress: addr("127.0.0.1:5061"),
        upstream: addr("127.0.0.1:5070"),
        alternate: Some(addr("127.0.0.1:5080")),
        domain: "sip.lab.invalid".into(),
        target_domain: "asterisk-a.invalid".into(),
        max_transactions: 8,
    });
    let out = e.receive(invite(), addr("127.0.0.1:5061"), 0);
    let (id, rev) = out
        .actions
        .iter()
        .find_map(|a| match a {
            Action::Route { id, revision, .. } => Some((*id, *revision)),
            _ => None,
        })
        .unwrap();
    let actions = e.complete_route(
        id,
        rev,
        RouteDecision::Fork {
            uri: "sip:100@asterisk-a.invalid".into(),
            parallel: true,
        },
        10,
    );
    let leg = |peer| {
        let bytes = actions
            .iter()
            .find_map(|a| match a {
                Action::Send { peer: p, bytes } if *p == peer => Some(bytes),
                _ => None,
            })
            .unwrap();
        (
            peer,
            Message::parse_datagram(bytes, &ParseLimits::default()).unwrap(),
        )
    };
    (
        e,
        [leg(addr("127.0.0.1:5070")), leg(addr("127.0.0.1:5080"))],
    )
}
fn response(req: &Message, status: u16, tag: &str, headers: &str, body: &str) -> Message {
    let wire = String::from_utf8(req.local_response(status, "Failure").unwrap()).unwrap();
    let parsed = parse(&wire);
    let old = parsed.transaction_fields().unwrap().to_tag.unwrap();
    let wire = wire
        .replace(&format!(";tag={old}"), &format!(";tag={tag}"))
        .replace(
            "Content-Length: 0\r\n\r\n",
            &format!("{headers}Content-Length: {}\r\n\r\n{body}", body.len()),
        );
    parse(&wire)
}
fn sends(actions: &[Action], peer: SocketAddr) -> Vec<Vec<u8>> {
    actions
        .iter()
        .filter_map(|a| match a {
            Action::Send { peer: p, bytes } if *p == peer => Some(bytes.clone()),
            _ => None,
        })
        .collect()
}
fn status(bytes: &[u8]) -> u16 {
    let m = Message::parse_datagram(bytes, &ParseLimits::default()).unwrap();
    match m.start_line() {
        StartLine::Response { status, .. } => *status,
        _ => panic!("expected response"),
    }
}

#[test]
fn preferred_client_errors_win_in_either_arrival_order() {
    for preferred in [401, 407, 415, 420, 484] {
        for reverse in [false, true] {
            let (mut e, legs) = begin();
            let p = usize::from(reverse);
            let generic = 1 - p;
            let order = if reverse {
                [(p, preferred), (generic, 400)]
            } else {
                [(generic, 400), (p, preferred)]
            };
            let first = e.receive(
                response(&legs[order[0].0].1, order[0].1, "first", "", ""),
                legs[order[0].0].0,
                20,
            );
            assert!(sends(&first.actions, addr("127.0.0.1:5061")).is_empty());
            let out = e.receive(
                response(&legs[order[1].0].1, order[1].1, "second", "", ""),
                legs[order[1].0].0,
                30,
            );
            let upstream = sends(&out.actions, addr("127.0.0.1:5061"));
            assert_eq!(upstream.len(), 1);
            assert_eq!(status(&upstream[0]), preferred);
        }
    }
}

#[test]
fn challenges_are_merged_once_and_final_is_replayed_until_ack_and_expiry() {
    let (mut e, legs) = begin();
    let a = response(
        &legs[0].1,
        401,
        "selected",
        "WWW-Authenticate: Digest realm=\"one\", nonce=\"A\"\r\nWWW-Authenticate: Bearer realm=\"two\"\r\nX-Selected: retained\r\n",
        "selected body",
    );
    let b = response(
        &legs[1].1,
        407,
        "other",
        "Proxy-Authenticate: Digest realm=\"three\", nonce=\"B\"\r\nWWW-Authenticate: Digest realm=\"four\", nonce=\"C\"\r\nX-Unrelated: discard\r\n",
        "other body",
    );
    assert!(
        sends(
            &e.receive(a.clone(), legs[0].0, 20).actions,
            addr("127.0.0.1:5061")
        )
        .is_empty()
    );
    let out = e.receive(b.clone(), legs[1].0, 30);
    let forwarded = sends(&out.actions, addr("127.0.0.1:5061"));
    assert_eq!(forwarded.len(), 1);
    let result = Message::parse_datagram(&forwarded[0], &ParseLimits::default()).unwrap();
    assert_eq!(status(&forwarded[0]), 401);
    assert_eq!(
        result.transaction_fields().unwrap().to_tag,
        Some("selected")
    );
    assert_eq!(result.body(), b"selected body");
    assert_eq!(
        result.header_values("WWW-Authenticate").collect::<Vec<_>>(),
        vec![
            "Digest realm=\"one\", nonce=\"A\"",
            "Bearer realm=\"two\"",
            "Digest realm=\"four\", nonce=\"C\""
        ]
    );
    assert_eq!(
        result
            .header_values("Proxy-Authenticate")
            .collect::<Vec<_>>(),
        vec!["Digest realm=\"three\", nonce=\"B\""]
    );
    assert_eq!(
        result.header_values("X-Selected").collect::<Vec<_>>(),
        vec!["retained"]
    );
    assert_eq!(result.header_values("X-Unrelated").count(), 0);
    let repeated = e.receive(b, legs[1].0, 31);
    let acks = sends(&repeated.actions, legs[1].0);
    assert_eq!(acks.len(), 1);
    let ack = Message::parse_datagram(&acks[0], &ParseLimits::default()).unwrap();
    assert!(matches!(ack.start_line(), StartLine::Request { method, .. } if method == "ACK"));
    assert!(sends(&repeated.actions, addr("127.0.0.1:5061")).is_empty());
    assert_eq!(
        sends(
            &e.receive(invite(), addr("127.0.0.1:5061"), 32).actions,
            addr("127.0.0.1:5061")
        ),
        forwarded
    );
    assert_eq!(sends(&e.tick(530), addr("127.0.0.1:5061")), forwarded);
    let ack = parse(
        &String::from_utf8(invite().serialize())
            .unwrap()
            .replace("INVITE sip:", "ACK sip:")
            .replace("CSeq: 1 INVITE", "CSeq: 1 ACK")
            .replace(
                "To: <sip:100@sip.lab.invalid>",
                "To: <sip:100@sip.lab.invalid>;tag=selected",
            ),
    );
    assert!(
        sends(
            &e.receive(ack, addr("127.0.0.1:5061"), 531).actions,
            addr("127.0.0.1:5061")
        )
        .is_empty()
    );
    assert!(sends(&e.tick(1530), addr("127.0.0.1:5061")).is_empty());
    e.tick(32_030);
    assert_eq!(e.quiescence_snapshot().fork_groups, 0);
    assert!(
        e.receive(invite(), addr("127.0.0.1:5061"), 32_031)
            .actions
            .iter()
            .any(|a| matches!(a, Action::Route { .. }))
    );
}

#[test]
fn combined_challenge_header_limit_fails_closed() {
    let (mut e, legs) = begin();
    let headers = (0..70)
        .map(|i| format!("WWW-Authenticate: Digest realm=\"r{i}\", nonce=\"n{i}\"\r\n"))
        .collect::<String>();
    let a = response(&legs[0].1, 401, "one", &headers, "");
    let b = response(
        &legs[1].1,
        407,
        "two",
        &headers.replace("WWW-Authenticate", "Proxy-Authenticate"),
        "",
    );
    e.receive(a, legs[0].0, 20);
    let out = e.receive(b, legs[1].0, 30);
    let final_bytes = sends(&out.actions, addr("127.0.0.1:5061"));
    assert_eq!(final_bytes.len(), 1);
    assert_eq!(status(&final_bytes[0]), 502);
    let final_message = Message::parse_datagram(&final_bytes[0], &ParseLimits::default()).unwrap();
    assert_eq!(final_message.header_values("WWW-Authenticate").count(), 0);
    assert_eq!(final_message.header_values("Proxy-Authenticate").count(), 0);
}
