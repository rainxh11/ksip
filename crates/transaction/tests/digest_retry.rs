use ksip_sip::{Message, ParseLimits};
use ksip_transaction::{Action, Config, Engine, RouteDecision, flow::Endpoint};
use std::net::SocketAddr;

fn addr(s: &str) -> SocketAddr {
    s.parse().unwrap()
}
fn parse(s: &str) -> Message {
    Message::parse_datagram(s.as_bytes(), &ParseLimits::default()).unwrap()
}
fn invite() -> Message {
    parse(
        "INVITE sip:100@sip.lab.invalid SIP/2.0\r\nVia: SIP/2.0/UDP client.invalid:5061;branch=z9hG4bK-client\r\nFrom: <sip:a@client.invalid>;tag=caller\r\nTo: <sip:100@sip.lab.invalid>\r\nCall-ID: c1\r\nCSeq: 1 INVITE\r\nMax-Forwards: 70\r\nContact: <sip:a@client.invalid>\r\nContent-Length: 0\r\n\r\n",
    )
}
fn sent(action: &Action) -> Message {
    match action {
        Action::Send { bytes, .. } => {
            Message::parse_datagram(bytes, &ParseLimits::default()).unwrap()
        }
        _ => panic!("expected send"),
    }
}
fn setup() -> (Engine, Message, Message, Message, Message) {
    let client = addr("127.0.0.1:5061");
    let upstream = addr("127.0.0.1:5070");
    let mut e = Engine::new(Config {
        advertised: addr("127.0.0.1:5060"),
        trusted_ingress: client,
        upstream,
        alternate: None,
        domain: "sip.lab.invalid".into(),
        target_domain: "asterisk-a.invalid".into(),
        max_transactions: 8,
    });
    let initial = e.receive(invite(), client, 0);
    let (id, revision) = initial
        .actions
        .iter()
        .find_map(|a| match a {
            Action::Route { id, revision, .. } => Some((*id, *revision)),
            _ => None,
        })
        .unwrap();
    let out = e.complete_route(
        id,
        revision,
        RouteDecision::Relay {
            uri: "sip:100@asterisk-a.invalid".into(),
        },
        1,
    );
    let forwarded = sent(&out[0]);
    let challenge = parse(
        &String::from_utf8(forwarded.local_response(401, "Unauthorized").unwrap())
            .unwrap()
            .replace(
                "Content-Length:",
                "WWW-Authenticate: Digest realm=\"lab\", nonce=\"x\"\r\nContent-Length:",
            ),
    );
    let ack = forwarded.derive_non2xx_ack(&challenge).unwrap();
    let old_branch = forwarded
        .transaction_fields()
        .unwrap()
        .via
        .branch
        .to_owned();
    let retry = parse(
        &String::from_utf8(forwarded.serialize())
            .unwrap()
            .replacen(&old_branch, "z9hG4bK-retry", 1)
            .replace("CSeq: 1 INVITE", "CSeq: 2 INVITE")
            .replace("\r\n\r\n", "\r\nAuthorization: Digest test\r\n\r\n"),
    );
    (e, forwarded, challenge, ack, retry)
}

#[test]
fn retry_is_once_and_duplicate_challenge_only_replays_ack() {
    let (mut e, _, challenge, ack, retry) = setup();
    let peer = addr("127.0.0.1:5070");
    assert!(
        e.digest_snapshot(&challenge, Endpoint::Udp(addr("127.0.0.1:5090")), 2)
            .is_none()
    );
    let snapshot = e
        .digest_snapshot(&challenge, Endpoint::Udp(peer), 2)
        .unwrap();
    let actions = e
        .install_digest_retry(&snapshot, &challenge, &ack, &retry, 3)
        .unwrap();
    assert_eq!(actions.len(), 2);
    assert_eq!(sent(&actions[0]), ack);
    assert_eq!(sent(&actions[1]), retry);
    assert!(
        e.install_digest_retry(&snapshot, &challenge, &ack, &retry, 4)
            .is_none()
    );
    let repeated = e.receive(challenge, peer, 5);
    assert_eq!(repeated.actions.len(), 1);
    assert_eq!(sent(&repeated.actions[0]), ack);
}

#[test]
fn stale_cancelled_and_mutated_retry_are_rejected() {
    let (mut e, _, challenge, ack, retry) = setup();
    let peer = addr("127.0.0.1:5070");
    let snapshot = e
        .digest_snapshot(&challenge, Endpoint::Udp(peer), 2)
        .unwrap();
    let changed = parse(
        &String::from_utf8(retry.serialize())
            .unwrap()
            .replace("Max-Forwards: 69", "Max-Forwards: 68"),
    );
    assert!(
        e.install_digest_retry(&snapshot, &challenge, &ack, &changed, 3)
            .is_none()
    );
    e.receive(invite().derive_cancel().unwrap(), addr("127.0.0.1:5061"), 4);
    assert!(
        e.install_digest_retry(&snapshot, &challenge, &ack, &retry, 5)
            .is_none()
    );
    let (mut e, _, challenge, ack, retry) = setup();
    let snapshot = e
        .digest_snapshot(&challenge, Endpoint::Udp(peer), 2)
        .unwrap();
    assert!(
        e.install_digest_retry(&snapshot, &challenge, &ack, &retry, snapshot.deadline)
            .is_none()
    );
}

#[test]
fn retry_response_ack_and_bye_preserve_cseq_across_dialog() {
    let (mut e, _, challenge, ack, retry) = setup();
    let client = addr("127.0.0.1:5061");
    let peer = addr("127.0.0.1:5070");
    let snapshot = e
        .digest_snapshot(&challenge, Endpoint::Udp(peer), 2)
        .unwrap();
    e.install_digest_retry(&snapshot, &challenge, &ack, &retry, 3)
        .unwrap();
    let final_response = parse(
        &String::from_utf8(retry.local_response(200, "OK").unwrap())
            .unwrap()
            .replace(
                "Content-Length:",
                "Contact: <sip:100@asterisk-a.invalid>\r\nContent-Length:",
            ),
    );
    let out = e.receive(final_response, peer, 4);
    let to_caller = sent(&out.actions[0]);
    assert_eq!(to_caller.transaction_fields().unwrap().cseq_number, 1);
    let tag = to_caller.transaction_fields().unwrap().to_tag.unwrap();
    let request = |method: &str, cseq: u32| {
        parse(&format!(
            "{method} sip:100@asterisk-a.invalid SIP/2.0\r\nVia: SIP/2.0/UDP client.invalid:5061;branch=z9hG4bK-{method}-{cseq}\r\nFrom: <sip:a@client.invalid>;tag=caller\r\nTo: <sip:100@sip.lab.invalid>;tag={tag}\r\nCall-ID: c1\r\nCSeq: {cseq} {method}\r\nContact: <sip:a@client.invalid>\r\nRoute: <sip:127.0.0.1:5060;lr>\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n"
        ))
    };
    let ack_out = e.receive(request("ACK", 1), client, 5);
    assert_eq!(
        sent(&ack_out.actions[0])
            .transaction_fields()
            .unwrap()
            .cseq_number,
        2
    );
    let refresh = e.receive(request("INVITE", 2), client, 6);
    let refresh_request = refresh
        .actions
        .iter()
        .find_map(|a| match a {
            Action::Send { peer: p, .. } if *p == peer => Some(sent(a)),
            _ => None,
        })
        .unwrap();
    assert_eq!(refresh_request.transaction_fields().unwrap().cseq_number, 3);
    let refresh_reply = parse(
        &String::from_utf8(refresh_request.local_response(200, "OK").unwrap())
            .unwrap()
            .replace(
                "Content-Length:",
                "Contact: <sip:100@asterisk-a.invalid>\r\nContent-Length:",
            ),
    );
    let refresh_result = e.receive(refresh_reply, peer, 7);
    assert_eq!(
        sent(&refresh_result.actions[0])
            .transaction_fields()
            .unwrap()
            .cseq_number,
        2
    );
    let refresh_ack = e.receive(request("ACK", 2), client, 8);
    assert_eq!(
        sent(&refresh_ack.actions[0])
            .transaction_fields()
            .unwrap()
            .cseq_number,
        3
    );
    let bye_out = e.receive(request("BYE", 3), client, 9);
    let forwarded = sent(&bye_out.actions[0]);
    assert_eq!(forwarded.transaction_fields().unwrap().cseq_number, 4);
    let reply = Message::parse_datagram(
        &forwarded.local_response(200, "OK").unwrap(),
        &ParseLimits::default(),
    )
    .unwrap();
    let result = e.receive(reply, peer, 10);
    assert_eq!(
        sent(&result.actions[0])
            .transaction_fields()
            .unwrap()
            .cseq_number,
        3
    );
}
