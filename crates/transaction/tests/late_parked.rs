use ksip_sip::{Message, ParseLimits, StartLine};
use ksip_transaction::{
    Action, Config, Engine, TransactionId,
    flow::{Endpoint, FlowId, ReliableTransport, Send},
};
use std::net::SocketAddr;

const CONTACT_WS: &str = "sip:m-test@ws-client.invalid;transport=ws";
const CONTACT_WSS: &str = "sip:m-test@wss-client.invalid;transport=wss";

fn addr(s: &str) -> SocketAddr {
    s.parse().unwrap()
}
fn pbx() -> SocketAddr {
    addr("127.0.0.1:5061")
}
fn listener() -> SocketAddr {
    addr("127.0.0.1:8080")
}
fn endpoint(port: u16, id: u64, transport: ReliableTransport) -> Endpoint {
    Endpoint::Reliable {
        peer: addr(&format!("127.0.0.1:{port}")),
        transport,
        id: FlowId::new(id).unwrap(),
    }
}
fn ws() -> Endpoint {
    endpoint(50000, 7, ReliableTransport::Ws)
}
fn wss() -> Endpoint {
    endpoint(50001, 8, ReliableTransport::Wss)
}
fn parse(s: &str) -> Message {
    Message::parse_datagram(s.as_bytes(), &ParseLimits::default()).unwrap()
}
fn invite() -> Message {
    parse(
        "INVITE sip:m-test.t@sip.lab.invalid SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:5061;branch=z9hG4bK-client\r\nFrom: <sip:a@client.invalid>;tag=caller\r\nTo: <sip:m-test.t@sip.lab.invalid>\r\nCall-ID: late-parked\r\nCSeq: 1 INVITE\r\nMax-Forwards: 70\r\nContact: <sip:a@client.invalid>\r\nContent-Length: 0\r\n\r\n",
    )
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
    actions.iter().filter_map(sent).filter(|(_, m)| matches!(m.start_line(), StartLine::Request { method: actual, .. } if actual == method)).collect()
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
fn response(request: &Message, status: u16, reason: &str, tag: &str, contact: &str) -> Message {
    let wire = String::from_utf8(request.local_response(status, reason).unwrap()).unwrap();
    let old = parse(&wire)
        .transaction_fields()
        .unwrap()
        .to_tag
        .map(str::to_owned);
    let wire = if let Some(old) = old {
        wire.replace(&format!(";tag={old}"), &format!(";tag={tag}"))
    } else {
        wire
    };
    parse(&wire.replace(
        "Content-Length:",
        &format!("Contact: <{contact}>\r\nContent-Length:"),
    ))
}
fn begin() -> (Engine, TransactionId, Message) {
    let mut e = Engine::new(Config {
        advertised: addr("127.0.0.1:5060"),
        trusted_ingress: pbx(),
        upstream: addr("127.0.0.1:5070"),
        alternate: None,
        domain: "sip.lab.invalid".into(),
        target_domain: "asterisk-a.invalid".into(),
        max_transactions: 16,
    });
    assert!(e.authorize_uri_user("m-test.t"));
    let initial = e.receive(invite(), pbx(), 0);
    let (id, revision) = initial
        .actions
        .iter()
        .find_map(|a| match a {
            Action::Route { id, revision, .. } => Some((*id, *revision)),
            _ => None,
        })
        .unwrap();
    let parked = e.park_invite(id, revision, 1).unwrap();
    assert_eq!(statuses(&parked.actions), vec![(pbx(), 180)]);
    assert_eq!(
        e.claim_parked_invite(id, parked.revision, ws(), CONTACT_WS, 2)
            .len(),
        1
    );
    let actions =
        e.transform_parked_branch(id, parked.revision, ws(), "m-test.t", "m-test", listener());
    let branches = requests(&actions, "INVITE");
    assert_eq!(branches.len(), 1);
    assert_eq!(branches[0].0, ws().peer());
    (e, id, branches[0].1.clone())
}
fn append(e: &mut Engine, id: TransactionId, ep: Endpoint, contact: &str, now: u64) -> Vec<Action> {
    e.append_parked_branch(
        id,
        ep,
        contact,
        "m-test.t",
        "m-test",
        listener(),
        addr("127.0.0.1:8443"),
        now,
    )
}
fn dialog(method: &str, tag: &str, seq: u32) -> Message {
    parse(&format!(
        "{method} sip:m-test.t@127.0.0.1:5060 SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:5061;branch=z9hG4bK-{method}-{tag}\r\nFrom: <sip:a@client.invalid>;tag=caller\r\nTo: <sip:m-test@sip.lab.invalid>;tag={tag}\r\nCall-ID: late-parked\r\nCSeq: {seq} {method}\r\nRoute: <sip:127.0.0.1:5060;lr>\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n"
    ))
}
fn replace_uri(m: &Message, uri: &str) -> Message {
    let StartLine::Request { method, .. } = m.start_line() else {
        panic!("request")
    };
    let raw = m.serialize();
    let end = raw.windows(2).position(|x| x == b"\r\n").unwrap();
    let mut bytes = format!("{method} {uri} SIP/2.0\r\n").into_bytes();
    bytes.extend_from_slice(&raw[end + 2..]);
    Message::parse_datagram(&bytes, &ParseLimits::default()).unwrap()
}

#[test]
fn late_branch_before_final_preserves_each_success_and_dialog_flow() {
    let (mut e, id, first) = begin();
    assert!(e.parked_append_pending(id, 3));
    let second_actions = append(&mut e, id, wss(), CONTACT_WSS, 3);
    let second = requests(&second_actions, "INVITE");
    assert_eq!(second.len(), 1);
    assert_eq!(second[0].0, wss().peer());
    let second = &second[0].1;
    assert_ne!(
        first.transaction_fields().unwrap().via.branch,
        second.transaction_fields().unwrap().via.branch
    );
    assert!(
        second
            .header_values("to")
            .next()
            .unwrap()
            .contains("sip:m-test@sip.lab.invalid")
    );
    assert_eq!(
        second.header_values("contact").next().unwrap(),
        "<sip:m-test@127.0.0.1:8443;transport=wss>"
    );
    assert!(append(&mut e, id, wss(), CONTACT_WSS, 4).is_empty());
    let provisional = e.receive_endpoint(
        response(second, 183, "Session Progress", "wss", CONTACT_WSS),
        wss(),
        5,
    );
    assert_eq!(statuses(&provisional.actions), vec![(pbx(), 183)]);
    let replay = e.receive(invite(), pbx(), 6);
    assert!(requests(&replay.actions, "INVITE").is_empty());
    assert_eq!(statuses(&replay.actions), vec![(pbx(), 183)]);
    let a = e.receive_endpoint(response(&first, 200, "OK", "ws", CONTACT_WS), ws(), 7);
    assert_eq!(statuses(&a.actions), vec![(pbx(), 200)]);
    assert!(!e.parked_append_pending(id, 8));
    assert!(
        append(
            &mut e,
            id,
            endpoint(50002, 9, ReliableTransport::Wss),
            "sip:m-test@third.invalid;transport=wss",
            8
        )
        .is_empty()
    );
    let b = e.receive_endpoint(response(second, 200, "OK", "wss", CONTACT_WSS), wss(), 9);
    assert_eq!(statuses(&b.actions), vec![(pbx(), 200)]);
    for (tag, contact, expected) in [("ws", CONTACT_WS, ws()), ("wss", CONTACT_WSS, wss())] {
        for (method, seq) in [("ACK", 1), ("BYE", 2)] {
            let request = dialog(method, tag, seq);
            let target = e
                .resolve_exposed_dialog_target(
                    &request,
                    Endpoint::Udp(pbx()),
                    "sip:m-test.t@127.0.0.1:5060",
                    10,
                )
                .unwrap();
            assert_eq!(target, contact);
            let outcome =
                e.receive_endpoint(replace_uri(&request, &target), Endpoint::Udp(pbx()), 10);
            let forwarded = requests(&outcome.actions, method);
            assert_eq!(forwarded.len(), 1);
            let Action::Send { peer, bytes } = outcome
                .actions
                .iter()
                .find(|a| matches!(a, Action::Send { peer, .. } if *peer == expected.peer()))
                .unwrap()
            else {
                unreachable!()
            };
            assert!(
                matches!(e.resolve_send(*peer, bytes.clone()), Send::Reliable { endpoint, .. } if endpoint == expected)
            );
        }
    }
}

#[test]
fn final_before_append_closes_wait_and_retransmission_does_not_reopen_it() {
    let (mut e, id, first) = begin();
    let final_response = response(&first, 200, "OK", "ws", CONTACT_WS);
    assert_eq!(
        statuses(&e.receive_endpoint(final_response.clone(), ws(), 3).actions),
        vec![(pbx(), 200)]
    );
    assert!(!e.parked_append_pending(id, 4));
    assert!(append(&mut e, id, wss(), CONTACT_WSS, 4).is_empty());
    assert_eq!(
        statuses(&e.receive_endpoint(final_response, ws(), 5).actions),
        vec![(pbx(), 200)]
    );
    assert!(requests(&e.receive(invite(), pbx(), 6).actions, "INVITE").is_empty());
    assert!(append(&mut e, id, wss(), CONTACT_WSS, 7).is_empty());
}

#[test]
fn cancel_closes_append_and_cancels_only_after_each_branch_provisional() {
    let (mut e, id, first) = begin();
    let second = requests(&append(&mut e, id, wss(), CONTACT_WSS, 3), "INVITE");
    assert_eq!(second.len(), 1);
    let second = &second[0].1;
    let out = e.receive(invite().derive_cancel().unwrap(), pbx(), 4);
    assert_eq!(statuses(&out.actions), vec![(pbx(), 200)]);
    assert!(requests(&out.actions, "CANCEL").is_empty());
    assert!(!e.parked_append_pending(id, 5));
    assert!(
        append(
            &mut e,
            id,
            endpoint(50002, 9, ReliableTransport::Wss),
            "sip:m-test@third.invalid;transport=wss",
            5
        )
        .is_empty()
    );
    for (branch, ep, contact) in [(&first, ws(), CONTACT_WS), (second, wss(), CONTACT_WSS)] {
        let out = e.receive_endpoint(
            response(branch, 183, "Session Progress", "ring", contact),
            ep,
            6,
        );
        let cancel = requests(&out.actions, "CANCEL");
        assert_eq!(cancel.len(), 1);
        assert_eq!(cancel[0].0, ep.peer());
        assert_eq!(
            cancel[0].1.transaction_fields().unwrap().via.branch,
            branch.transaction_fields().unwrap().via.branch
        );
    }
}

#[test]
fn failures_aggregate_once_and_expired_wait_cannot_append() {
    let (mut e, id, first) = begin();
    let second = requests(&append(&mut e, id, wss(), CONTACT_WSS, 3), "INVITE");
    assert_eq!(second.len(), 1);
    let first_failure = response(&first, 486, "Busy Here", "ws", CONTACT_WS);
    let out = e.receive_endpoint(first_failure.clone(), ws(), 4);
    assert_eq!(requests(&out.actions, "ACK").len(), 1);
    assert!(statuses(&out.actions).is_empty());
    let replay = e.receive_endpoint(first_failure, ws(), 5);
    assert!(statuses(&replay.actions).is_empty());
    let out = e.receive_endpoint(
        response(&second[0].1, 404, "Not Found", "wss", CONTACT_WSS),
        wss(),
        6,
    );
    assert_eq!(requests(&out.actions, "ACK").len(), 1);
    assert_eq!(statuses(&out.actions).len(), 1);
    assert_eq!(statuses(&out.actions)[0].0, pbx());
    assert!(!e.parked_append_pending(id, 7));
    assert!(
        append(
            &mut e,
            id,
            endpoint(50002, 9, ReliableTransport::Wss),
            "sip:m-test@third.invalid;transport=wss",
            7
        )
        .is_empty()
    );
    let (mut expired, expired_id, _) = begin();
    expired.tick(200_000);
    assert!(!expired.parked_append_pending(expired_id, 200_000));
    assert!(append(&mut expired, expired_id, wss(), CONTACT_WSS, 200_000).is_empty());
}
