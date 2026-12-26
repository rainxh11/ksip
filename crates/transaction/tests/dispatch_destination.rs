use ksip_sip::{Message, ParseLimits};
use ksip_transaction::{Action, Config, Engine, RouteDecision};

#[test]
fn destination_selection_is_revision_checked_and_pinned() {
    let source = "172.29.93.20:5061".parse().unwrap();
    let first = "172.29.93.11:5060".parse().unwrap();
    let second = "172.29.93.12:5060".parse().unwrap();
    let mut engine = Engine::new(Config {
        advertised: "172.29.93.10:5060".parse().unwrap(),
        trusted_ingress: source,
        upstream: first,
        alternate: Some(second),
        domain: "sip.lab.invalid".into(),
        target_domain: "asterisk.invalid".into(),
        max_transactions: 8,
    });
    let wire = "INVITE sip:100@sip.lab.invalid SIP/2.0\r\nVia: SIP/2.0/UDP client.invalid:5061;branch=z9hG4bK-1\r\nFrom: <sip:a@client.invalid>;tag=caller\r\nTo: <sip:100@sip.lab.invalid>\r\nCall-ID: selected\r\nCSeq: 1 INVITE\r\nMax-Forwards: 70\r\nContact: <sip:a@client.invalid>\r\nContent-Length: 0\r\n\r\n";
    let invite = Message::parse_datagram(wire.as_bytes(), &ParseLimits::default()).unwrap();
    let out = engine.receive(invite, source, 0);
    let (id, rev) = out
        .actions
        .iter()
        .find_map(|action| match action {
            Action::Route { id, revision, .. } => Some((*id, *revision)),
            _ => None,
        })
        .unwrap();
    assert!(!engine.select_dispatch_destination(id, rev + 1, second, 0));
    assert!(!engine.select_dispatch_destination(id, rev, "172.29.93.13:5060".parse().unwrap(), 0));
    assert!(engine.select_dispatch_destination(id, rev, second, 0));
    let sent = engine.complete_route(
        id,
        rev,
        RouteDecision::Relay {
            uri: "sip:100@asterisk.invalid".into(),
        },
        1,
    );
    let request = sent
        .into_iter()
        .find_map(|action| match action {
            Action::Send { peer, bytes } if peer == second => {
                Some(Message::parse_datagram(&bytes, &ParseLimits::default()).unwrap())
            }
            _ => None,
        })
        .unwrap();
    assert!(engine.dispatch_branch_active(id));
    assert!(!engine.select_dispatch_destination(id, rev, first, 2));
    let response = Message::parse_datagram(
        &request.local_response(486, "Busy Here").unwrap(),
        &ParseLimits::default(),
    )
    .unwrap();
    engine.receive(response, second, 2);
    assert!(!engine.dispatch_branch_active(id));
}

#[test]
fn locally_failed_first_send_terminates_branch_once() {
    let source = "172.29.93.20:5061".parse().unwrap();
    let target = "172.29.93.11:5060".parse().unwrap();
    let mut engine = Engine::new(Config {
        advertised: "172.29.93.10:5060".parse().unwrap(),
        trusted_ingress: source,
        upstream: target,
        alternate: None,
        domain: "sip.lab.invalid".into(),
        target_domain: "asterisk.invalid".into(),
        max_transactions: 8,
    });
    let wire = "INVITE sip:100@sip.lab.invalid SIP/2.0\r\nVia: SIP/2.0/UDP client.invalid:5061;branch=z9hG4bK-2\r\nFrom: <sip:a@client.invalid>;tag=caller\r\nTo: <sip:100@sip.lab.invalid>\r\nCall-ID: failed\r\nCSeq: 1 INVITE\r\nMax-Forwards: 70\r\nContact: <sip:a@client.invalid>\r\nContent-Length: 0\r\n\r\n";
    let invite = Message::parse_datagram(wire.as_bytes(), &ParseLimits::default()).unwrap();
    let out = engine.receive(invite, source, 0);
    let (id, rev) = out
        .actions
        .iter()
        .find_map(|action| match action {
            Action::Route { id, revision, .. } => Some((*id, *revision)),
            _ => None,
        })
        .unwrap();
    assert!(engine.select_dispatch_destination(id, rev, target, 0));
    engine.complete_route(
        id,
        rev,
        RouteDecision::Relay {
            uri: "sip:100@asterisk.invalid".into(),
        },
        1,
    );
    let actions = engine.dispatch_first_send_failed(id, 2);
    assert!(!engine.dispatch_branch_active(id));
    assert!(
        matches!(actions.as_slice(), [Action::Send { peer, bytes }] if *peer == source && bytes.starts_with(b"SIP/2.0 503 "))
    );
    assert!(engine.dispatch_first_send_failed(id, 3).is_empty());
}
