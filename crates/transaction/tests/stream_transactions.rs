use ksip_sip::{Message, ParseLimits};
use ksip_transaction::{Action, Config, Engine, RouteDecision};

fn message(wire: &str) -> Message {
    Message::parse_datagram(wire.as_bytes(), &ParseLimits::default()).unwrap()
}

#[test]
fn reliable_ingress_is_checked_and_does_not_retransmit_final_response() {
    let source = "127.0.0.1:5061".parse().unwrap();
    let upstream = "127.0.0.1:5070".parse().unwrap();
    let mut engine = Engine::new(Config {
        advertised: "127.0.0.1:5060".parse().unwrap(),
        trusted_ingress: source,
        upstream,
        alternate: None,
        domain: "sip.lab.invalid".into(),
        target_domain: "asterisk-a.invalid".into(),
        max_transactions: 8,
    });
    let invite = message(
        "INVITE sip:100@sip.lab.invalid SIP/2.0\r\nVia: SIP/2.0/TCP client.invalid:5061;branch=z9hG4bK-test\r\nFrom: <sip:a@client.invalid>;tag=caller\r\nTo: <sip:100@sip.lab.invalid>\r\nCall-ID: c1\r\nCSeq: 1 INVITE\r\nMax-Forwards: 70\r\nContact: <sip:a@client.invalid>\r\nContent-Length: 0\r\n\r\n",
    );
    assert!(!engine.receive(invite.clone(), source, 0).handled);
    assert!(
        !engine
            .receive_stream(invite.clone(), source, 0, true)
            .handled
    );
    let initial = engine.receive_stream(invite.clone(), source, 0, false);
    let (id, revision) = initial
        .actions
        .iter()
        .find_map(|action| match action {
            Action::Route { id, revision, .. } => Some((*id, *revision)),
            _ => None,
        })
        .unwrap();
    assert!(engine.references_peer(source));
    let forwarded = engine.complete_route(
        id,
        revision,
        RouteDecision::Relay {
            uri: "sip:100@asterisk-a.invalid".into(),
        },
        1,
    );
    let wire = forwarded
        .iter()
        .find_map(|action| match action {
            Action::Send { peer, bytes } if *peer == upstream => Some(bytes),
            _ => None,
        })
        .unwrap();
    let request = Message::parse_datagram(wire, &ParseLimits::default()).unwrap();
    let response = Message::parse_datagram(
        &request.local_response(486, "Busy Here").unwrap(),
        &ParseLimits::default(),
    )
    .unwrap();
    let final_result = engine.receive(response, upstream, 10);
    assert!(
        final_result
            .actions
            .iter()
            .any(|action| matches!(action, Action::Send { peer, .. } if *peer == source))
    );
    assert!(
        !engine
            .tick(510)
            .iter()
            .any(|action| matches!(action, Action::Send { peer, .. } if *peer == source))
    );
}
