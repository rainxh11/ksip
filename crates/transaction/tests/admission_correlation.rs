use ksip_sip::{Message, ParseLimits};
use ksip_transaction::{Action, Config, Engine, RouteDecision};

#[test]
fn only_existing_peer_and_transaction_are_correlated() {
    let client = "127.0.0.1:5061".parse().unwrap();
    let upstream = "127.0.0.1:5070".parse().unwrap();
    let other = "127.0.0.1:5090".parse().unwrap();
    let mut engine = Engine::new(Config {
        advertised: "127.0.0.1:5060".parse().unwrap(),
        trusted_ingress: client,
        upstream,
        alternate: None,
        domain: "sip.lab.invalid".into(),
        target_domain: "asterisk.invalid".into(),
        max_transactions: 8,
    });
    let wire = "INVITE sip:100@sip.lab.invalid SIP/2.0\r\nVia: SIP/2.0/UDP client.invalid:5061;branch=z9hG4bK-client\r\nFrom: <sip:a@client.invalid>;tag=caller\r\nTo: <sip:100@sip.lab.invalid>\r\nCall-ID: c1\r\nCSeq: 1 INVITE\r\nMax-Forwards: 70\r\nContact: <sip:a@client.invalid>\r\nContent-Length: 0\r\n\r\n";
    let invite = Message::parse_datagram(wire.as_bytes(), &ParseLimits::default()).unwrap();
    let cancel = invite.derive_cancel().unwrap();
    assert!(!engine.is_correlated(&cancel, client));
    let out = engine.receive(invite.clone(), client, 0);
    assert!(engine.is_correlated(&invite, client));
    assert!(engine.is_correlated(&cancel, client));
    assert!(!engine.is_correlated(&cancel, other));
    let (id, revision) = out
        .actions
        .iter()
        .find_map(|a| match a {
            Action::Route { id, revision, .. } => Some((*id, *revision)),
            _ => None,
        })
        .unwrap();
    let sent = engine.complete_route(
        id,
        revision,
        RouteDecision::Relay {
            uri: "sip:100@asterisk.invalid".into(),
        },
        1,
    );
    let request = sent
        .iter()
        .find_map(|a| match a {
            Action::Send { bytes, .. } => {
                Message::parse_datagram(bytes, &ParseLimits::default()).ok()
            }
            _ => None,
        })
        .unwrap();
    let response = Message::parse_datagram(
        &request.local_response(180, "Ringing").unwrap(),
        &ParseLimits::default(),
    )
    .unwrap();
    assert!(engine.is_correlated(&response, upstream));
    assert!(!engine.is_correlated(&response, other));
}
