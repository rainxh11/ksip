use ksip_sip::{Message, ParseLimits};
use ksip_transaction::{
    Action, Config, Engine, RouteDecision,
    flow::{Endpoint, FlowId, ReliableTransport, Send},
};

fn parsed(bytes: &[u8]) -> Message {
    Message::parse_datagram(bytes, &ParseLimits::default()).unwrap()
}

#[test]
fn reliable_transactions_pin_incarnations_and_never_retransmit_downstream() {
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
    let caller = Endpoint::Reliable {
        peer: source,
        transport: ReliableTransport::Tcp,
        id: FlowId::new(1).unwrap(),
    };
    let backend = Endpoint::Reliable {
        peer: upstream,
        transport: ReliableTransport::Tls,
        id: FlowId::new(2).unwrap(),
    };
    let replacement = Endpoint::Reliable {
        peer: source,
        transport: ReliableTransport::Tcp,
        id: FlowId::new(3).unwrap(),
    };
    assert!(engine.bind_reliable_endpoint(caller));
    assert!(engine.bind_reliable_endpoint(backend));
    let invite = parsed(b"INVITE sip:100@sip.lab.invalid SIP/2.0\r\nVia: SIP/2.0/TCP client.invalid:5061;branch=z9hG4bK-flow\r\nFrom: <sip:a@client.invalid>;tag=caller\r\nTo: <sip:100@sip.lab.invalid>\r\nCall-ID: flow\r\nCSeq: 1 INVITE\r\nMax-Forwards: 70\r\nContact: <sip:a@client.invalid>\r\nContent-Length: 0\r\n\r\n");
    assert!(!engine.receive(invite.clone(), source, 0).handled);
    assert!(
        !engine
            .receive_endpoint(invite.clone(), replacement, 0)
            .handled
    );
    let outcome = engine.receive_endpoint(invite.clone(), caller, 0);
    let (id, revision) = outcome
        .actions
        .iter()
        .find_map(|a| match a {
            Action::Route { id, revision, .. } => Some((*id, *revision)),
            _ => None,
        })
        .unwrap();
    assert!(engine.references_endpoint(caller));
    assert!(engine.references_endpoint(backend));
    assert!(!engine.release_reliable_endpoint(caller));
    assert!(!engine.bind_reliable_endpoint(replacement));
    let actions = engine.complete_route(
        id,
        revision,
        RouteDecision::Relay {
            uri: "sip:100@asterisk-a.invalid".into(),
        },
        1,
    );
    let bytes = actions
        .iter()
        .find_map(|a| match a {
            Action::Send { peer, bytes } if *peer == upstream => Some(bytes.clone()),
            _ => None,
        })
        .unwrap();
    let forwarded = parsed(&bytes);
    assert_eq!(forwarded.transaction_fields().unwrap().via.transport, "TLS");
    assert!(
        matches!(engine.resolve_send(upstream, bytes), Send::Reliable { endpoint, .. } if endpoint == backend)
    );
    assert!(
        !engine
            .tick(501)
            .iter()
            .any(|a| matches!(a, Action::Send { peer, .. } if *peer == upstream))
    );
    let ringing = parsed(&forwarded.local_response(180, "Ringing").unwrap());
    assert!(
        !engine
            .receive_endpoint(ringing.clone(), Endpoint::Udp(upstream), 502)
            .handled
    );
    assert!(engine.receive_endpoint(ringing, backend, 502).handled);
    let cancel = invite.derive_cancel().unwrap();
    let cancel_actions = engine.receive_endpoint(cancel, caller, 503).actions;
    assert!(cancel_actions.iter().any(|a| matches!(a, Action::Send { peer, bytes } if *peer == upstream && bytes.starts_with(b"CANCEL "))));
    assert!(
        !engine
            .tick(1003)
            .iter()
            .any(|a| matches!(a, Action::Send { peer, .. } if *peer == upstream))
    );
    let failure = parsed(&forwarded.local_response(487, "Request Terminated").unwrap());
    let final_actions = engine.receive_endpoint(failure, backend, 1004).actions;
    assert!(final_actions.iter().any(|a| matches!(a, Action::Send { peer, bytes } if *peer == upstream && bytes.starts_with(b"ACK "))));
    engine.tick(33_005);
    assert!(engine.release_reliable_endpoint(caller));
    assert!(engine.bind_reliable_endpoint(replacement));
    assert!(!engine.receive_endpoint(invite, caller, 33_006).handled);
}

#[test]
fn reverse_bye_uses_original_caller_flow_and_tcp_via() {
    let caller_addr = "127.0.0.1:5061".parse().unwrap();
    let backend_addr = "127.0.0.1:5070".parse().unwrap();
    let caller = Endpoint::Reliable {
        peer: caller_addr,
        transport: ReliableTransport::Tcp,
        id: FlowId::new(10).unwrap(),
    };
    let backend = Endpoint::Reliable {
        peer: backend_addr,
        transport: ReliableTransport::Tls,
        id: FlowId::new(11).unwrap(),
    };
    let mut engine = Engine::new(Config {
        advertised: "127.0.0.1:5060".parse().unwrap(),
        trusted_ingress: caller_addr,
        upstream: backend_addr,
        alternate: None,
        domain: "sip.lab.invalid".into(),
        target_domain: "asterisk-a.invalid".into(),
        max_transactions: 8,
    });
    assert!(engine.bind_reliable_endpoint(caller));
    assert!(engine.bind_reliable_endpoint(backend));
    let invite = parsed(b"INVITE sip:100@sip.lab.invalid SIP/2.0\r\nVia: SIP/2.0/TCP client.invalid:5061;branch=z9hG4bK-flow\r\nFrom: <sip:a@client.invalid>;tag=caller\r\nTo: <sip:100@sip.lab.invalid>\r\nCall-ID: flow\r\nCSeq: 1 INVITE\r\nMax-Forwards: 70\r\nContact: <sip:a@client.invalid>\r\nContent-Length: 0\r\n\r\n");
    let route = engine.receive_endpoint(invite, caller, 0);
    let (id, revision) = route
        .actions
        .iter()
        .find_map(|a| match a {
            Action::Route { id, revision, .. } => Some((*id, *revision)),
            _ => None,
        })
        .unwrap();
    let outgoing = engine.complete_route(
        id,
        revision,
        RouteDecision::Relay {
            uri: "sip:100@asterisk-a.invalid".into(),
        },
        1,
    );
    let forwarded = parsed(
        outgoing
            .iter()
            .find_map(|a| match a {
                Action::Send { peer, bytes } if *peer == backend_addr => Some(bytes),
                _ => None,
            })
            .unwrap(),
    );
    let response = String::from_utf8(forwarded.local_response(200, "OK").unwrap())
        .unwrap()
        .replace(
            "Content-Length:",
            "Contact: <sip:100@asterisk-a.invalid>\r\nContent-Length:",
        );
    let response = parsed(response.as_bytes());
    let tag = response
        .transaction_fields()
        .unwrap()
        .to_tag
        .unwrap()
        .to_owned();
    assert!(engine.receive_endpoint(response, backend, 2).handled);
    let reverse = format!(
        "BYE sip:a@client.invalid SIP/2.0\r\nVia: SIP/2.0/TLS asterisk-a.invalid:5070;branch=z9hG4bK-reverse\r\nFrom: <sip:100@sip.lab.invalid>;tag={tag}\r\nTo: <sip:a@client.invalid>;tag=caller\r\nCall-ID: flow\r\nCSeq: 2 BYE\r\nRoute: <sip:127.0.0.1:5060;lr>\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n"
    );
    let out = engine.receive_endpoint(parsed(reverse.as_bytes()), backend, 3);
    let bytes = out
        .actions
        .iter()
        .find_map(|a| match a {
            Action::Send { peer, bytes } if *peer == caller_addr => Some(bytes.clone()),
            _ => None,
        })
        .unwrap();
    assert_eq!(
        parsed(&bytes).transaction_fields().unwrap().via.transport,
        "TCP"
    );
    assert!(
        matches!(engine.resolve_send(caller_addr, bytes), Send::Reliable { endpoint, .. } if endpoint == caller)
    );
    assert!(
        !engine
            .tick(503)
            .iter()
            .any(|a| matches!(a, Action::Send { peer, .. } if *peer == caller_addr))
    );
}
