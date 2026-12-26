//! Registered WS/WSS calls remain admitted, transaction-owned and flow-pinned.
use ksip_sip::{Message, ParseLimits, StartLine};
use ksip_transaction::dialog_events::{EndReason, Kind};
use ksip_transaction::flow::{Endpoint, FlowId, ReliableTransport, Send};
use ksip_transaction::{Action, Engine, RegisteredAdmission, TransactionId};
use std::net::SocketAddr;

const DOMAIN: &str = "sip.lab.invalid";
const ADVERTISED: &str = "127.0.0.1:5060";
const ALICE: &str = "127.0.0.1:50001";
const BOB: &str = "127.0.0.1:50002";

fn addr(value: &str) -> SocketAddr {
    value.parse().unwrap()
}
fn parse(text: &str) -> Message {
    Message::parse_datagram(text.as_bytes(), &ParseLimits::default()).unwrap()
}
fn text(message: &Message) -> String {
    String::from_utf8(message.serialize()).unwrap()
}
fn changed(message: &Message, from: &str, to: &str) -> Message {
    let text = text(message);
    assert!(text.contains(from));
    parse(&text.replace(from, to))
}
fn endpoint(peer: &str, id: u64, transport: ReliableTransport) -> Endpoint {
    Endpoint::Reliable {
        peer: addr(peer),
        id: FlowId::new(id).unwrap(),
        transport,
    }
}
fn replacement(endpoint: Endpoint, id: u64) -> Endpoint {
    let Endpoint::Reliable {
        peer, transport, ..
    } = endpoint
    else {
        panic!("expected web endpoint")
    };
    Endpoint::Reliable {
        peer,
        transport,
        id: FlowId::new(id).unwrap(),
    }
}
fn contact(user: &str, transport: ReliableTransport) -> String {
    format!(
        "sip:{user}@{user}-web.invalid;transport={}",
        if transport == ReliableTransport::Wss {
            "wss"
        } else {
            "ws"
        }
    )
}
fn original(source_contact: &str) -> Message {
    parse(&format!(
        "INVITE sip:bob@{DOMAIN} SIP/2.0\r\nVia: SIP/2.0/WS alice.invalid:5061;branch=z9hG4bK-registered-web\r\nFrom: <sip:alice@{DOMAIN}>;tag=caller\r\nTo: <sip:bob@{DOMAIN}>\r\nCall-ID: registered-web\r\nCSeq: 1 INVITE\r\nMax-Forwards: 70\r\nContact: <{source_contact}>\r\nContent-Length: 0\r\n\r\n"
    ))
}

struct Setup {
    engine: Engine,
    source: Endpoint,
    destination: Endpoint,
    admission: RegisteredAdmission,
    invite: Message,
    target: String,
}
fn setup(source_mode: ReliableTransport, destination_mode: ReliableTransport) -> Setup {
    let source = endpoint(ALICE, 1, source_mode);
    let destination = endpoint(BOB, 2, destination_mode);
    let admission = RegisteredAdmission {
        source_aor: format!("sip:alice@{DOMAIN}"),
        source_contact: contact("alice", source_mode),
        recipient_aor: format!("sip:bob@{DOMAIN}"),
    };
    let mut engine = Engine::new_registered(addr(ADVERTISED), DOMAIN.into(), 8);
    assert!(engine.configure_registered_web(Some(8080), Some(8443)));
    assert!(engine.bind_registered_web(source));
    assert!(engine.bind_registered_web(destination));
    engine.set_active_generation(7);
    assert!(engine.enable_dialog_events(8));
    let invite = original(&admission.source_contact);
    Setup {
        engine,
        source,
        destination,
        admission,
        invite,
        target: contact("bob", destination_mode),
    }
}
fn native_send(engine: &Engine, actions: &[Action], endpoint: Endpoint) -> Message {
    let matches: Vec<_> = actions
        .iter()
        .filter_map(|action| match action {
            Action::Send { peer, bytes } if *peer == endpoint.peer() => Some(bytes),
            _ => None,
        })
        .collect();
    assert_eq!(matches.len(), 1);
    assert!(
        matches!(engine.resolve_send(endpoint.peer(), matches[0].clone()), Send::Reliable { endpoint: actual, .. } if actual == endpoint)
    );
    Message::parse_datagram(matches[0], &ParseLimits::default()).unwrap()
}
fn requests(actions: &[Action], method: &str) -> Vec<(SocketAddr, Message)> {
    actions.iter().filter_map(|action| match action {
        Action::Send { peer, bytes } => {
            let message = Message::parse_datagram(bytes, &ParseLimits::default()).unwrap();
            matches!(message.start_line(), StartLine::Request { method: actual, .. } if actual == method).then_some((*peer, message))
        }, _ => None,
    }).collect()
}
fn statuses(actions: &[Action]) -> Vec<u16> {
    actions
        .iter()
        .filter_map(|action| match action {
            Action::Send { bytes, .. } => {
                match Message::parse_datagram(bytes, &ParseLimits::default())
                    .unwrap()
                    .start_line()
                {
                    StartLine::Response { status, .. } => Some(*status),
                    _ => None,
                }
            }
            _ => None,
        })
        .collect()
}
fn begin(setup: &mut Setup) -> (TransactionId, u64) {
    let outcome = setup.engine.receive_registered_web(
        setup.invite.clone(),
        setup.source,
        setup.admission.clone(),
        0,
    );
    assert!(outcome.handled);
    let routes: Vec<_> = outcome
        .actions
        .iter()
        .filter_map(|action| match action {
            Action::Route {
                id,
                revision,
                peer,
                admission,
                ..
            } => {
                assert_eq!(*peer, setup.source.peer());
                assert!(admission.as_ref() == Some(&setup.admission));
                Some((*id, *revision))
            }
            _ => None,
        })
        .collect();
    assert_eq!(routes.len(), 1);
    assert_eq!(statuses(&outcome.actions), [100]);
    native_send(&setup.engine, &outcome.actions, setup.source);
    assert_eq!(
        setup.engine.registered_web_source(routes[0].0),
        Some(setup.source)
    );
    routes[0]
}
fn commit(setup: &mut Setup, id: TransactionId, revision: u64, now: u64) -> Message {
    let actions = setup.engine.complete_registered_web(
        id,
        revision,
        "sip:bob@location.invalid",
        &setup.admission,
        &setup.target,
        setup.destination,
        now,
    );
    assert_eq!(actions.len(), 1);
    let forwarded = native_send(&setup.engine, &actions, setup.destination);
    assert!(
        matches!(forwarded.start_line(), StartLine::Request { method, uri } if method == "INVITE" && uri == &setup.target)
    );
    let secure = matches!(
        setup.destination,
        Endpoint::Reliable {
            transport: ReliableTransport::Wss,
            ..
        }
    );
    assert_eq!(
        forwarded.transaction_fields().unwrap().via.transport,
        if secure { "WSS" } else { "WS" }
    );
    assert_eq!(
        forwarded.transaction_fields().unwrap().via.sent_by,
        if secure {
            "127.0.0.1:8443"
        } else {
            "127.0.0.1:8080"
        }
    );
    assert_eq!(setup.engine.transaction_generation(id), Some(7));
    forwarded
}
fn response(request: &Message, status: u16, target: &str) -> Message {
    let mut wire =
        String::from_utf8(request.local_response(status, "Test Response").unwrap()).unwrap();
    if matches!(request.start_line(), StartLine::Request { method, .. } if method == "INVITE") {
        let generated = parse(&wire)
            .transaction_fields()
            .unwrap()
            .to_tag
            .unwrap()
            .to_owned();
        wire = wire.replace(&format!(";tag={generated}"), ";tag=callee");
        if status == 200 {
            wire = wire.replace(
                "Content-Length:",
                &format!("Contact: <{target}>\r\nContent-Length:"),
            );
        }
    }
    parse(&wire)
}
fn dialog_request(setup: &Setup, method: &str, cseq: u32, route: &str, reverse: bool) -> Message {
    let (uri, from, to, via) = if reverse {
        (
            &setup.admission.source_contact,
            format!("<sip:bob@{DOMAIN}>;tag=callee"),
            format!("<sip:alice@{DOMAIN}>;tag=caller"),
            "bob.invalid:5062",
        )
    } else {
        (
            &setup.target,
            format!("<sip:alice@{DOMAIN}>;tag=caller"),
            format!("<sip:bob@{DOMAIN}>;tag=callee"),
            "alice.invalid:5061",
        )
    };
    parse(&format!(
        "{method} {uri} SIP/2.0\r\nVia: SIP/2.0/WS {via};branch=z9hG4bK-{method}-{cseq}-{reverse}\r\nFrom: {from}\r\nTo: {to}\r\nCall-ID: registered-web\r\nCSeq: {cseq} {method}\r\nRoute: {route}\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n"
    ))
}
fn failure_ack(final_response: &Message) -> Message {
    let tag = final_response.transaction_fields().unwrap().to_tag.unwrap();
    parse(&format!(
        "ACK sip:bob@{DOMAIN} SIP/2.0\r\nVia: SIP/2.0/WS alice.invalid:5061;branch=z9hG4bK-registered-web\r\nFrom: <sip:alice@{DOMAIN}>;tag=caller\r\nTo: <sip:bob@{DOMAIN}>;tag={tag}\r\nCall-ID: registered-web\r\nCSeq: 1 ACK\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n"
    ))
}
fn learned_route(forwarded: &Message, secure: bool) -> String {
    let routes: Vec<_> = forwarded.header_values("record-route").collect();
    assert_eq!(routes.len(), 1);
    assert_eq!(
        routes[0],
        if secure {
            "<sips:127.0.0.1:8443;transport=ws;lr>"
        } else {
            "<sip:127.0.0.1:8080;transport=ws;lr>"
        }
    );
    routes[0].to_owned()
}

#[test]
fn web_configuration_and_binding_are_explicit_exclusive_and_transport_scoped() {
    let mut engine = Engine::new_registered(addr(ADVERTISED), DOMAIN.into(), 8);
    let source = endpoint(ALICE, 1, ReliableTransport::Ws);
    assert!(!engine.bind_registered_web(source));
    assert!(!engine.configure_registered_web(None, None));
    assert!(!engine.configure_registered_web(Some(0), None));
    assert!(engine.configure_registered_web(Some(8080), Some(8443)));
    assert!(!engine.configure_registered_web(Some(8080), Some(8443)));
    assert!(!engine.bind_registered_web(Endpoint::Udp(addr(ALICE))));
    for transport in [ReliableTransport::Tcp, ReliableTransport::Tls] {
        assert!(!engine.bind_registered_web(endpoint(ALICE, 1, transport)));
    }
    assert!(engine.bind_registered_web(source));
    assert!(engine.bind_registered_web(source));
    assert!(!engine.bind_registered_web(replacement(source, 3)));
    assert!(!engine.bind_registered_web(endpoint(BOB, 1, ReliableTransport::Ws)));
    assert!(!engine.bind_registered_web(endpoint(ADVERTISED, 4, ReliableTransport::Ws)));
}

#[test]
fn udp_registered_transactions_and_web_flow_leases_cannot_claim_each_others_peer_tuple() {
    let udp_contact = format!("sip:alice@{ALICE}");
    let udp_invite = changed(&original(&udp_contact), "SIP/2.0/WS", "SIP/2.0/UDP");
    let proof = RegisteredAdmission {
        source_aor: format!("sip:alice@{DOMAIN}"),
        source_contact: udp_contact,
        recipient_aor: format!("sip:bob@{DOMAIN}"),
    };
    let mut engine = Engine::new_registered(addr(ADVERTISED), DOMAIN.into(), 8);
    assert!(engine.configure_registered_web(Some(8080), Some(8443)));
    let pending = engine.receive_registered(udp_invite.clone(), addr(ALICE), proof.clone(), 0);
    let (id, revision) = pending
        .actions
        .iter()
        .find_map(|action| match action {
            Action::Route { id, revision, .. } => Some((*id, *revision)),
            _ => None,
        })
        .unwrap();
    assert_eq!(engine.registered_web_source(id), None);
    assert!(!engine.bind_registered_web(endpoint(ALICE, 1, ReliableTransport::Ws)));
    assert!(engine.bind_registered_web(endpoint(BOB, 2, ReliableTransport::Ws)));
    let denied = engine.complete_registered(
        id,
        revision,
        "sip:bob@location.invalid",
        &proof,
        &format!("sip:bob@{BOB}"),
        addr(BOB),
        1,
    );
    assert!(requests(&denied, "INVITE").is_empty());
    assert!(
        denied
            .iter()
            .all(|action| !matches!(action, Action::Send { peer, .. } if *peer == addr(BOB)))
    );

    let mut setup = setup(ReliableTransport::Ws, ReliableTransport::Ws);
    assert!(
        setup
            .engine
            .receive_registered(udp_invite.clone(), addr(ALICE), proof, 0)
            .actions
            .is_empty()
    );
    assert!(
        setup
            .engine
            .receive(udp_invite.clone(), addr(ALICE), 0)
            .actions
            .is_empty()
    );
    assert!(
        setup
            .engine
            .receive_endpoint(udp_invite, Endpoint::Udp(addr(ALICE)), 0)
            .actions
            .is_empty()
    );
    assert!(setup.engine.quiescence_snapshot().is_quiescent());
    let (id, revision) = begin(&mut setup);
    commit(&mut setup, id, revision, 10);
}

#[test]
fn invalid_admission_transport_and_flow_do_not_create_guest_work_or_poison_valid_invite() {
    for mode in [ReliableTransport::Ws, ReliableTransport::Wss] {
        let mut setup = setup(mode, mode);
        assert!(
            setup
                .engine
                .receive_endpoint(setup.invite.clone(), setup.source, 0)
                .actions
                .is_empty()
        );
        for field in 0..3 {
            let mut proof = setup.admission.clone();
            match field {
                0 => proof.source_aor = format!("sip:mallory@{DOMAIN}"),
                1 => proof.source_contact = "sip:other@other.invalid;transport=ws".into(),
                _ => proof.recipient_aor = format!("sip:mallory@{DOMAIN}"),
            }
            assert!(
                setup
                    .engine
                    .receive_registered_web(setup.invite.clone(), setup.source, proof, 0)
                    .actions
                    .is_empty()
            );
            assert!(setup.engine.quiescence_snapshot().is_quiescent());
        }
        for source in [
            Endpoint::Udp(setup.source.peer()),
            replacement(setup.source, 99),
            endpoint(ALICE, 1, ReliableTransport::Tcp),
        ] {
            assert!(
                setup
                    .engine
                    .receive_registered_web(
                        setup.invite.clone(),
                        source,
                        setup.admission.clone(),
                        0
                    )
                    .actions
                    .is_empty()
            );
        }
        for bad in [
            changed(&setup.invite, "SIP/2.0/WS", "SIP/2.0/UDP"),
            changed(&setup.invite, "SIP/2.0/WS", "SIP/2.0/TCP"),
            changed(
                &setup.invite,
                "INVITE sip:bob@sip.lab.invalid",
                "INVITE sip:bob@outside.invalid",
            ),
            changed(
                &setup.invite,
                "Max-Forwards:",
                "Route: <sip:outside.invalid;lr>\r\nMax-Forwards:",
            ),
            changed(
                &setup.invite,
                "Max-Forwards:",
                "Path: <sip:outside.invalid;lr>\r\nMax-Forwards:",
            ),
        ] {
            assert!(
                setup
                    .engine
                    .receive_registered_web(bad, setup.source, setup.admission.clone(), 0)
                    .actions
                    .is_empty()
            );
        }
        let (id, revision) = begin(&mut setup);
        let duplicate = setup.engine.receive_registered_web(
            setup.invite.clone(),
            setup.source,
            setup.admission.clone(),
            1,
        );
        assert!(
            duplicate
                .actions
                .iter()
                .all(|action| !matches!(action, Action::Route { .. }))
        );
        assert_eq!(statuses(&duplicate.actions), [100]);
        assert_eq!(setup.engine.quiescence_snapshot().transactions, 1);
        commit(&mut setup, id, revision, 10);
    }
}

#[test]
fn stale_proofs_abandon_pending_work_and_stale_revisions_cannot_change_the_pinned_source() {
    for field in 0..3 {
        let mut setup = setup(ReliableTransport::Ws, ReliableTransport::Ws);
        let (id, revision) = begin(&mut setup);
        let mut stale = setup.admission.clone();
        match field {
            0 => stale.source_aor = "sip:other@sip.lab.invalid".into(),
            1 => stale.source_contact.push_str(";ob"),
            _ => stale.recipient_aor = "sip:other@sip.lab.invalid".into(),
        }
        assert!(
            setup
                .engine
                .complete_registered_web(
                    id,
                    revision,
                    "sip:bob@location.invalid",
                    &stale,
                    &setup.target,
                    setup.destination,
                    1
                )
                .is_empty()
        );
        assert!(setup.engine.transaction_generation(id).is_none());
        assert!(
            setup
                .engine
                .complete_registered_web(
                    id,
                    revision,
                    "sip:bob@location.invalid",
                    &setup.admission,
                    &setup.target,
                    setup.destination,
                    2
                )
                .is_empty()
        );
        assert!(setup.engine.quiescence_snapshot().is_quiescent());
    }
    let mut setup = setup(ReliableTransport::Wss, ReliableTransport::Wss);
    let (id, revision) = begin(&mut setup);
    assert!(
        setup
            .engine
            .complete_registered_web(
                id,
                revision + 1,
                "sip:bob@location.invalid",
                &setup.admission,
                &setup.target,
                setup.destination,
                1
            )
            .is_empty()
    );
    assert_eq!(setup.engine.registered_web_source(id), Some(setup.source));
    setup.engine.set_active_generation(8);
    commit(&mut setup, id, revision, 2);
    assert!(
        setup
            .engine
            .complete_registered_web(
                id,
                revision,
                "sip:bob@location.invalid",
                &setup.admission,
                &setup.target,
                setup.destination,
                3
            )
            .is_empty()
    );
}

#[test]
fn guest_target_and_destination_must_remain_authorized_bound_and_in_the_same_web_mode() {
    for guest in ["sip:alice@location.invalid", "sip:bob@attacker.invalid"] {
        let mut setup = setup(ReliableTransport::Ws, ReliableTransport::Ws);
        let (id, revision) = begin(&mut setup);
        let denied = setup.engine.complete_registered_web(
            id,
            revision,
            guest,
            &setup.admission,
            &setup.target,
            setup.destination,
            1,
        );
        assert_eq!(statuses(&denied), [403]);
        native_send(&setup.engine, &denied, setup.source);
        assert!(requests(&denied, "INVITE").is_empty());
    }
    for destination in [
        Endpoint::Udp(addr(BOB)),
        endpoint(BOB, 99, ReliableTransport::Ws),
        endpoint("127.0.0.1:50003", 3, ReliableTransport::Ws),
    ] {
        let mut setup = setup(ReliableTransport::Ws, ReliableTransport::Ws);
        let (id, revision) = begin(&mut setup);
        let denied = setup.engine.complete_registered_web(
            id,
            revision,
            "sip:bob@location.invalid",
            &setup.admission,
            &setup.target,
            destination,
            1,
        );
        assert_eq!(statuses(&denied), [403]);
        assert!(requests(&denied, "INVITE").is_empty());
    }
    for target in [
        "sip:bob@bob-web.invalid;transport=tcp",
        "sip:bob@bob-web.invalid;transport=udp",
        "sip:bob@bob-web.invalid?method=BYE",
        "sips:bob@bob-web.invalid;transport=ws",
    ] {
        let mut setup = setup(ReliableTransport::Ws, ReliableTransport::Ws);
        let (id, revision) = begin(&mut setup);
        let denied = setup.engine.complete_registered_web(
            id,
            revision,
            "sip:bob@location.invalid",
            &setup.admission,
            target,
            setup.destination,
            1,
        );
        assert_eq!(statuses(&denied), [403]);
        assert!(requests(&denied, "INVITE").is_empty());
    }
    for (source, destination) in [
        (ReliableTransport::Ws, ReliableTransport::Wss),
        (ReliableTransport::Wss, ReliableTransport::Ws),
    ] {
        let mut setup = setup(source, destination);
        let (id, revision) = begin(&mut setup);
        let denied = setup.engine.complete_registered_web(
            id,
            revision,
            "sip:bob@location.invalid",
            &setup.admission,
            &setup.target,
            setup.destination,
            1,
        );
        assert_eq!(statuses(&denied), [403]);
        assert!(requests(&denied, "INVITE").is_empty());
    }
}

#[test]
fn successful_ws_and_wss_dialogs_use_learned_routes_and_exact_flows_after_transaction_drain() {
    for mode in [ReliableTransport::Ws, ReliableTransport::Wss] {
        for reverse in [false, true] {
            let mut setup = setup(mode, mode);
            let (id, revision) = begin(&mut setup);
            setup.engine.set_active_generation(8);
            let forwarded = commit(&mut setup, id, revision, 10);
            let route = learned_route(&forwarded, mode == ReliableTransport::Wss);
            for now in [510, 1010] {
                assert!(setup.engine.tick(now).is_empty());
            }
            let ok = response(&forwarded, 200, &setup.target);
            assert!(
                setup
                    .engine
                    .receive_endpoint(ok.clone(), replacement(setup.destination, 99), 1020)
                    .actions
                    .is_empty()
            );
            assert!(
                setup
                    .engine
                    .receive_endpoint(ok.clone(), Endpoint::Udp(setup.destination.peer()), 1021)
                    .actions
                    .is_empty()
            );
            let accepted = setup.engine.receive_endpoint(ok, setup.destination, 1022);
            native_send(&setup.engine, &accepted.actions, setup.source);
            assert_eq!(setup.engine.quiescence_snapshot().dialogs, 1);
            assert_eq!(
                setup.engine.drain_dialog_events().unwrap().events[0].kind,
                Kind::Confirmed
            );
            let duplicate = setup.engine.receive_registered_web(
                setup.invite.clone(),
                setup.source,
                setup.admission.clone(),
                1023,
            );
            assert_eq!(statuses(&duplicate.actions), [200]);
            assert!(
                duplicate
                    .actions
                    .iter()
                    .all(|action| !matches!(action, Action::Route { .. }))
            );
            assert!(setup.engine.tick(40_000).is_empty());
            assert!(setup.engine.transaction_generation(id).is_none());
            assert_eq!(setup.engine.live_generations(), [7]);
            assert!(!setup.engine.release_reliable_endpoint(setup.destination));
            assert!(
                !setup
                    .engine
                    .bind_registered_web(replacement(setup.destination, 4))
            );
            let bad_ack = dialog_request(&setup, "ACK", 2, &route, false);
            assert!(
                setup
                    .engine
                    .receive_endpoint(bad_ack, setup.source, 40_001)
                    .actions
                    .is_empty()
            );
            let ack = dialog_request(&setup, "ACK", 1, &route, false);
            assert!(
                setup
                    .engine
                    .receive_endpoint(ack.clone(), replacement(setup.source, 3), 40_002)
                    .actions
                    .is_empty()
            );
            let outgoing = setup.engine.receive_endpoint(ack, setup.source, 40_003);
            let forwarded_ack = native_send(&setup.engine, &outgoing.actions, setup.destination);
            assert!(forwarded_ack.header_values("route").next().is_none());
            let bye = dialog_request(&setup, "BYE", 2, &route, reverse);
            let (source, destination) = if reverse {
                (setup.destination, setup.source)
            } else {
                (setup.source, setup.destination)
            };
            let outgoing = setup.engine.receive_endpoint(bye, source, 40_004);
            let forwarded_bye = native_send(&setup.engine, &outgoing.actions, destination);
            assert!(forwarded_bye.header_values("route").next().is_none());
            let done = setup.engine.receive_endpoint(
                response(&forwarded_bye, 200, &setup.target),
                destination,
                40_005,
            );
            native_send(&setup.engine, &done.actions, source);
            assert_eq!(setup.engine.quiescence_snapshot().dialogs, 0);
            assert!(setup.engine.tick(80_100).is_empty());
            assert!(setup.engine.quiescence_snapshot().is_quiescent());
            assert!(setup.engine.release_reliable_endpoint(setup.source));
            assert!(setup.engine.release_reliable_endpoint(setup.destination));
        }
    }
}

#[test]
fn reliable_deadline_is_native_without_guest_duplication_or_udp_retransmission() {
    for mode in [ReliableTransport::Ws, ReliableTransport::Wss] {
        let mut setup = setup(mode, mode);
        let (id, revision) = begin(&mut setup);
        commit(&mut setup, id, revision, 10);
        for now in [510, 1010, 31_999] {
            assert!(setup.engine.tick(now).is_empty());
        }
        let timeout = setup.engine.tick(32_000);
        assert_eq!(statuses(&timeout), [408]);
        native_send(&setup.engine, &timeout, setup.source);
        assert!(requests(&timeout, "INVITE").is_empty());
        assert!(setup.engine.tick(32_500).is_empty());
        assert!(
            setup
                .engine
                .complete_registered_web(
                    id,
                    revision,
                    "sip:bob@location.invalid",
                    &setup.admission,
                    &setup.target,
                    setup.destination,
                    32_501
                )
                .is_empty()
        );
        let duplicate = setup.engine.receive_registered_web(
            setup.invite.clone(),
            setup.source,
            setup.admission.clone(),
            32_502,
        );
        assert_eq!(statuses(&duplicate.actions), [408]);
        assert!(
            duplicate
                .actions
                .iter()
                .all(|action| !matches!(action, Action::Route { .. }))
        );
        assert!(setup.engine.tick(64_001).is_empty());
        assert!(setup.engine.quiescence_snapshot().is_quiescent());
        let mut pending = self::setup(mode, mode);
        let (id, revision) = begin(&mut pending);
        let expired = pending.engine.complete_registered_web(
            id,
            revision,
            "sip:bob@location.invalid",
            &pending.admission,
            &pending.target,
            pending.destination,
            32_000,
        );
        assert_eq!(statuses(&expired), [408]);
        assert!(requests(&expired, "INVITE").is_empty());
        native_send(&pending.engine, &expired, pending.source);
        assert!(pending.engine.tick(64_001).is_empty());
        assert!(pending.engine.quiescence_snapshot().is_quiescent());
    }
}

#[test]
fn spoofed_web_responses_cannot_retarget_or_confirm_a_registered_dialog() {
    for mode in [ReliableTransport::Ws, ReliableTransport::Wss] {
        let mut setup = setup(mode, mode);
        let (id, revision) = begin(&mut setup);
        let forwarded = commit(&mut setup, id, revision, 10);
        let valid = response(&forwarded, 200, &setup.target);
        for forged in [
            changed(
                &valid,
                &setup.target,
                "sip:other@other-web.invalid;transport=ws",
            ),
            changed(&valid, ";tag=caller", ";tag=forged"),
            changed(&valid, "Call-ID: registered-web", "Call-ID: other-call"),
            changed(&valid, "CSeq: 1 INVITE", "CSeq: 2 INVITE"),
            changed(
                &valid,
                "alice.invalid:5061;branch=z9hG4bK-registered-web",
                "forged.invalid:5061;branch=z9hG4bK-registered-web",
            ),
        ] {
            assert!(
                setup
                    .engine
                    .receive_endpoint(forged, setup.destination, 20)
                    .actions
                    .is_empty()
            );
            assert_eq!(setup.engine.quiescence_snapshot().dialogs, 0);
        }
        let accepted = setup.engine.receive_endpoint(valid, setup.destination, 21);
        assert_eq!(statuses(&accepted.actions), [200]);
        native_send(&setup.engine, &accepted.actions, setup.source);
        assert_eq!(setup.engine.quiescence_snapshot().dialogs, 1);
    }
}

#[test]
fn cancel_while_guest_pending_prevents_late_registered_web_relay_and_consumes_failure_ack() {
    for mode in [ReliableTransport::Ws, ReliableTransport::Wss] {
        let mut setup = setup(mode, mode);
        let (id, revision) = begin(&mut setup);
        let cancel = setup.invite.derive_cancel().unwrap();
        assert!(
            setup
                .engine
                .receive_endpoint(cancel.clone(), replacement(setup.source, 3), 1)
                .actions
                .is_empty()
        );
        let cancelled = setup.engine.receive_endpoint(cancel, setup.source, 2);
        assert_eq!(statuses(&cancelled.actions), [200, 487]);
        assert!(requests(&cancelled.actions, "CANCEL").is_empty());
        let failure = cancelled
            .actions
            .iter()
            .find_map(|action| match action {
                Action::Send { bytes, .. } => {
                    let message = Message::parse_datagram(bytes, &ParseLimits::default()).unwrap();
                    matches!(
                        message.start_line(),
                        StartLine::Response { status: 487, .. }
                    )
                    .then_some(message)
                }
                _ => None,
            })
            .unwrap();
        assert!(
            setup
                .engine
                .complete_registered_web(
                    id,
                    revision,
                    "sip:bob@location.invalid",
                    &setup.admission,
                    &setup.target,
                    setup.destination,
                    3
                )
                .is_empty()
        );
        assert!(
            setup
                .engine
                .receive_endpoint(failure_ack(&failure), setup.source, 4)
                .actions
                .is_empty()
        );
        assert!(setup.engine.tick(1000).is_empty());
        assert!(setup.engine.tick(40_000).is_empty());
        assert!(setup.engine.quiescence_snapshot().is_quiescent());
    }
}

#[test]
fn routed_cancel_and_non2xx_ack_remain_on_the_native_web_flows_without_retransmission() {
    for mode in [ReliableTransport::Ws, ReliableTransport::Wss] {
        let mut setup = setup(mode, mode);
        let (id, revision) = begin(&mut setup);
        let forwarded = commit(&mut setup, id, revision, 10);
        let ringing = setup.engine.receive_endpoint(
            response(&forwarded, 180, &setup.target),
            setup.destination,
            20,
        );
        native_send(&setup.engine, &ringing.actions, setup.source);
        let cancelled =
            setup
                .engine
                .receive_endpoint(setup.invite.derive_cancel().unwrap(), setup.source, 21);
        assert_eq!(statuses(&cancelled.actions), [200]);
        let cancel = requests(&cancelled.actions, "CANCEL");
        assert_eq!(cancel.len(), 1);
        assert_eq!(cancel[0].0, setup.destination.peer());
        assert!(
            matches!(setup.engine.resolve_send(cancel[0].0, cancel[0].1.serialize()), Send::Reliable { endpoint, .. } if endpoint == setup.destination)
        );
        setup.engine.receive_endpoint(
            response(&cancel[0].1, 200, &setup.target),
            setup.destination,
            22,
        );
        assert!(setup.engine.tick(521).is_empty());
        let failed = setup.engine.receive_endpoint(
            response(&forwarded, 487, &setup.target),
            setup.destination,
            522,
        );
        assert_eq!(statuses(&failed.actions), [487]);
        assert_eq!(requests(&failed.actions, "ACK").len(), 1);
        let failure = native_send(&setup.engine, &failed.actions, setup.source);
        native_send(&setup.engine, &failed.actions, setup.destination);
        assert!(
            setup
                .engine
                .receive_endpoint(failure_ack(&failure), setup.source, 523)
                .actions
                .is_empty()
        );
        assert!(setup.engine.tick(1022).is_empty());
        assert!(setup.engine.tick(40_000).is_empty());
        assert!(setup.engine.quiescence_snapshot().is_quiescent());
    }
}

#[test]
fn closed_source_abandons_pending_proof_and_old_incarnation_cannot_rebind_it() {
    let mut setup = setup(ReliableTransport::Ws, ReliableTransport::Ws);
    let (id, revision) = begin(&mut setup);
    assert!(
        setup
            .engine
            .disconnect_dialog_endpoint(setup.source, 1)
            .unwrap()
            .is_empty()
    );
    assert!(
        setup
            .engine
            .complete_registered_web(
                id,
                revision,
                "sip:bob@location.invalid",
                &setup.admission,
                &setup.target,
                setup.destination,
                2
            )
            .is_empty()
    );
    assert!(setup.engine.transaction_generation(id).is_none());
    let newer = replacement(setup.source, 3);
    assert!(!setup.engine.bind_registered_web(newer));
    assert!(setup.engine.release_reliable_endpoint(setup.source));
    assert!(setup.engine.bind_registered_web(newer));
    assert!(
        setup
            .engine
            .receive_registered_web(
                setup.invite.clone(),
                setup.source,
                setup.admission.clone(),
                3
            )
            .actions
            .is_empty()
    );
    assert!(setup.engine.quiescence_snapshot().is_quiescent());
}

#[test]
fn closed_dialog_is_not_resurrected_by_late_packets_or_a_replacement_connection() {
    for mode in [ReliableTransport::Ws, ReliableTransport::Wss] {
        for close_source in [false, true] {
            let mut setup = setup(mode, mode);
            let (id, revision) = begin(&mut setup);
            let forwarded = commit(&mut setup, id, revision, 10);
            let route = learned_route(&forwarded, mode == ReliableTransport::Wss);
            let ok = response(&forwarded, 200, &setup.target);
            setup
                .engine
                .receive_endpoint(ok.clone(), setup.destination, 20);
            setup.engine.drain_dialog_events().unwrap();
            let closed = if close_source {
                setup.source
            } else {
                setup.destination
            };
            assert!(
                setup
                    .engine
                    .disconnect_dialog_endpoint(closed, 21)
                    .unwrap()
                    .is_empty()
            );
            assert_eq!(setup.engine.quiescence_snapshot().dialogs, 0);
            let ended = setup.engine.drain_dialog_events().unwrap();
            assert_eq!(ended.events.len(), 1);
            assert_eq!(ended.events[0].kind, Kind::Ended(EndReason::Disconnected));
            let newer = replacement(closed, 99);
            assert!(!setup.engine.release_reliable_endpoint(closed));
            assert!(!setup.engine.bind_registered_web(newer));
            let bye = dialog_request(&setup, "BYE", 2, &route, false);
            assert!(
                setup
                    .engine
                    .receive_endpoint(bye, setup.source, 22)
                    .actions
                    .is_empty()
            );
            assert!(setup.engine.tick(40_000).is_empty());
            assert!(setup.engine.release_reliable_endpoint(closed));
            assert!(setup.engine.bind_registered_web(newer));
            assert!(
                setup
                    .engine
                    .receive_endpoint(ok.clone(), setup.destination, 40_001)
                    .actions
                    .is_empty()
            );
            let ack = dialog_request(&setup, "ACK", 1, &route, false);
            assert!(
                setup
                    .engine
                    .receive_endpoint(ack, setup.source, 40_002)
                    .actions
                    .is_empty()
            );
            assert!(
                setup
                    .engine
                    .dialog_event_snapshot()
                    .unwrap()
                    .active
                    .is_empty()
            );
        }
    }
}
