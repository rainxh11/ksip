use ksip_sip::{Message, ParseLimits};
use ksip_transaction::{Action, Engine, RegisteredAdmission, cluster_hop::Identity};
use std::net::SocketAddr;

fn addr(s: &str) -> SocketAddr {
    s.parse().unwrap()
}
fn msg(s: &str) -> Message {
    Message::parse_datagram(s.as_bytes(), &ParseLimits::default()).unwrap()
}
fn sent(a: &Action) -> (SocketAddr, Message) {
    match a {
        Action::Send { peer, bytes } => (
            *peer,
            Message::parse_datagram(bytes, &ParseLimits::default()).unwrap(),
        ),
        _ => panic!("not a send"),
    }
}
fn identity(revision: u64) -> Identity {
    Identity::new(2, 7, "tenant", "sip:bob@sip.lab.invalid", revision, 11).unwrap()
}
fn admission() -> RegisteredAdmission {
    RegisteredAdmission {
        source_aor: "sip:alice@sip.lab.invalid".into(),
        source_contact: "sip:alice@127.0.0.1:15062".into(),
        recipient_aor: "sip:bob@sip.lab.invalid".into(),
    }
}
fn invite() -> Message {
    msg(
        "INVITE sip:bob@sip.lab.invalid SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:15062;branch=z9hG4bK-client\r\nFrom: <sip:alice@sip.lab.invalid>;tag=alice\r\nTo: <sip:bob@sip.lab.invalid>\r\nCall-ID: cluster-test\r\nCSeq: 1 INVITE\r\nMax-Forwards: 70\r\nContact: <sip:alice@127.0.0.1:15062>\r\nContent-Length: 0\r\n\r\n",
    )
}
fn response(request: &Message, status: u16, method: &str) -> Message {
    let mut s = format!("SIP/2.0 {status} OK\r\n");
    for via in request.header_values("via") {
        s.push_str(&format!("Via: {via}\r\n"));
    }
    for rr in request.header_values("record-route") {
        s.push_str(&format!("Record-Route: {rr}\r\n"));
    }
    let from = request.header_values("from").next().unwrap();
    let mut to = request.header_values("to").next().unwrap().to_owned();
    if !to.contains(";tag=") {
        to.push_str(";tag=bob");
    }
    let callid = request.header_values("call-id").next().unwrap();
    let cseq = request.transaction_fields().unwrap().cseq_number;
    s.push_str(&format!(
        "From: {from}\r\nTo: {to}\r\nCall-ID: {callid}\r\nCSeq: {cseq} {method}\r\n"
    ));
    if status == 200 && method == "INVITE" {
        s.push_str("Contact: <sip:bob@127.0.0.1:15063>\r\n");
    }
    s.push_str("Content-Length: 0\r\n\r\n");
    msg(&s)
}
fn setup() -> (Engine, Engine, Message, Message) {
    let mut replica = Engine::new_registered(addr("127.0.0.1:15060"), "sip.lab.invalid".into(), 16);
    let mut owner = Engine::new_registered(addr("127.0.0.1:15061"), "sip.lab.invalid".into(), 16);
    assert!(replica.enable_cluster_replica(addr("127.0.0.1:15061")));
    assert!(owner.enable_cluster_owner(addr("127.0.0.1:15060")));
    let actions = replica
        .receive_registered(invite(), addr("127.0.0.1:15062"), admission(), 0)
        .actions;
    let (id, rev) = actions
        .iter()
        .find_map(|a| match a {
            Action::Route { id, revision, .. } => Some((*id, *revision)),
            _ => None,
        })
        .unwrap();
    let forwarded = replica.complete_cluster_replica(
        id,
        rev,
        "sip:bob@location.invalid",
        &admission(),
        identity(3),
        "sip:bob@127.0.0.1:15063",
        1,
    );
    assert_eq!(forwarded.len(), 1);
    let (peer, first) = sent(&forwarded[0]);
    assert_eq!(peer, addr("127.0.0.1:15061"));
    assert!(replica.cluster_identity_for_message(&first) == Some(identity(3)));
    assert!(
        !owner
            .receive(first.clone(), addr("127.0.0.1:15060"), 2)
            .handled
    );
    let owner_actions = owner
        .receive_cluster_initial(
            first.clone(),
            identity(3),
            "sip:bob@127.0.0.1:15063",
            addr("127.0.0.1:15063"),
            3,
        )
        .actions;
    let second = owner_actions
        .iter()
        .find_map(|a| match a {
            Action::Send { peer, .. } if *peer == addr("127.0.0.1:15063") => Some(sent(a).1),
            _ => None,
        })
        .unwrap();
    assert_eq!(second.header_values("via").count(), 3);
    assert_eq!(second.header_values("record-route").count(), 2);
    (replica, owner, first, second)
}
fn establish(replica: &mut Engine, owner: &mut Engine, downstream: &Message) {
    let owner_out = owner
        .receive(
            response(downstream, 200, "INVITE"),
            addr("127.0.0.1:15063"),
            4,
        )
        .actions;
    let (peer, intermediate) = sent(&owner_out[0]);
    assert_eq!(peer, addr("127.0.0.1:15060"));
    let replica_out = replica
        .receive(intermediate, addr("127.0.0.1:15061"), 5)
        .actions;
    assert_eq!(sent(&replica_out[0]).0, addr("127.0.0.1:15062"));
}
fn caller_request(method: &str, branch: &str, cseq: u64, routes: &str) -> Message {
    msg(&format!(
        "{method} sip:bob@127.0.0.1:15063 SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:15062;branch={branch}\r\nFrom: <sip:alice@sip.lab.invalid>;tag=alice\r\nTo: <sip:bob@sip.lab.invalid>;tag=bob\r\nCall-ID: cluster-test\r\nCSeq: {cseq} {method}\r\n{routes}Max-Forwards: 70\r\nContent-Length: 0\r\n\r\n"
    ))
}
#[test]
fn two_hop_ack_bye_and_response_remain_pinned_and_spoof_fails() {
    let (mut replica, mut owner, first, second) = setup();
    assert!(
        owner
            .receive_cluster_existing(first.clone(), &identity(4), 4)
            .is_none()
    );
    assert!(
        owner
            .receive_cluster_existing(first, &identity(3), 4)
            .is_some()
    );
    establish(&mut replica, &mut owner, &second);
    let routes = "Route: <sip:127.0.0.1:15060;lr>\r\nRoute: <sip:127.0.0.1:15061;lr>\r\n";
    let ack = caller_request("ACK", "z9hG4bK-ack", 1, routes);
    let first_ack = sent(&replica.receive(ack, addr("127.0.0.1:15062"), 6).actions[0]).1;
    assert!(
        !owner
            .receive(first_ack.clone(), addr("127.0.0.1:15060"), 6)
            .handled
    );
    assert!(
        owner
            .receive_cluster_existing(first_ack.clone(), &identity(4), 7)
            .is_none()
    );
    let owner_ack = owner
        .receive_cluster_existing(first_ack, &identity(3), 7)
        .unwrap()
        .actions;
    assert_eq!(sent(&owner_ack[0]).0, addr("127.0.0.1:15063"));
    // The original INVITE server transactions expire but the dialog survives.
    replica.tick(32_008);
    owner.tick(32_008);
    let bad = caller_request(
        "BYE",
        "z9hG4bK-bad",
        2,
        "Route: <sip:127.0.0.1:15060;lr>\r\nRoute: <sip:127.0.0.1:15999;lr>\r\n",
    );
    assert!(
        replica
            .receive(bad, addr("127.0.0.1:15062"), 32_009)
            .actions
            .is_empty()
    );
    let bye = caller_request("BYE", "z9hG4bK-bye", 3, routes);
    let first_bye = sent(
        &replica
            .receive(bye, addr("127.0.0.1:15062"), 32_010)
            .actions[0],
    )
    .1;
    let second_bye = sent(
        &owner
            .receive_cluster_existing(first_bye, &identity(3), 32_011)
            .unwrap()
            .actions[0],
    )
    .1;
    let first_response = sent(
        &owner
            .receive(
                response(&second_bye, 200, "BYE"),
                addr("127.0.0.1:15063"),
                32_012,
            )
            .actions[0],
    )
    .1;
    assert!(owner.cluster_identity_for_message(&first_response) == Some(identity(3)));
    let final_response = replica.receive(first_response, addr("127.0.0.1:15061"), 32_013);
    assert_eq!(sent(&final_response.actions[0]).0, addr("127.0.0.1:15062"));
}
#[test]
fn rejects_wrong_scope_contact_via_and_unverified_owner() {
    let (mut replica, mut owner, first, _) = setup();
    assert!(!replica.enable_cluster_replica(addr("127.0.0.1:15061")));
    assert!(
        owner
            .receive_cluster_initial(
                first.clone(),
                identity(4),
                "sip:bob@127.0.0.1:15063",
                addr("127.0.0.1:15063"),
                4
            )
            .actions
            .is_empty()
    );
    let mut fresh = Engine::new_registered(addr("127.0.0.1:15061"), "sip.lab.invalid".into(), 8);
    assert!(fresh.enable_cluster_owner(addr("127.0.0.1:15060")));
    assert!(
        fresh
            .receive_cluster_initial(
                first.clone(),
                identity(3),
                "sip:bob@127.0.0.1:15999",
                addr("127.0.0.1:15999"),
                5
            )
            .actions
            .is_empty()
    );
    let wrong_via = msg(&String::from_utf8(first.serialize())
        .unwrap()
        .replace("127.0.0.1:15060;branch=", "127.0.0.1:15999;branch="));
    assert!(
        fresh
            .receive_cluster_initial(
                wrong_via,
                identity(3),
                "sip:bob@127.0.0.1:15063",
                addr("127.0.0.1:15063"),
                5
            )
            .actions
            .is_empty()
    );
}

#[test]
fn callee_originated_bye_and_response_use_both_pinned_hops() {
    let (mut replica, mut owner, _, second) = setup();
    establish(&mut replica, &mut owner, &second);
    let bye = msg(
        "BYE sip:alice@127.0.0.1:15062 SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:15063;branch=z9hG4bK-reverse\r\nFrom: <sip:bob@sip.lab.invalid>;tag=bob\r\nTo: <sip:alice@sip.lab.invalid>;tag=alice\r\nCall-ID: cluster-test\r\nCSeq: 2 BYE\r\nRoute: <sip:127.0.0.1:15061;lr>\r\nRoute: <sip:127.0.0.1:15060;lr>\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n",
    );
    let owner_out = owner.receive(bye, addr("127.0.0.1:15063"), 8).actions;
    let (peer, owner_forwarded) = sent(&owner_out[0]);
    assert_eq!(peer, addr("127.0.0.1:15060"));
    let replica_out = replica
        .receive(owner_forwarded, addr("127.0.0.1:15061"), 9)
        .actions;
    let (peer, forwarded) = sent(&replica_out[0]);
    assert_eq!(peer, addr("127.0.0.1:15062"));
    let first_response = sent(
        &replica
            .receive(
                response(&forwarded, 200, "BYE"),
                addr("127.0.0.1:15062"),
                10,
            )
            .actions[0],
    )
    .1;
    assert!(replica.cluster_identity_for_message(&first_response) == Some(identity(3)));
    assert!(
        !owner
            .receive(first_response.clone(), addr("127.0.0.1:15060"), 11)
            .handled
    );
    let second_response = owner
        .receive_cluster_existing(first_response, &identity(3), 11)
        .unwrap()
        .actions;
    assert_eq!(sent(&second_response[0]).0, addr("127.0.0.1:15063"));
}

#[test]
fn cancelling_pending_invite_stays_on_the_committed_owner_branch() {
    let (mut replica, mut owner, _, second) = setup();
    let provisional = owner
        .receive(response(&second, 180, "INVITE"), addr("127.0.0.1:15063"), 4)
        .actions;
    let response = sent(&provisional[0]).1;
    replica.receive(response, addr("127.0.0.1:15061"), 5);
    let cancel = invite().derive_cancel().unwrap();
    let actions = replica.receive(cancel, addr("127.0.0.1:15062"), 6).actions;
    let first = actions
        .iter()
        .find_map(|action| match action {
            Action::Send { peer, .. } if *peer == addr("127.0.0.1:15061") => Some(sent(action).1),
            _ => None,
        })
        .unwrap();
    assert!(
        owner
            .receive_cluster_existing(first.clone(), &identity(4), 7)
            .is_none()
    );
    let actions = owner
        .receive_cluster_existing(first, &identity(3), 7)
        .unwrap()
        .actions;
    let second_cancel = actions
        .iter()
        .find_map(|action| match action {
            Action::Send { peer, .. } if *peer == addr("127.0.0.1:15063") => Some(sent(action).1),
            _ => None,
        })
        .unwrap();
    assert!(
        matches!(second_cancel.start_line(), ksip_sip::StartLine::Request { method, .. } if method == "CANCEL")
    );
}
