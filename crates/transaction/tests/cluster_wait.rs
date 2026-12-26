use ksip_sip::{Message, ParseLimits, StartLine};
use ksip_transaction::{
    Action, Engine, RegisteredAdmission, TransactionId,
    cluster_hop::{Identity, OfflineIdentity},
};
use std::net::SocketAddr;

fn addr(value: &str) -> SocketAddr {
    value.parse().unwrap()
}
fn msg(value: &str) -> Message {
    Message::parse_datagram(value.as_bytes(), &ParseLimits::default()).unwrap()
}
fn invite() -> Message {
    msg(
        "INVITE sip:bob@sip.lab.invalid SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:15062;branch=z9hG4bK-wait\r\nFrom: <sip:alice@sip.lab.invalid>;tag=alice\r\nTo: <sip:bob@sip.lab.invalid>\r\nCall-ID: cluster-wait\r\nCSeq: 1 INVITE\r\nMax-Forwards: 70\r\nContact: <sip:alice@127.0.0.1:15062>\r\nContent-Length: 0\r\n\r\n",
    )
}
fn admission() -> RegisteredAdmission {
    RegisteredAdmission {
        source_aor: "sip:alice@sip.lab.invalid".into(),
        source_contact: "sip:alice@127.0.0.1:15062".into(),
        recipient_aor: "sip:bob@sip.lab.invalid".into(),
    }
}
fn offline() -> OfflineIdentity {
    OfflineIdentity::new(2, 7, "tenant", "sip:bob@sip.lab.invalid", 4, 8).unwrap()
}
fn identity(node: u64, epoch: u64, tenant: &str, aor: &str, revision: u64) -> Identity {
    Identity::new(node, epoch, tenant, aor, revision, 11).unwrap()
}
fn active() -> Identity {
    identity(2, 7, "tenant", "sip:bob@sip.lab.invalid", 9)
}
fn sent(action: &Action) -> (SocketAddr, Message) {
    match action {
        Action::Send { peer, bytes } => (
            *peer,
            Message::parse_datagram(bytes, &ParseLimits::default()).unwrap(),
        ),
        _ => panic!("not a send"),
    }
}
fn pending(engine: &mut Engine) -> (TransactionId, u64) {
    let outcome = engine.receive_registered(invite(), addr("127.0.0.1:15062"), admission(), 0);
    outcome
        .actions
        .into_iter()
        .find_map(|action| match action {
            Action::Route { id, revision, .. } => Some((id, revision)),
            _ => None,
        })
        .unwrap()
}
fn setup() -> (Engine, TransactionId, u64) {
    let mut engine = Engine::new_registered(addr("127.0.0.1:15060"), "sip.lab.invalid".into(), 8);
    assert!(engine.enable_cluster_replica(addr("127.0.0.1:15061")));
    engine.set_active_generation(7);
    let (id, revision) = pending(&mut engine);
    (engine, id, revision)
}
fn park(
    engine: &mut Engine,
    id: TransactionId,
    revision: u64,
) -> ksip_transaction::cluster_hop::ClusterWait {
    engine
        .park_cluster_registered(
            id,
            revision,
            "sip:bob@location.invalid",
            &admission(),
            offline(),
            10,
            1_000,
        )
        .unwrap()
}
fn resume(
    engine: &mut Engine,
    id: TransactionId,
    revision: u64,
    source_revision: u64,
    admission: &RegisteredAdmission,
    identity: Identity,
    now: u64,
) -> Vec<Action> {
    engine.resume_cluster_wait(
        id,
        revision,
        source_revision,
        admission,
        identity,
        "sip:bob@127.0.0.1:15063",
        now,
    )
}

#[test]
fn ringing_retransmission_and_one_fresh_pinned_branch() {
    let (mut engine, id, revision) = setup();
    let wait = park(&mut engine, id, revision);
    assert_eq!(wait.generation, 7);
    assert_eq!(wait.deadline, 1010);
    let (peer, ringing) = sent(&wait.actions[0]);
    assert_eq!(peer, addr("127.0.0.1:15062"));
    assert!(matches!(
        ringing.start_line(),
        StartLine::Response { status: 180, .. }
    ));
    assert!(ringing.transaction_fields().unwrap().to_tag.is_some());
    let replay = engine.receive(invite(), addr("127.0.0.1:15062"), 11);
    assert_eq!(sent(&replay.actions[0]).1, ringing);
    assert!(engine.cluster_wait_pending(id, wait.revision, 12));
    assert!(
        engine
            .complete_cluster_replica(
                id,
                wait.revision,
                "sip:bob@location.invalid",
                &admission(),
                active(),
                "sip:bob@127.0.0.1:15063",
                12
            )
            .is_empty()
    );
    engine.set_active_generation(8);
    let effects = resume(
        &mut engine,
        id,
        wait.revision,
        4,
        &admission(),
        active(),
        13,
    );
    assert_eq!(effects.len(), 1);
    let (peer, forwarded) = sent(&effects[0]);
    assert_eq!(peer, addr("127.0.0.1:15061"));
    assert!(engine.cluster_identity_for_message(&forwarded) == Some(active()));
    assert_eq!(engine.transaction_generation(id), Some(7));
    assert!(!engine.cluster_wait_pending(id, wait.revision, 14));
    assert!(
        resume(
            &mut engine,
            id,
            wait.revision,
            4,
            &admission(),
            active(),
            14
        )
        .is_empty()
    );
}

#[test]
fn wrong_owner_scope_source_revision_and_stale_destination_do_not_claim() {
    let (mut engine, id, revision) = setup();
    let wait = park(&mut engine, id, revision);
    let mut other_admission = admission();
    other_admission.source_contact = "sip:alice@127.0.0.1:15999".into();
    for (source, current, grant) in [
        (5, admission(), active()),
        (4, other_admission, active()),
        (
            4,
            admission(),
            identity(3, 7, "tenant", "sip:bob@sip.lab.invalid", 9),
        ),
        (
            4,
            admission(),
            identity(2, 8, "tenant", "sip:bob@sip.lab.invalid", 9),
        ),
        (
            4,
            admission(),
            identity(2, 7, "other", "sip:bob@sip.lab.invalid", 9),
        ),
        (
            4,
            admission(),
            identity(2, 7, "tenant", "sip:eve@sip.lab.invalid", 9),
        ),
        (
            4,
            admission(),
            identity(2, 7, "tenant", "sip:bob@sip.lab.invalid", 8),
        ),
    ] {
        assert!(resume(&mut engine, id, wait.revision, source, &current, grant, 20).is_empty());
    }
    assert!(engine.cluster_wait_pending(id, wait.revision, 20));
    assert_eq!(
        resume(
            &mut engine,
            id,
            wait.revision,
            4,
            &admission(),
            active(),
            21
        )
        .len(),
        1
    );
}

#[test]
fn cancel_produces_local_200_487_and_ack_without_a_branch() {
    let (mut engine, id, revision) = setup();
    let wait = park(&mut engine, id, revision);
    let cancel = invite().derive_cancel().unwrap();
    let effects = engine.receive(cancel, addr("127.0.0.1:15062"), 20).actions;
    assert_eq!(effects.len(), 2);
    let statuses: Vec<_> = effects
        .iter()
        .map(|a| {
            let (peer, message) = sent(a);
            assert_eq!(peer, addr("127.0.0.1:15062"));
            message
        })
        .collect();
    assert!(matches!(
        statuses[0].start_line(),
        StartLine::Response { status: 200, .. }
    ));
    assert!(matches!(
        statuses[1].start_line(),
        StartLine::Response { status: 487, .. }
    ));
    assert!(!engine.cluster_wait_pending(id, wait.revision, 21));
    assert!(engine.expire_cluster_waits(21).is_empty());
    assert!(
        resume(
            &mut engine,
            id,
            wait.revision,
            4,
            &admission(),
            active(),
            22
        )
        .is_empty()
    );
    let ack = invite().derive_non2xx_ack(&statuses[1]).unwrap();
    assert!(
        engine
            .receive(ack, addr("127.0.0.1:15062"), 23)
            .actions
            .is_empty()
    );
    assert!(engine.tick(1_000).is_empty());
}

#[test]
fn expiration_commits_480_and_deadline_cannot_be_revived() {
    let (mut engine, id, revision) = setup();
    let wait = park(&mut engine, id, revision);
    assert!(!engine.cluster_wait_pending(id, wait.revision, wait.deadline));
    assert!(
        resume(
            &mut engine,
            id,
            wait.revision,
            4,
            &admission(),
            active(),
            wait.deadline
        )
        .is_empty()
    );
    assert!(
        resume(
            &mut engine,
            id,
            wait.revision,
            4,
            &admission(),
            active(),
            wait.deadline - 1
        )
        .is_empty()
    );
    // Native timers cannot preempt the explicit 480 at the wait deadline.
    assert!(engine.tick(wait.deadline).is_empty());
    let expired = engine.expire_cluster_waits(wait.deadline);
    assert_eq!(expired.len(), 1);
    let (peer, final_response) = sent(&expired[0]);
    assert_eq!(peer, addr("127.0.0.1:15062"));
    assert!(matches!(
        final_response.start_line(),
        StartLine::Response { status: 480, .. }
    ));
    assert_eq!(
        sent(
            &engine
                .receive(invite(), addr("127.0.0.1:15062"), wait.deadline + 1)
                .actions[0]
        )
        .1,
        final_response
    );
    assert!(engine.expire_cluster_waits(wait.deadline + 1).is_empty());
    assert!(
        resume(
            &mut engine,
            id,
            wait.revision,
            4,
            &admission(),
            active(),
            wait.deadline + 1
        )
        .is_empty()
    );
    let ack = invite().derive_non2xx_ack(&final_response).unwrap();
    assert!(
        engine
            .receive(ack, addr("127.0.0.1:15062"), wait.deadline + 2)
            .actions
            .is_empty()
    );
    let cancel = invite().derive_cancel().unwrap();
    let effects = engine
        .receive(cancel, addr("127.0.0.1:15062"), wait.deadline + 3)
        .actions;
    assert_eq!(effects.len(), 1);
    assert!(matches!(
        sent(&effects[0]).1.start_line(),
        StartLine::Response { status: 200, .. }
    ));
}

#[test]
fn disabled_wrong_intent_stale_revision_and_invalid_limits_are_rejected() {
    let mut disabled = Engine::new_registered(addr("127.0.0.1:15060"), "sip.lab.invalid".into(), 8);
    assert!(disabled.expire_cluster_waits(100).is_empty());
    let mut owner = Engine::new_registered(addr("127.0.0.1:15061"), "sip.lab.invalid".into(), 8);
    assert!(owner.enable_cluster_owner(addr("127.0.0.1:15060")));
    assert!(owner.expire_cluster_waits(100).is_empty());
    let (id, rev) = pending(&mut disabled);
    assert!(
        disabled
            .park_cluster_registered(
                id,
                rev,
                "sip:bob@location.invalid",
                &admission(),
                offline(),
                1,
                100
            )
            .is_none()
    );
    let (mut engine, id, rev) = setup();
    for (revision, uri, delay) in [
        (rev + 1, "sip:bob@location.invalid", 100),
        (rev, "sip:eve@location.invalid", 100),
        (rev, "sip:bob@location.invalid", 0),
        (rev, "sip:bob@location.invalid", 10_001),
    ] {
        assert!(
            engine
                .park_cluster_registered(id, revision, uri, &admission(), offline(), 1, delay)
                .is_none()
        );
    }
    assert!(OfflineIdentity::new(2, 7, "tenant", "sip:bob@sip.lab.invalid", 0, 8).is_none());
    assert!(OfflineIdentity::new(2, 7, "tenant", "sip:bob@sip.lab.invalid", 4, 0).is_none());
    assert!(
        engine
            .park_cluster_registered(
                id,
                rev,
                "sip:bob@location.invalid",
                &admission(),
                offline(),
                1,
                100
            )
            .is_some()
    );
}
