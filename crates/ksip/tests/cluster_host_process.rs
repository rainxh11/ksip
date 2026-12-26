//! Two independent Linux processes exercising the production host boundary.
#![cfg(target_os = "linux")]
use ksip::cluster::{
    Cluster, Contact, Error, Limits, Owner, Registration, Scope,
    host::{self, DiskStore, Inbox, Outbox, Peer, PrivateDir, Replica},
    reconcile::Coordinator,
};
use ksip_registrar::{Changes, ContactUpdate, Registrar, Registration as LocalRegistration};
use std::{
    env, fs, io,
    num::NonZeroU64,
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

fn owner(node: u64, epoch: u64) -> Owner {
    Owner {
        node: NonZeroU64::new(node).unwrap(),
        epoch: NonZeroU64::new(epoch).unwrap(),
    }
}
fn uid() -> u32 {
    // SAFETY: geteuid has no arguments and does not access caller memory.
    unsafe { libc::geteuid() }
}
fn allowed() -> Vec<Scope> {
    vec![Scope::new("test-tenant", "sip:alice@lab.invalid").unwrap()]
}
fn path() -> PathBuf {
    env::temp_dir().join(format!("ksip-cluster-host-{}", std::process::id()))
}
fn setup() -> (PathBuf, PathBuf) {
    let root = path();
    fs::create_dir(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    let storage = root.join("state");
    fs::create_dir(&storage).unwrap();
    fs::set_permissions(&storage, fs::Permissions::from_mode(0o700)).unwrap();
    (root, storage)
}
fn accept(
    listener: &std::os::unix::net::UnixListener,
    peer: Peer,
) -> io::Result<host::VerifiedStream> {
    let until = Instant::now() + Duration::from_secs(5);
    loop {
        match host::accept(listener, peer) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock && Instant::now() < until => {
                thread::sleep(Duration::from_millis(5))
            }
            result => return result,
        }
    }
}
fn owner_snapshot(epoch: u64) -> ksip::cluster::reconcile::Checkpoint {
    owner_snapshot_at(epoch, 1)
}
fn owner_snapshot_at(epoch: u64, watermark: u64) -> ksip::cluster::reconcile::Checkpoint {
    owner_snapshot_for_flow(epoch, watermark, 7)
}
fn owner_snapshot_for_flow(
    epoch: u64,
    watermark: u64,
    flow: u64,
) -> ksip::cluster::reconcile::Checkpoint {
    let aor = "sip:alice@lab.invalid";
    let mut registrar = Registrar::new(Default::default(), &[aor]).unwrap();
    registrar
        .register(
            1000,
            aor,
            LocalRegistration {
                aor: aor.into(),
                call_id: "synthetic".into(),
                cseq: 1,
                updates: Changes::Contacts(vec![ContactUpdate {
                    uri: "sip:alice@192.0.2.1:5061".into(),
                    expires: 1000,
                    q: 1000,
                    flow: Some(flow.to_string()),
                }]),
            },
        )
        .unwrap();
    let snapshot = registrar.snapshot(1000, aor, None).unwrap();
    let records = vec![Registration {
        scope: Scope::new("test-tenant", aor).unwrap(),
        revision: snapshot.revision,
        contacts: snapshot
            .bindings
            .into_iter()
            .map(|b| Contact {
                uri: b.binding.uri,
                flow_id: NonZeroU64::new(b.binding.flow.unwrap().parse().unwrap()).unwrap(),
                expires_at: b.binding.expires_at,
            })
            .collect(),
    }];
    let mut c = Coordinator::new(Cluster::new(owner(1, epoch), Limits::default()).unwrap());
    c.stage_authoritative(owner(1, epoch), watermark, records)
        .unwrap()
        .checkpoint
}

#[test]
fn cluster_host_child() {
    let Ok(root) = env::var("KSIP_CLUSTER_HOST_CHILD") else {
        return;
    };
    let parent: u32 = env::var("KSIP_CLUSTER_HOST_PARENT")
        .unwrap()
        .parse()
        .unwrap();
    let epoch: u64 = env::var("KSIP_CLUSTER_HOST_EPOCH")
        .unwrap()
        .parse()
        .unwrap();
    let dir = PrivateDir::open(PathBuf::from(root).as_path()).unwrap();
    let stream = host::connect(
        &dir,
        Peer {
            owner: owner(2, 1),
            uid: uid(),
            pid: parent,
        },
    )
    .unwrap();
    let mut output = Outbox::start(stream, owner(1, epoch)).unwrap();
    let checkpoint = owner_snapshot(epoch);
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        output.submit(&checkpoint).unwrap();
        while !output.poll().unwrap() {
            thread::sleep(Duration::from_millis(5));
        }
        thread::sleep(Duration::from_millis(700));
    }
}

#[test]
fn two_process_host_publishes_after_durable_ack_and_revokes_on_owner_loss() {
    if env::var_os("KSIP_CLUSTER_HOST_CHILD").is_some() {
        return;
    }
    let (root, storage) = setup();
    let directory = PrivateDir::open(&root).unwrap();
    let listener = host::bind(&directory).unwrap();
    let mut child = Command::new(env::current_exe().unwrap())
        .args(["--exact", "cluster_host_child", "--nocapture"])
        .env("KSIP_CLUSTER_HOST_CHILD", &root)
        .env("KSIP_CLUSTER_HOST_PARENT", std::process::id().to_string())
        .env("KSIP_CLUSTER_HOST_EPOCH", "1")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let peer = Peer {
        owner: owner(1, 1),
        uid: uid(),
        pid: child.id(),
    };
    let stream = accept(&listener, peer).unwrap();
    let inbox = Inbox::start(stream).unwrap();
    let store = DiskStore::open(&storage, owner(1, 1)).unwrap();
    assert!(DiskStore::open(&storage, owner(1, 1)).is_err());
    assert!(store.inspect().unwrap().is_none());
    let mut replica = Replica::new(owner(2, 1), owner(1, 1), inbox, store, allowed()).unwrap();
    let scope = Scope::new("test-tenant", "sip:alice@lab.invalid").unwrap();
    assert!(matches!(
        replica.contacts(&scope, 1000),
        Err(Error::NeedsReconciliation)
    ));
    let deadline = Instant::now() + Duration::from_secs(5);
    while !replica.pending() {
        replica.poll().unwrap();
        assert!(Instant::now() < deadline, "snapshot did not stage");
        thread::sleep(Duration::from_millis(5));
    }
    assert!(matches!(
        replica.contacts(&scope, 1000),
        Err(Error::NeedsReconciliation)
    ));
    loop {
        replica.poll().unwrap();
        if replica
            .contacts(&scope, 1000)
            .is_ok_and(|contacts| contacts.len() == 1)
        {
            break;
        }
        assert!(Instant::now() < deadline, "snapshot did not publish");
        thread::sleep(Duration::from_millis(5));
    }
    let contacts = replica.contacts(&scope, 1000).unwrap();
    assert_eq!(contacts[0].owner, owner(1, 1));
    assert_eq!(contacts[0].revision, 1);
    assert_eq!(contacts[0].contact.flow_id.get(), 7);
    child.kill().unwrap();
    child.wait().unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while replica.poll().is_ok() {
        assert!(Instant::now() < deadline, "dead owner remained usable");
        thread::sleep(Duration::from_millis(5));
    }
    assert!(matches!(
        replica.contacts(&scope, 1000),
        Err(Error::NeedsReconciliation)
    ));
    drop(replica);
    let deadline = Instant::now() + Duration::from_secs(3);
    let store = loop {
        match DiskStore::open(&storage, owner(1, 1)) {
            Ok(store) => break store,
            Err(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(5)),
            Err(e) => panic!("store lock not released: {e}"),
        }
    };
    let saved = store.inspect().unwrap().unwrap();
    assert_eq!(saved.owner(), owner(1, 1));
    assert_eq!(saved.records().len(), 1);
    let mut fresh = Cluster::new(owner(2, 2), Limits::default()).unwrap();
    fresh.authorize_epoch(owner(1, 1)).unwrap();
    assert!(matches!(
        fresh.contacts(owner(1, 1), &scope, 1000),
        Err(Error::NeedsReconciliation)
    ));
    drop(store);
    drop(listener);
    drop(directory);
    fs::remove_file(root.join("cluster.sock")).unwrap();
    let directory = PrivateDir::open(&root).unwrap();
    let listener = host::bind(&directory).unwrap();
    let mut restarted = Command::new(env::current_exe().unwrap())
        .args(["--exact", "cluster_host_child", "--nocapture"])
        .env("KSIP_CLUSTER_HOST_CHILD", &root)
        .env("KSIP_CLUSTER_HOST_PARENT", std::process::id().to_string())
        .env("KSIP_CLUSTER_HOST_EPOCH", "2")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let stream = accept(
        &listener,
        Peer {
            owner: owner(1, 2),
            uid: uid(),
            pid: restarted.id(),
        },
    )
    .unwrap();
    let store = DiskStore::open(&storage, owner(1, 2)).unwrap();
    assert_eq!(store.inspect().unwrap().unwrap().owner(), owner(1, 1));
    let mut replica = Replica::new(
        owner(2, 2),
        owner(1, 2),
        Inbox::start(stream).unwrap(),
        store,
        allowed(),
    )
    .unwrap();
    assert!(matches!(
        replica.contacts(&scope, 1000),
        Err(Error::NeedsReconciliation)
    ));
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        replica.poll().unwrap();
        if replica.contacts(&scope, 1000).is_ok_and(|v| v.len() == 1) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "fresh owner snapshot did not publish"
        );
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(
        replica.contacts(&scope, 1000).unwrap()[0].owner,
        owner(1, 2)
    );
    restarted.kill().unwrap();
    restarted.wait().unwrap();
    drop(replica);
    drop(listener);
    drop(directory);
    let deadline = Instant::now() + Duration::from_secs(3);
    let store = loop {
        match DiskStore::open(&storage, owner(1, 2)) {
            Ok(store) => break store,
            Err(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(5)),
            Err(e) => panic!("store lock not released: {e}"),
        }
    };
    assert_eq!(store.inspect().unwrap().unwrap().owner(), owner(1, 2));
    drop(store);
    assert!(DiskStore::open(&storage, owner(1, 1)).is_err());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn local_channel_rejects_wrong_pid_and_oversized_frame() {
    use std::io::Write;
    let root = env::temp_dir().join(format!("ksip-cluster-peer-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    let storage = root.join("state");
    fs::create_dir(&storage).unwrap();
    fs::set_permissions(&storage, fs::Permissions::from_mode(0o700)).unwrap();
    let dir = PrivateDir::open(&root).unwrap();
    let listener = host::bind(&dir).unwrap();
    let first = std::os::unix::net::UnixStream::connect(root.join("cluster.sock")).unwrap();
    let bad = Peer {
        owner: owner(1, 1),
        uid: uid(),
        pid: std::process::id() + 1,
    };
    assert_eq!(
        accept(&listener, bad).err().unwrap().kind(),
        io::ErrorKind::PermissionDenied
    );
    drop(first);
    let mut second = std::os::unix::net::UnixStream::connect(root.join("cluster.sock")).unwrap();
    let peer = Peer {
        owner: owner(1, 1),
        uid: uid(),
        pid: std::process::id(),
    };
    let verified = accept(&listener, peer).unwrap();
    let mut replica = Replica::new(
        owner(2, 1),
        owner(1, 1),
        Inbox::start(verified).unwrap(),
        DiskStore::open(&storage, owner(1, 1)).unwrap(),
        allowed(),
    )
    .unwrap();
    second
        .write_all(&(4_u32 * 1024 * 1024 + 1).to_be_bytes())
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);
    while replica.poll().is_ok() {
        assert!(Instant::now() < deadline, "oversized peer remained live");
        thread::sleep(Duration::from_millis(5));
    }
    assert!(matches!(
        replica.contacts(
            &Scope::new("test-tenant", "sip:alice@lab.invalid").unwrap(),
            1000
        ),
        Err(Error::NeedsReconciliation)
    ));
    drop(replica);
    drop(second);
    drop(listener);
    drop(dir);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn storage_rejects_unsafe_directory_corruption_and_leftover_stage() {
    use ksip::cluster::reconcile::Storage;
    let root = env::temp_dir().join(format!("ksip-cluster-guard-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(PrivateDir::open(&root).is_err());
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    let mut store = DiskStore::open(&root, owner(1, 1)).unwrap();
    store.commit(&owner_snapshot(1)).unwrap();
    assert_eq!(store.inspect().unwrap().unwrap().records().len(), 1);
    fs::write(root.join("cluster.snapshot"), b"corrupt").unwrap();
    assert!(store.inspect().is_err());
    drop(store);
    assert!(DiskStore::open(&root, owner(1, 1)).is_err());
    fs::remove_file(root.join("cluster.snapshot")).unwrap();
    fs::write(root.join("cluster.snapshot.next"), b"uncertain").unwrap();
    assert!(DiskStore::open(&root, owner(1, 1)).is_err());
    fs::remove_file(root.join("cluster.snapshot.next")).unwrap();
    std::os::unix::fs::symlink("/nonexistent", root.join("cluster.snapshot.next")).unwrap();
    assert!(DiskStore::open(&root, owner(1, 1)).is_err());
    fs::remove_dir_all(root).unwrap();
}

fn local_pair(
    label: &str,
    seed: Option<&ksip::cluster::reconcile::Checkpoint>,
) -> (
    PathBuf,
    PrivateDir,
    std::os::unix::net::UnixListener,
    Outbox,
    Replica,
) {
    let root = env::temp_dir().join(format!("ksip-cluster-{label}-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    let storage = root.join("state");
    fs::create_dir(&storage).unwrap();
    fs::set_permissions(&storage, fs::Permissions::from_mode(0o700)).unwrap();
    let dir = PrivateDir::open(&root).unwrap();
    let listener = host::bind(&dir).unwrap();
    let client = host::connect(
        &dir,
        Peer {
            owner: owner(2, 1),
            uid: uid(),
            pid: std::process::id(),
        },
    )
    .unwrap();
    let server = accept(
        &listener,
        Peer {
            owner: owner(1, 1),
            uid: uid(),
            pid: std::process::id(),
        },
    )
    .unwrap();
    let output = Outbox::start(client, owner(1, 1)).unwrap();
    if let Some(checkpoint) = seed {
        use ksip::cluster::reconcile::Storage;
        let mut initial = DiskStore::open(&storage, owner(1, 1)).unwrap();
        initial.commit(checkpoint).unwrap();
    }
    let store = DiskStore::open(&storage, owner(1, 1)).unwrap();
    let replica = Replica::new(
        owner(2, 1),
        owner(1, 1),
        Inbox::start(server).unwrap(),
        store,
        allowed(),
    )
    .unwrap();
    (root, dir, listener, output, replica)
}
fn submit(outbox: &mut Outbox, checkpoint: &ksip::cluster::reconcile::Checkpoint) {
    outbox.submit(checkpoint).unwrap();
    let until = Instant::now() + Duration::from_secs(2);
    while !outbox.poll().unwrap() {
        assert!(Instant::now() < until);
        thread::sleep(Duration::from_millis(5));
    }
}
fn explicit_snapshot(
    revision: u64,
    contacts: Vec<Contact>,
) -> ksip::cluster::reconcile::Checkpoint {
    let mut owner_state = Coordinator::new(Cluster::new(owner(1, 1), Limits::default()).unwrap());
    owner_state
        .stage_authoritative(
            owner(1, 1),
            revision,
            vec![Registration {
                scope: allowed()[0].clone(),
                revision,
                contacts,
            }],
        )
        .unwrap()
        .checkpoint
}
#[test]
fn offline_proof_requires_live_peer_and_new_durable_empty_snapshot() {
    let empty = explicit_snapshot(2, vec![]);
    let (root, dir, listener, mut output, mut replica) = local_pair("offline-proof", Some(&empty));
    let scope = allowed()[0].clone();
    // A persisted checkpoint alone is not live authority after restart.
    assert_eq!(
        replica.offline(&scope, 1000),
        Err(Error::NeedsReconciliation)
    );
    submit(&mut output, &empty);
    let until = Instant::now() + Duration::from_secs(3);
    loop {
        if replica.offline(&scope, 1000) == Ok(Some((owner(1, 1), 2))) {
            break;
        }
        assert!(Instant::now() < until);
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(
        replica.offline(&Scope::new("wrong", "sip:alice@lab.invalid").unwrap(), 1000),
        Err(Error::NotLocal)
    );
    assert_eq!(replica.offline(&scope, 999), Err(Error::ClockRegression));
    thread::sleep(Duration::from_millis(250));
    let positive = explicit_snapshot(
        3,
        vec![Contact {
            uri: "sip:alice@192.0.2.1:5061".into(),
            flow_id: NonZeroU64::new(9).unwrap(),
            expires_at: 2000,
        }],
    );
    submit(&mut output, &positive);
    let until = Instant::now() + Duration::from_secs(3);
    loop {
        replica.poll().unwrap();
        if replica.contacts(&scope, 2000).is_ok_and(|c| c.is_empty()) && !replica.pending() {
            // Wait for the newer watermark, not the old empty record.
            let bytes = fs::read(root.join("state/cluster.snapshot")).unwrap();
            if ksip::cluster::reconcile::Checkpoint::decode(&bytes)
                .unwrap()
                .watermark()
                == 3
            {
                break;
            }
        }
        assert!(Instant::now() < until);
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(replica.offline(&scope, 2000), Ok(None));
    thread::sleep(Duration::from_millis(250));
    submit(&mut output, &explicit_snapshot(4, vec![]));
    let until = Instant::now() + Duration::from_secs(3);
    loop {
        if replica.offline(&scope, 2000) == Ok(Some((owner(1, 1), 4))) {
            break;
        }
        assert!(Instant::now() < until);
        thread::sleep(Duration::from_millis(5));
    }
    drop(output);
    let until = Instant::now() + Duration::from_secs(3);
    while replica.offline(&scope, 2000).is_ok() {
        assert!(Instant::now() < until);
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(
        replica.offline(&scope, 2000),
        Err(Error::NeedsReconciliation)
    );
    drop(replica);
    drop(listener);
    drop(dir);
    fs::remove_dir_all(root).unwrap();
}
#[test]
fn unchanged_live_heartbeat_keeps_durable_offline_proof_available() {
    let empty = explicit_snapshot(2, vec![]);
    let (root, dir, listener, mut output, mut replica) = local_pair("heartbeat", Some(&empty));
    let scope = allowed()[0].clone();
    submit(&mut output, &empty);
    let until = Instant::now() + Duration::from_secs(3);
    while !replica.poll().unwrap() {
        assert!(Instant::now() < until);
        thread::sleep(Duration::from_millis(5));
    }
    // A boot-time disk snapshot must be reconciled once. A byte-equivalent
    // heartbeat on the same live connection must not unpublish it again.
    thread::sleep(Duration::from_millis(250));
    submit(&mut output, &empty);
    let until = Instant::now() + Duration::from_millis(300);
    while Instant::now() < until {
        assert_eq!(replica.offline(&scope, 1000), Ok(Some((owner(1, 1), 2))));
        assert!(!replica.pending());
        thread::sleep(Duration::from_millis(5));
    }
    submit(&mut output, &explicit_snapshot(3, vec![]));
    let until = Instant::now() + Duration::from_secs(3);
    while replica.offline(&scope, 1000) != Ok(Some((owner(1, 1), 3))) {
        assert!(Instant::now() < until);
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(replica.offline(&scope, 1000), Ok(Some((owner(1, 1), 3))));
    drop((replica, output, listener, dir));
    fs::remove_dir_all(root).unwrap();
}
#[test]
fn storage_write_failure_never_publishes_and_stays_failed() {
    let (root, dir, listener, mut output, mut replica) = local_pair("storage-failure", None);
    fs::write(root.join("state/cluster.snapshot.next"), b"blocked").unwrap();
    submit(&mut output, &owner_snapshot(1));
    let until = Instant::now() + Duration::from_secs(3);
    while replica.poll().is_ok() {
        assert!(Instant::now() < until);
        thread::sleep(Duration::from_millis(5));
    }
    let scope = Scope::new("test-tenant", "sip:alice@lab.invalid").unwrap();
    assert!(matches!(
        replica.contacts(&scope, 1000),
        Err(Error::NeedsReconciliation)
    ));
    assert!(replica.poll().is_err());
    drop(replica);
    drop(output);
    drop(listener);
    drop(dir);
    fs::remove_dir_all(root).unwrap();
}
#[test]
fn owner_outbox_rejects_a_different_epoch() {
    let (root, dir, listener, mut output, mut replica) = local_pair("foreign-epoch", None);
    assert!(output.submit(&owner_snapshot(2)).is_err());
    assert!(matches!(
        replica.contacts(
            &Scope::new("test-tenant", "sip:alice@lab.invalid").unwrap(),
            1000
        ),
        Err(Error::NeedsReconciliation)
    ));
    drop(replica);
    drop(output);
    drop(listener);
    drop(dir);
    fs::remove_dir_all(root).unwrap();
}
#[test]
fn stale_authenticated_snapshot_invalidates_visible_partition() {
    let (root, dir, listener, mut output, mut replica) = local_pair("stale-snapshot", None);
    let scope = Scope::new("test-tenant", "sip:alice@lab.invalid").unwrap();
    submit(&mut output, &owner_snapshot_at(1, 2));
    let until = Instant::now() + Duration::from_secs(3);
    loop {
        replica.poll().unwrap();
        if replica.contacts(&scope, 1000).is_ok_and(|v| v.len() == 1) {
            break;
        }
        assert!(Instant::now() < until);
        thread::sleep(Duration::from_millis(5));
    }
    thread::sleep(Duration::from_millis(250));
    submit(&mut output, &owner_snapshot_at(1, 1));
    let until = Instant::now() + Duration::from_secs(3);
    while replica.poll().is_ok() {
        assert!(Instant::now() < until);
        thread::sleep(Duration::from_millis(5));
    }
    assert!(matches!(
        replica.contacts(&scope, 1000),
        Err(Error::NeedsReconciliation)
    ));
    drop(replica);
    drop(output);
    drop(listener);
    drop(dir);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn restart_rejects_snapshot_below_durable_watermark_for_same_epoch() {
    let seed = owner_snapshot_at(1, 2);
    let (root, dir, listener, mut output, mut replica) = local_pair("restart-stale", Some(&seed));
    let scope = Scope::new("test-tenant", "sip:alice@lab.invalid").unwrap();
    assert!(matches!(
        replica.contacts(&scope, 1000),
        Err(Error::NeedsReconciliation)
    ));
    submit(&mut output, &owner_snapshot_at(1, 1));
    let until = Instant::now() + Duration::from_secs(3);
    while replica.poll().is_ok() {
        assert!(Instant::now() < until);
        thread::sleep(Duration::from_millis(5));
    }
    assert!(matches!(
        replica.contacts(&scope, 1000),
        Err(Error::NeedsReconciliation)
    ));
    drop(replica);
    drop(output);
    drop(listener);
    drop(dir);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn restart_rejects_conflicting_equal_watermark() {
    let seed = owner_snapshot_for_flow(1, 2, 7);
    let (root, dir, listener, mut output, mut replica) =
        local_pair("restart-conflict", Some(&seed));
    let scope = Scope::new("test-tenant", "sip:alice@lab.invalid").unwrap();
    submit(&mut output, &owner_snapshot_for_flow(1, 2, 8));
    let until = Instant::now() + Duration::from_secs(3);
    while replica.poll().is_ok() {
        assert!(Instant::now() < until);
        thread::sleep(Duration::from_millis(5));
    }
    assert!(matches!(
        replica.contacts(&scope, 1000),
        Err(Error::NeedsReconciliation)
    ));
    drop(replica);
    drop(output);
    drop(listener);
    drop(dir);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn replica_rejects_foreign_scope_before_durable_commit() {
    let (root, dir, listener, mut output, mut replica) = local_pair("foreign-scope", None);
    let foreign = Scope::new("other-tenant", "sip:alice@lab.invalid").unwrap();
    assert!(matches!(
        replica.contacts(&foreign, 1000),
        Err(Error::NotLocal)
    ));
    let mut owner_state = Coordinator::new(Cluster::new(owner(1, 1), Limits::default()).unwrap());
    let checkpoint = owner_state
        .stage_authoritative(
            owner(1, 1),
            1,
            vec![Registration {
                scope: foreign,
                revision: 1,
                contacts: vec![Contact {
                    uri: "sip:alice@192.0.2.1:5061".into(),
                    flow_id: NonZeroU64::new(7).unwrap(),
                    expires_at: 2000,
                }],
            }],
        )
        .unwrap()
        .checkpoint;
    submit(&mut output, &checkpoint);
    let until = Instant::now() + Duration::from_secs(3);
    while replica.poll().is_ok() {
        assert!(Instant::now() < until);
        thread::sleep(Duration::from_millis(5));
    }
    assert!(matches!(
        replica.contacts(&allowed()[0], 1000),
        Err(Error::NeedsReconciliation)
    ));
    drop(replica);
    drop(output);
    drop(listener);
    drop(dir);
    assert!(!root.join("state/cluster.snapshot").exists());
    fs::remove_dir_all(root).unwrap();
}
