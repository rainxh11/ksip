use super::{
    Cdr, Completion, Enqueue, Id, Kind, Limits, Outbox, Sink, SinkError,
    consumer::LedgerSink,
    driver::{Driver, Error as DriverError, Settings},
};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    sync::{
        atomic::{AtomicU64, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};
static NEXT: AtomicU64 = AtomicU64::new(1);
struct Directories {
    root: PathBuf,
    producer: PathBuf,
    ledger: PathBuf,
}
impl Directories {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "ksip-cdr-ledger-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let producer = root.join("producer");
        let ledger = root.join("ledger");
        for path in [&producer, &ledger] {
            fs::create_dir(path).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        Self {
            root,
            producer,
            ledger,
        }
    }
}
impl Drop for Directories {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.root).unwrap();
    }
}
fn limits(records: usize) -> Limits {
    Limits {
        records,
        bytes: 1024 * 1024,
    }
}
fn record(n: u8) -> Cdr {
    Cdr {
        event_id: Id([n; 16]),
        tenant_id: Id([8; 16]),
        call_id: Id([9; 16]),
        branch_id: None,
        kind: Kind::FinalResponse,
        occurred_at_us: 100,
        sip_status: Some(486),
        duration_us: Some(20),
    }
}
fn settings() -> Settings {
    Settings {
        retry_interval: Duration::from_millis(10),
        delivery_timeout: Duration::from_millis(200),
        prune_interval: Duration::from_millis(10),
        acknowledged_retention_us: 50,
        batch: 8,
    }
}
fn receive(outbox: &mut Outbox) -> Completion {
    let end = Instant::now() + Duration::from_secs(3);
    loop {
        if let Some(v) = outbox.try_recv() {
            return v;
        }
        assert!(Instant::now() < end);
        thread::sleep(Duration::from_millis(1));
    }
}
fn receive_driver(driver: &mut Driver) -> Completion {
    let end = Instant::now() + Duration::from_secs(3);
    loop {
        if let Some(v) = driver.poll() {
            return v;
        }
        assert!(Instant::now() < end);
        thread::sleep(Duration::from_millis(1));
    }
}
#[test]
fn real_ledger_is_durable_idempotent_bounded_and_versioned() {
    let dirs = Directories::new();
    let mut ledger = LedgerSink::open(&dirs.ledger, limits(1)).unwrap();
    let first = record(1);
    assert_eq!(
        ledger.deliver(first.event_id, &first, Instant::now()),
        Err(SinkError)
    );
    assert_eq!(ledger.records().count(), 0);
    ledger
        .deliver(
            first.event_id,
            &first,
            Instant::now() + Duration::from_secs(1),
        )
        .unwrap();
    assert!(LedgerSink::open(&dirs.ledger, limits(1)).is_err());
    drop(ledger);
    let mut ledger = LedgerSink::open(&dirs.ledger, limits(1)).unwrap();
    assert_eq!(ledger.records().count(), 1);
    ledger
        .deliver(
            first.event_id,
            &first,
            Instant::now() + Duration::from_secs(1),
        )
        .unwrap();
    let mut conflict = first.clone();
    conflict.duration_us = Some(21);
    assert_eq!(
        ledger.deliver(
            first.event_id,
            &conflict,
            Instant::now() + Duration::from_secs(1)
        ),
        Err(SinkError)
    );
    let second = record(2);
    assert_eq!(
        ledger.deliver(
            second.event_id,
            &second,
            Instant::now() + Duration::from_secs(1)
        ),
        Err(SinkError)
    );
    assert_eq!(ledger.records().count(), 1);
    drop(ledger);
    let file = dirs.ledger.join("cdr-ledger.json");
    let disk = fs::read_to_string(&file).unwrap();
    for forbidden in ["Authorization", "sip:", "Call-ID", "password", "pn-prid"] {
        assert!(!disk.contains(forbidden));
    }
    let mut parsed: serde_json::Value = serde_json::from_str(&disk).unwrap();
    parsed["version"] = 2.into();
    fs::write(&file, serde_json::to_vec(&parsed).unwrap()).unwrap();
    assert!(LedgerSink::open(&dirs.ledger, limits(1)).is_err());
}
struct LostAck {
    ledger: LedgerSink,
    once: bool,
}
impl Sink for LostAck {
    fn deliver(&mut self, id: Id, cdr: &Cdr, deadline: Instant) -> Result<(), SinkError> {
        self.ledger.deliver(id, cdr, deadline)?;
        if self.once {
            self.once = false;
            return Err(SinkError);
        }
        Ok(())
    }
}
#[test]
fn lost_ack_restarts_and_retries_against_real_durable_ledger() {
    let dirs = Directories::new();
    let sink = LostAck {
        ledger: LedgerSink::open(&dirs.ledger, limits(4)).unwrap(),
        once: true,
    };
    let mut outbox = Outbox::open(&dirs.producer, limits(4), sink).unwrap();
    outbox.try_enqueue(1, record(1)).unwrap();
    assert!(matches!(
        receive(&mut outbox),
        Completion::Enqueued {
            result: Enqueue::Stored,
            ..
        }
    ));
    outbox
        .try_deliver(2, 200, 4, Instant::now() + Duration::from_secs(1))
        .unwrap();
    assert!(matches!(
        receive(&mut outbox),
        Completion::Delivered {
            acknowledged: 0,
            remaining: 1,
            interrupted: true,
            ..
        }
    ));
    drop(outbox);
    assert_eq!(
        LedgerSink::open(&dirs.ledger, limits(4))
            .unwrap()
            .records()
            .count(),
        1
    );
    let sink = LedgerSink::open(&dirs.ledger, limits(4)).unwrap();
    let mut outbox = Outbox::open(&dirs.producer, limits(4), sink).unwrap();
    outbox
        .try_deliver(3, 201, 4, Instant::now() + Duration::from_secs(1))
        .unwrap();
    assert!(matches!(
        receive(&mut outbox),
        Completion::Delivered {
            acknowledged: 1,
            remaining: 0,
            interrupted: false,
            ..
        }
    ));
    drop(outbox);
    assert_eq!(
        LedgerSink::open(&dirs.ledger, limits(4))
            .unwrap()
            .records()
            .count(),
        1
    );
}
#[test]
fn driver_retries_ambiguous_ack_with_same_durable_id() {
    let dirs = Directories::new();
    let sink = LostAck {
        ledger: LedgerSink::open(&dirs.ledger, limits(4)).unwrap(),
        once: true,
    };
    let outbox = Outbox::open(&dirs.producer, limits(4), sink).unwrap();
    let mut driver = Driver::new(outbox, settings()).unwrap();
    driver.try_enqueue(1, record(1)).unwrap();
    assert!(matches!(
        receive_driver(&mut driver),
        Completion::Enqueued {
            result: Enqueue::Stored,
            ..
        }
    ));
    driver.tick(200).unwrap();
    assert!(matches!(
        receive_driver(&mut driver),
        Completion::Delivered {
            acknowledged: 0,
            remaining: 1,
            interrupted: true,
            ..
        }
    ));
    thread::sleep(Duration::from_millis(15));
    driver.tick(201).unwrap();
    assert!(matches!(
        receive_driver(&mut driver),
        Completion::Pruned { removed: 0, .. }
    ));
    driver.tick(201).unwrap();
    assert!(matches!(
        receive_driver(&mut driver),
        Completion::Delivered {
            acknowledged: 1,
            remaining: 0,
            interrupted: false,
            ..
        }
    ));
    drop(driver);
    assert_eq!(
        LedgerSink::open(&dirs.ledger, limits(4))
            .unwrap()
            .records()
            .count(),
        1
    );
}
#[test]
fn timeout_after_ledger_commit_reconciles_without_duplicate() {
    struct TimedAck {
        ledger: LedgerSink,
    }
    impl Sink for TimedAck {
        fn deliver(&mut self, id: Id, cdr: &Cdr, deadline: Instant) -> Result<(), SinkError> {
            self.ledger.deliver(id, cdr, deadline)?;
            let (_tx, rx) = mpsc::channel::<()>();
            let wait = deadline
                .checked_duration_since(Instant::now())
                .ok_or(SinkError)?;
            rx.recv_timeout(wait).map_err(|_| SinkError)
        }
    }
    let dirs = Directories::new();
    let sink = TimedAck {
        ledger: LedgerSink::open(&dirs.ledger, limits(4)).unwrap(),
    };
    let mut outbox = Outbox::open(&dirs.producer, limits(4), sink).unwrap();
    outbox.try_enqueue(1, record(1)).unwrap();
    assert!(matches!(
        receive(&mut outbox),
        Completion::Enqueued {
            result: Enqueue::Stored,
            ..
        }
    ));
    outbox
        .try_deliver(2, 200, 4, Instant::now() + Duration::from_millis(100))
        .unwrap();
    assert!(matches!(
        receive(&mut outbox),
        Completion::Delivered {
            acknowledged: 0,
            remaining: 1,
            interrupted: true,
            ..
        }
    ));
    drop(outbox);
    let sink = LedgerSink::open(&dirs.ledger, limits(4)).unwrap();
    assert_eq!(sink.records().count(), 1);
    let mut outbox = Outbox::open(&dirs.producer, limits(4), sink).unwrap();
    outbox
        .try_deliver(3, 201, 4, Instant::now() + Duration::from_secs(1))
        .unwrap();
    assert!(matches!(
        receive(&mut outbox),
        Completion::Delivered {
            acknowledged: 1,
            remaining: 0,
            interrupted: false,
            ..
        }
    ));
    drop(outbox);
    assert_eq!(
        LedgerSink::open(&dirs.ledger, limits(4))
            .unwrap()
            .records()
            .count(),
        1
    );
}

#[test]
fn process_exit_after_consumer_commit_recovers_without_duplicate() {
    const CHILD: &str = "KSIP_CDR_TEST_CRASH_CHILD";
    if let Some(root) = std::env::var_os(CHILD) {
        struct ExitAfterCommit(LedgerSink);
        impl Sink for ExitAfterCommit {
            fn deliver(&mut self, id: Id, cdr: &Cdr, deadline: Instant) -> Result<(), SinkError> {
                self.0.deliver(id, cdr, deadline)?;
                // Simulate process loss after durable consumer commit and before producer ack.
                std::process::exit(79);
            }
        }
        let root = PathBuf::from(root);
        let sink = ExitAfterCommit(LedgerSink::open(&root.join("ledger"), limits(4)).unwrap());
        let mut outbox = Outbox::open(&root.join("producer"), limits(4), sink).unwrap();
        outbox.try_enqueue(1, record(1)).unwrap();
        assert!(matches!(
            receive(&mut outbox),
            Completion::Enqueued {
                result: Enqueue::Stored,
                ..
            }
        ));
        outbox
            .try_deliver(2, 200, 4, Instant::now() + Duration::from_secs(1))
            .unwrap();
        let _ = receive(&mut outbox);
        panic!("consumer did not terminate the child");
    }
    let dirs = Directories::new();
    let child = std::process::Command::new(std::env::current_exe().unwrap())
        .arg("--exact")
        .arg("outbox::integration_tests::process_exit_after_consumer_commit_recovers_without_duplicate")
        .env(CHILD, &dirs.root)
        .output()
        .unwrap();
    assert_eq!(child.status.code(), Some(79));
    let sink = LedgerSink::open(&dirs.ledger, limits(4)).unwrap();
    assert_eq!(sink.records().count(), 1);
    let mut outbox = Outbox::open(&dirs.producer, limits(4), sink).unwrap();
    outbox
        .try_deliver(3, 201, 4, Instant::now() + Duration::from_secs(1))
        .unwrap();
    assert!(matches!(
        receive(&mut outbox),
        Completion::Delivered {
            acknowledged: 1,
            remaining: 0,
            interrupted: false,
            ..
        }
    ));
    drop(outbox);
    assert_eq!(
        LedgerSink::open(&dirs.ledger, limits(4))
            .unwrap()
            .records()
            .count(),
        1
    );
}

#[test]
fn full_consumer_keeps_unaccepted_event_pending_across_restart() {
    let dirs = Directories::new();
    let sink = LedgerSink::open(&dirs.ledger, limits(1)).unwrap();
    let mut outbox = Outbox::open(&dirs.producer, limits(4), sink).unwrap();
    for id in 1..=2 {
        outbox.try_enqueue(u64::from(id), record(id)).unwrap();
        assert!(matches!(
            receive(&mut outbox),
            Completion::Enqueued {
                result: Enqueue::Stored,
                ..
            }
        ));
    }
    outbox
        .try_deliver(3, 200, 4, Instant::now() + Duration::from_secs(1))
        .unwrap();
    assert!(matches!(
        receive(&mut outbox),
        Completion::Delivered {
            acknowledged: 1,
            remaining: 1,
            interrupted: true,
            ..
        }
    ));
    drop(outbox);
    let sink = LedgerSink::open(&dirs.ledger, limits(1)).unwrap();
    assert_eq!(sink.records().count(), 1);
    let mut recovered = Outbox::open(&dirs.producer, limits(4), sink).unwrap();
    recovered
        .try_deliver(4, 201, 4, Instant::now() + Duration::from_secs(1))
        .unwrap();
    assert!(matches!(
        receive(&mut recovered),
        Completion::Delivered {
            acknowledged: 0,
            remaining: 1,
            interrupted: true,
            ..
        }
    ));
    drop(recovered);
    assert_eq!(
        LedgerSink::open(&dirs.ledger, limits(1))
            .unwrap()
            .records()
            .count(),
        1
    );
}
#[test]
fn producer_prunes_only_after_ack_but_consumer_keeps_dedupe() {
    let dirs = Directories::new();
    assert!(
        Driver::open_local(
            &dirs.producer,
            &dirs.producer,
            limits(4),
            limits(4),
            settings()
        )
        .is_err()
    );
    let mut driver = Driver::open_local(
        &dirs.producer,
        &dirs.ledger,
        limits(4),
        limits(4),
        settings(),
    )
    .unwrap();
    driver.try_enqueue(1, record(1)).unwrap();
    assert!(matches!(
        receive_driver(&mut driver),
        Completion::Enqueued {
            result: Enqueue::Stored,
            ..
        }
    ));
    driver.tick(200).unwrap();
    assert!(matches!(
        receive_driver(&mut driver),
        Completion::Delivered {
            acknowledged: 1,
            remaining: 0,
            ..
        }
    ));
    thread::sleep(Duration::from_millis(15));
    driver.tick(251).unwrap();
    assert!(matches!(
        receive_driver(&mut driver),
        Completion::Pruned { removed: 1, .. }
    ));
    let snapshot: serde_json::Value =
        serde_json::from_slice(&fs::read(dirs.producer.join("cdr-outbox.json")).unwrap()).unwrap();
    assert_eq!(snapshot["entries"].as_array().unwrap().len(), 0);
    drop(driver);
    assert_eq!(
        LedgerSink::open(&dirs.ledger, limits(4))
            .unwrap()
            .records()
            .count(),
        1
    );
}
#[test]
fn driver_never_blocks_owner_while_sink_is_waiting() {
    struct Blocking {
        started: mpsc::Sender<()>,
        release: mpsc::Receiver<()>,
    }
    impl Sink for Blocking {
        fn deliver(&mut self, _: Id, _: &Cdr, deadline: Instant) -> Result<(), SinkError> {
            self.started.send(()).unwrap();
            let remaining = deadline
                .checked_duration_since(Instant::now())
                .ok_or(SinkError)?;
            self.release.recv_timeout(remaining).map_err(|_| SinkError)
        }
    }
    let dirs = Directories::new();
    let (started_tx, started_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let outbox = Outbox::open(
        &dirs.producer,
        limits(4),
        Blocking {
            started: started_tx,
            release: release_rx,
        },
    )
    .unwrap();
    let mut driver = Driver::new(outbox, settings()).unwrap();
    driver.try_enqueue(1, record(1)).unwrap();
    assert!(matches!(
        receive_driver(&mut driver),
        Completion::Enqueued {
            result: Enqueue::Stored,
            ..
        }
    ));
    driver.tick(200).unwrap();
    started_rx.recv_timeout(Duration::from_secs(1)).unwrap();
    let start = Instant::now();
    driver.try_enqueue(2, record(2)).unwrap();
    driver.tick(201).unwrap();
    assert!(driver.poll().is_none());
    assert!(start.elapsed() < Duration::from_millis(100));
    assert_eq!(
        driver.try_enqueue(1 << 63, record(3)),
        Err(DriverError::Invalid)
    );
    release_tx.send(()).unwrap();
    assert!(matches!(
        receive_driver(&mut driver),
        Completion::Delivered {
            acknowledged: 1,
            ..
        }
    ));
    assert!(matches!(
        receive_driver(&mut driver),
        Completion::Enqueued {
            result: Enqueue::Stored,
            ..
        }
    ));
}
#[test]
fn store_schema_confusion_and_corrupt_files_fail_closed() {
    let dirs = Directories::new();
    let mut o = Outbox::open(
        &dirs.producer,
        limits(4),
        LedgerSink::open(&dirs.ledger, limits(4)).unwrap(),
    )
    .unwrap();
    o.try_enqueue(1, record(1)).unwrap();
    assert!(matches!(
        receive(&mut o),
        Completion::Enqueued {
            result: Enqueue::Stored,
            ..
        }
    ));
    o.try_deliver(2, 200, 4, Instant::now() + Duration::from_secs(1))
        .unwrap();
    assert!(matches!(
        receive(&mut o),
        Completion::Delivered {
            acknowledged: 1,
            ..
        }
    ));
    drop(o);
    assert!(LedgerSink::open(&dirs.producer, limits(4)).is_err());
    let other = dirs.root.join("other-producer");
    fs::create_dir(&other).unwrap();
    fs::set_permissions(&other, fs::Permissions::from_mode(0o700)).unwrap();
    let wrong_producer = other.join("cdr-outbox.json");
    fs::copy(dirs.ledger.join("cdr-ledger.json"), &wrong_producer).unwrap();
    fs::set_permissions(&wrong_producer, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(
        Outbox::open(
            &other,
            limits(4),
            LedgerSink::open(&dirs.ledger, limits(4)).unwrap()
        )
        .is_err()
    );
    let source = dirs.producer.join("cdr-outbox.json");
    let dest = dirs.ledger.join("cdr-ledger.json");
    fs::copy(source, &dest).unwrap();
    fs::set_permissions(&dest, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(LedgerSink::open(&dirs.ledger, limits(4)).is_err());
}

#[test]
fn driver_rejects_acknowledged_record_missing_from_ledger_on_restart() {
    let dirs = Directories::new();
    let sink = LedgerSink::open(&dirs.ledger, limits(4)).unwrap();
    let mut outbox = Outbox::open(&dirs.producer, limits(4), sink).unwrap();
    outbox.try_enqueue(1, record(1)).unwrap();
    assert!(matches!(
        receive(&mut outbox),
        Completion::Enqueued {
            result: Enqueue::Stored,
            ..
        }
    ));
    outbox
        .try_deliver(2, 200, 4, Instant::now() + Duration::from_secs(1))
        .unwrap();
    assert!(matches!(
        receive(&mut outbox),
        Completion::Delivered {
            acknowledged: 1,
            ..
        }
    ));
    drop(outbox);
    fs::remove_file(dirs.ledger.join("cdr-ledger.json")).unwrap();
    assert!(
        Driver::open_local(
            &dirs.producer,
            &dirs.ledger,
            limits(4),
            limits(4),
            settings()
        )
        .is_err()
    );
}

#[test]
fn driver_rejects_recovered_same_id_with_conflicting_consumer_payload() {
    let dirs = Directories::new();
    let sink = LostAck {
        ledger: LedgerSink::open(&dirs.ledger, limits(4)).unwrap(),
        once: true,
    };
    let mut outbox = Outbox::open(&dirs.producer, limits(4), sink).unwrap();
    outbox.try_enqueue(1, record(1)).unwrap();
    assert!(matches!(
        receive(&mut outbox),
        Completion::Enqueued {
            result: Enqueue::Stored,
            ..
        }
    ));
    outbox
        .try_deliver(2, 200, 4, Instant::now() + Duration::from_secs(1))
        .unwrap();
    assert!(matches!(
        receive(&mut outbox),
        Completion::Delivered {
            acknowledged: 0,
            remaining: 1,
            interrupted: true,
            ..
        }
    ));
    drop(outbox);
    let file = dirs.ledger.join("cdr-ledger.json");
    let mut ledger: serde_json::Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
    ledger["records"][0]["duration_us"] = 21.into();
    fs::write(file, serde_json::to_vec(&ledger).unwrap()).unwrap();
    assert!(
        Driver::open_local(
            &dirs.producer,
            &dirs.ledger,
            limits(4),
            limits(4),
            settings()
        )
        .is_err()
    );
}
