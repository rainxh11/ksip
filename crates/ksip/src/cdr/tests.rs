use super::*;
use crate::outbox::{consumer::LedgerSink, driver::Settings};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
    thread,
    time::{Duration, Instant},
};
static NEXT: AtomicU64 = AtomicU64::new(1);
struct Dirs {
    root: PathBuf,
    producer: PathBuf,
    consumer: PathBuf,
}
impl Dirs {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "ksip-cdr-host-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let producer = root.join("producer");
        let consumer = root.join("consumer");
        for d in [&producer, &consumer] {
            fs::create_dir(d).unwrap();
            fs::set_permissions(d, fs::Permissions::from_mode(0o700)).unwrap();
        }
        Self {
            root,
            producer,
            consumer,
        }
    }
    fn open(&self, records: usize) -> Accounting {
        let limit = limits(records);
        Accounting::open(
            &self.producer,
            &self.consumer,
            limit,
            limit,
            settings(),
            1_000_000,
        )
        .unwrap()
    }
}
impl Drop for Dirs {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.root).unwrap();
    }
}
fn limits(records: usize) -> Limits {
    Limits {
        records,
        bytes: 1024 * (records + 1),
    }
}
fn settings() -> Settings {
    Settings {
        retry_interval: Duration::from_millis(10),
        delivery_timeout: Duration::from_secs(1),
        prune_interval: Duration::from_secs(60),
        acknowledged_retention_us: 1_000_000,
        batch: 8,
    }
}

fn open_result(dirs: &Dirs) -> io::Result<Accounting> {
    Accounting::open(
        &dirs.producer,
        &dirs.consumer,
        limits(8),
        limits(8),
        settings(),
        1_000_000,
    )
}

#[test]
fn clean_shutdown_allows_restart_but_dirty_and_gap_require_reconciliation() {
    let dirs = Dirs::new();
    let mut accounting = dirs.open(8);
    pump_until(&mut accounting, |a| {
        a.health() == Health::Ready && a.driver.is_idle()
    });
    accounting.finish_clean().unwrap();
    let mut accounting = open_result(&dirs).unwrap();
    pump_until(&mut accounting, |a| a.health() == Health::Ready);
    accounting.mark_gap();
    assert!(accounting.finish_clean().is_err());
    assert!(open_result(&dirs).is_err());
}

#[test]
fn active_or_unresolved_calls_cannot_be_marked_clean() {
    let dirs = Dirs::new();
    let mut accounting = dirs.open(8);
    pump_until(&mut accounting, |a| a.health() == Health::Ready);
    accounting.reserve_transaction(7).unwrap();
    assert!(accounting.finish_clean().is_err());
    assert!(open_result(&dirs).is_err());
}

#[test]
fn abrupt_process_exit_leaves_durable_run_fence() {
    const CHILD: &str = "KSIP_CDR_CRASH_CHILD_DIR";
    if let Some(root) = std::env::var_os(CHILD) {
        let root = PathBuf::from(root);
        let limit = limits(8);
        let _accounting = Accounting::open(
            &root.join("producer"),
            &root.join("consumer"),
            limit,
            limit,
            settings(),
            1_000_000,
        )
        .unwrap();
        std::process::exit(23);
    }
    let dirs = Dirs::new();
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "cdr::tests::abrupt_process_exit_leaves_durable_run_fence",
        ])
        .env(CHILD, &dirs.root)
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(23));
    assert!(open_result(&dirs).is_err());
}

#[test]
fn legacy_or_unsafe_run_marker_fails_closed() {
    use std::os::unix::fs::symlink;
    let legacy = Dirs::new();
    fs::write(legacy.producer.join("cdr-outbox.lock"), b"").unwrap();
    fs::set_permissions(
        legacy.producer.join("cdr-outbox.lock"),
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    assert!(open_result(&legacy).is_err());
    let legacy_without_lock = Dirs::new();
    let snapshot = legacy_without_lock.producer.join("cdr-outbox.json");
    fs::write(&snapshot, b"{\"version\":1,\"entries\":[]}").unwrap();
    fs::set_permissions(&snapshot, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(open_result(&legacy_without_lock).is_err());
    let unsafe_marker = Dirs::new();
    symlink("missing", unsafe_marker.producer.join("cdr-run-state")).unwrap();
    assert!(open_result(&unsafe_marker).is_err());
}
fn pump_until(a: &mut Accounting, predicate: impl Fn(&Accounting) -> bool) {
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        a.service(100);
        if predicate(a) {
            return;
        }
        assert!(Instant::now() < deadline);
        thread::sleep(Duration::from_millis(2));
    }
}
fn confirm(id: u64, transaction: u64, revision: u64, at: u64) -> NativeEvent {
    NativeEvent {
        dialog: id,
        transaction,
        generation: 1,
        revision,
        at_ms: at,
        confirmed_at_ms: at,
        transition: Transition::Confirmed,
    }
}
fn end(id: u64, transaction: u64, revision: u64, at: u64, start: u64) -> NativeEvent {
    NativeEvent {
        dialog: id,
        transaction,
        generation: 1,
        revision,
        at_ms: at,
        confirmed_at_ms: start,
        transition: Transition::Ended,
    }
}
#[test]
fn confirmed_and_ended_are_unique_durable_and_duplicate_is_suppressed() {
    let dirs = Dirs::new();
    let mut a = dirs.open(8);
    assert_eq!(a.health(), Health::Starting);
    pump_until(&mut a, |a| a.health() == Health::Ready);
    a.reserve_transaction(1).unwrap();
    let first = confirm(1, 1, 1, 10);
    assert_eq!(a.observe(first, 100), Ok(Observe::Submitted));
    assert_eq!(a.observe(first, 100), Ok(Observe::Duplicate));
    assert_eq!(a.observe(end(1, 1, 2, 30, 10), 100), Ok(Observe::Submitted));
    pump_until(&mut a, |a| a.counters.acknowledged == 2);
    assert_eq!(a.counters.submitted, 2);
    assert_eq!(a.counters.stored, 2);
    drop(a);
    let ledger = LedgerSink::open(&dirs.consumer, limits(8)).unwrap();
    let entries: Vec<_> = ledger.records().collect();
    assert_eq!(entries.len(), 2);
    let confirmed = entries
        .iter()
        .find(|r| matches!(r.kind, Kind::DialogConfirmed))
        .unwrap();
    let ended = entries
        .iter()
        .find(|r| matches!(r.kind, Kind::DialogEnded))
        .unwrap();
    assert!(confirmed.event_id != ended.event_id && confirmed.call_id == ended.call_id);
    assert!(confirmed.tenant_id == SYNTHETIC_TENANT && ended.tenant_id == SYNTHETIC_TENANT);
    assert_eq!(confirmed.occurred_at_us, 1_010_000);
    assert_eq!(ended.occurred_at_us, 1_030_000);
    assert_eq!(ended.duration_us, Some(20_000));
}
#[test]
fn each_admission_reserves_confirm_and_teardown_and_reaps_failed_work() {
    let dirs = Dirs::new();
    let mut a = dirs.open(4);
    pump_until(&mut a, |a| a.health() == Health::Ready);
    a.reserve_transaction(1).unwrap();
    a.reserve_transaction(2).unwrap();
    assert_eq!(a.health(), Health::Capacity);
    assert_eq!(a.reserve_transaction(3), Err(Error::Unavailable));
    a.observe(confirm(1, 1, 1, 10), 100).unwrap();
    a.reap(|id| id == 1);
    assert_eq!(a.health(), Health::Ready);
    a.reserve_transaction(3).unwrap();
    a.reap(|id| id == 1);
    a.observe(end(1, 1, 2, 20, 10), 100).unwrap();
    pump_until(&mut a, |a| a.counters.acknowledged == 2);
    assert_eq!(a.reserved, 0);
}
#[test]
fn extra_fork_credit_or_gap_is_explicit_and_existing_end_can_be_recorded() {
    let dirs = Dirs::new();
    let mut a = dirs.open(4);
    pump_until(&mut a, |a| a.health() == Health::Ready);
    a.reserve_transaction(1).unwrap();
    a.observe(confirm(1, 1, 1, 10), 100).unwrap();
    a.observe(confirm(2, 1, 2, 11), 100).unwrap();
    assert_eq!(a.health(), Health::Capacity);
    assert_eq!(a.observe(confirm(3, 1, 3, 12), 100), Err(Error::Capacity));
    assert_eq!(a.health(), Health::Gap);
    a.observe(end(1, 1, 4, 20, 10), 100).unwrap();
    a.observe(end(2, 1, 5, 21, 11), 100).unwrap();
    pump_until(&mut a, |a| a.counters.acknowledged == 4);
    assert_eq!(a.health(), Health::Gap);
}
#[test]
fn sequence_gap_and_invalid_time_are_sticky() {
    let dirs = Dirs::new();
    let mut a = dirs.open(8);
    pump_until(&mut a, |a| a.health() == Health::Ready);
    a.reserve_transaction(1).unwrap();
    a.observe(confirm(1, 1, 2, 10), 100).unwrap();
    assert_eq!(a.health(), Health::Gap);
    assert_eq!(a.observe(end(1, 1, 3, 9, 10), 100), Err(Error::Invalid));
    assert_eq!(a.health(), Health::Gap);
}
#[test]
fn per_record_byte_budget_covers_worst_version_one_encoding() {
    let largest = Cdr {
        event_id: Id([255; 16]),
        tenant_id: Id([255; 16]),
        call_id: Id([255; 16]),
        branch_id: Some(Id([255; 16])),
        kind: Kind::FinalResponse,
        occurred_at_us: MAX_UTC_MICROS,
        sip_status: Some(699),
        duration_us: Some(MAX_UTC_MICROS),
    };
    let record_bytes = serde_json::to_vec(&largest).unwrap().len();
    assert!(record_bytes + 64 <= RECORD_BYTES);
}
