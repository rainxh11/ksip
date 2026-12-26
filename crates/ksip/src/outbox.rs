//! Durable bounded CDR outbox. Records are limited to opaque host-generated IDs
//! and numeric lifecycle data: never put SIP messages, identities or credentials
//! into these IDs. Enqueue only after the native event commits.
//!
//! Delivery is at least once: the sink must durably deduplicate `event_id`.
//! A crash after sink acceptance and before the outbox acknowledgment may resend.
//! The host must poll completions and schedule retries outside SIP locks. Retention
//! pruning removes acknowledged records only, after a host-chosen cutoff; IDs
//! must never be reused, including after pruning. No automatic expiry occurs.
pub mod consumer;
pub mod driver;
#[cfg(test)]
mod integration_tests;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashSet},
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::mpsc::{self, Receiver, SyncSender, TrySendError},
    thread::{self, JoinHandle},
    time::Instant,
};

const MAX_RECORDS: usize = 4096;
const MAX_BYTES: usize = 4 * 1024 * 1024;
const MAX_OUTSTANDING: usize = 16;
const MAX_DELIVERY: usize = 32;
const MAX_UTC_MICROS: u64 = 253_402_300_799_999_999;
const SNAPSHOT: &str = "cdr-outbox.json";
const STAGING: &str = "cdr-outbox.tmp";
const LOCK: &str = "cdr-outbox.lock";

/// Random or independently generated opaque identifier. Never put raw caller IDs,
/// contact details, credentials, push tokens or SIP header bytes into this value.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Id(pub [u8; 16]);
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    CallStarted,
    BranchAttempted,
    FinalResponse,
    DialogConfirmed,
    DialogEnded,
}
/// No free-form strings or serialized protocol payloads are accepted.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Cdr {
    pub event_id: Id,
    pub tenant_id: Id,
    pub call_id: Id,
    pub branch_id: Option<Id>,
    pub kind: Kind,
    pub occurred_at_us: u64,
    pub sip_status: Option<u16>,
    pub duration_us: Option<u64>,
}
impl Cdr {
    fn valid(&self) -> bool {
        let nonzero = |id: Id| id.0 != [0; 16];
        nonzero(self.event_id)
            && nonzero(self.tenant_id)
            && nonzero(self.call_id)
            && self.branch_id.is_none_or(nonzero)
            && self.occurred_at_us > 0
            && self.occurred_at_us <= MAX_UTC_MICROS
            && match (self.kind, self.sip_status) {
                (Kind::FinalResponse, Some(code)) => (200..=699).contains(&code),
                (Kind::FinalResponse, None) => false,
                (_, None) => true,
                _ => false,
            }
            && self
                .duration_us
                .is_none_or(|duration| duration <= MAX_UTC_MICROS)
    }
}
/// Sink must impose its own network deadline and deduplicate `idempotency_key`.
/// An error is ambiguous: it may have accepted the record. The outbox retains it.
/// Never retain a reference to `record`; this method runs only on the worker.
pub trait Sink: Send + 'static {
    fn deliver(
        &mut self,
        idempotency_key: Id,
        record: &Cdr,
        deadline: Instant,
    ) -> Result<(), SinkError>;
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SinkError;
#[derive(Clone, Copy)]
pub struct Limits {
    pub records: usize,
    pub bytes: usize,
}
impl Limits {
    fn valid(self) -> bool {
        (1..=MAX_RECORDS).contains(&self.records) && (1024..=MAX_BYTES).contains(&self.bytes)
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SubmitError {
    Invalid,
    Busy,
    Unavailable,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    Invalid,
    Conflict,
    Full,
    StorageUnknown,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Enqueue {
    Stored,
    AlreadyPending,
    AlreadyAcknowledged,
}
/// Completions contain no CDR payload or personally identifying fields.
pub enum Completion {
    Enqueued {
        operation: u64,
        result: Enqueue,
    },
    Delivered {
        operation: u64,
        acknowledged: usize,
        remaining: usize,
        interrupted: bool,
    },
    Pruned {
        operation: u64,
        removed: usize,
    },
    Failed {
        operation: u64,
        error: Failure,
    },
}
impl Completion {
    fn operation(&self) -> u64 {
        match self {
            Self::Enqueued { operation, .. }
            | Self::Delivered { operation, .. }
            | Self::Pruned { operation, .. }
            | Self::Failed { operation, .. } => *operation,
        }
    }
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    record: Cdr,
    acknowledged_at_us: Option<u64>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    version: u8,
    entries: Vec<Entry>,
}
enum Command {
    Enqueue {
        operation: u64,
        record: Cdr,
    },
    Deliver {
        operation: u64,
        now_us: u64,
        limit: usize,
        deadline: Instant,
    },
    Prune {
        operation: u64,
        acknowledged_before_us: u64,
    },
}
impl Command {
    fn operation(&self) -> u64 {
        match self {
            Self::Enqueue { operation, .. }
            | Self::Deliver { operation, .. }
            | Self::Prune { operation, .. } => *operation,
        }
    }
}
struct Storage {
    directory: PathBuf,
    _lock: File,
    records: BTreeMap<Id, Entry>,
    limits: Limits,
    poisoned: bool,
}

// Linux process status is bounded and avoids spawning a subprocess or using unsafe code.
pub(crate) fn effective_uid() -> io::Result<u32> {
    let mut status = String::new();
    File::open("/proc/self/status")?
        .take(8193)
        .read_to_string(&mut status)?;
    if status.len() > 8192 {
        return Err(io::Error::other("cannot inspect process identity"));
    }
    status
        .lines()
        .find_map(|line| {
            line.strip_prefix("Uid:")
                .and_then(|value| value.split_ascii_whitespace().nth(1))
                .and_then(|value| value.parse().ok())
        })
        .ok_or_else(|| io::Error::other("cannot inspect process identity"))
}

pub(crate) fn safe_file(path: &Path, directory_uid: u32, create: bool) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options
        .read(true)
        .write(true)
        .create(create)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    let file = options.open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file()
        || meta.mode() & 0o077 != 0
        || meta.uid() != directory_uid
        || meta.nlink() != 1
    {
        return Err(io::Error::other("invalid outbox file"));
    }
    Ok(file)
}
fn clear_stage(dir: &Path, owner: u32) -> io::Result<()> {
    let stage = dir.join(STAGING);
    match fs::symlink_metadata(&stage) {
        Ok(meta)
            if meta.is_file()
                && !meta.file_type().is_symlink()
                && meta.uid() == owner
                && meta.nlink() == 1
                && meta.mode() & 0o077 == 0 =>
        {
            fs::remove_file(stage)
        }
        Ok(_) => Err(io::Error::other("invalid outbox staging file")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}
fn worst_case_fits(records: &BTreeMap<Id, Entry>, maximum: usize) -> bool {
    let mut entries: Vec<Entry> = records.values().cloned().collect();
    for entry in &mut entries {
        if entry.acknowledged_at_us.is_none() {
            entry.acknowledged_at_us = Some(MAX_UTC_MICROS);
        }
    }
    serde_json::to_vec(&Snapshot {
        version: 1,
        entries,
    })
    .is_ok_and(|bytes| bytes.len() <= maximum)
}
impl Storage {
    fn open(directory: &Path, limits: Limits) -> io::Result<Self> {
        if !limits.valid() || !directory.is_absolute() {
            return Err(io::Error::other("invalid outbox limits"));
        }
        let meta = fs::symlink_metadata(directory)?;
        if !meta.is_dir()
            || meta.file_type().is_symlink()
            || meta.mode() & 0o077 != 0
            || meta.uid() != effective_uid()?
        {
            return Err(io::Error::other("outbox directory is not private"));
        }
        let lock = safe_file(&directory.join(LOCK), meta.uid(), true)?;
        lock.try_lock()
            .map_err(|_| io::Error::other("outbox locked"))?;
        clear_stage(directory, meta.uid())?;
        let path = directory.join(SNAPSHOT);
        let mut records = BTreeMap::new();
        match safe_file(&path, meta.uid(), false) {
            Ok(file) => {
                if file.metadata()?.len() > limits.bytes as u64 {
                    return Err(io::Error::other("outbox exceeds limit"));
                }
                let mut contents = Vec::new();
                file.take(limits.bytes as u64 + 1)
                    .read_to_end(&mut contents)?;
                if contents.len() > limits.bytes {
                    return Err(io::Error::other("outbox exceeds limit"));
                }
                let snapshot: Snapshot = serde_json::from_slice(&contents)
                    .map_err(|_| io::Error::other("invalid outbox snapshot"))?;
                if snapshot.version != 1 || snapshot.entries.len() > limits.records {
                    return Err(io::Error::other("invalid outbox version or capacity"));
                }
                for entry in snapshot.entries {
                    if !entry.record.valid()
                        || entry.acknowledged_at_us.is_some_and(|at| {
                            at < entry.record.occurred_at_us || at > MAX_UTC_MICROS
                        })
                        || records.insert(entry.record.event_id, entry).is_some()
                    {
                        return Err(io::Error::other("invalid outbox record"));
                    }
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        if !worst_case_fits(&records, limits.bytes) {
            return Err(io::Error::other("outbox acknowledgment capacity"));
        }
        Ok(Self {
            directory: directory.to_owned(),
            _lock: lock,
            records,
            limits,
            poisoned: false,
        })
    }
    fn persist(&mut self, next: &BTreeMap<Id, Entry>) -> Result<(), Failure> {
        let snapshot = Snapshot {
            version: 1,
            entries: next.values().cloned().collect(),
        };
        let data = serde_json::to_vec(&snapshot).map_err(|_| Failure::StorageUnknown)?;
        if data.len() > self.limits.bytes {
            return Err(Failure::Full);
        }
        let dir_meta =
            fs::symlink_metadata(&self.directory).map_err(|_| Failure::StorageUnknown)?;
        let result = (|| -> io::Result<()> {
            clear_stage(&self.directory, dir_meta.uid())?;
            let temp = self.directory.join(STAGING);
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(&temp)?;
            file.write_all(&data)?;
            file.sync_all()?;
            fs::rename(&temp, self.directory.join(SNAPSHOT))?;
            File::open(&self.directory)?.sync_all()?;
            Ok(())
        })();
        if result.is_err() {
            self.poisoned = true;
            return Err(Failure::StorageUnknown);
        }
        Ok(())
    }
    fn enqueue(&mut self, record: Cdr) -> Result<Enqueue, Failure> {
        if self.poisoned {
            return Err(Failure::StorageUnknown);
        }
        if !record.valid() {
            return Err(Failure::Invalid);
        }
        if let Some(existing) = self.records.get(&record.event_id) {
            if existing.record != record {
                return Err(Failure::Conflict);
            }
            return Ok(if existing.acknowledged_at_us.is_some() {
                Enqueue::AlreadyAcknowledged
            } else {
                Enqueue::AlreadyPending
            });
        }
        if self.records.len() >= self.limits.records {
            return Err(Failure::Full);
        }
        let mut next = self.records.clone();
        next.insert(
            record.event_id,
            Entry {
                record,
                acknowledged_at_us: None,
            },
        );
        if !worst_case_fits(&next, self.limits.bytes) {
            return Err(Failure::Full);
        }
        self.persist(&next)?;
        self.records = next;
        Ok(Enqueue::Stored)
    }
    fn deliver(
        &mut self,
        sink: &mut dyn Sink,
        now_us: u64,
        limit: usize,
        deadline: Instant,
    ) -> Result<(usize, usize, bool), Failure> {
        if self.poisoned {
            return Err(Failure::StorageUnknown);
        }
        if now_us == 0 || now_us > MAX_UTC_MICROS || limit == 0 || limit > MAX_DELIVERY {
            return Err(Failure::Invalid);
        }
        let ids: Vec<Id> = self
            .records
            .iter()
            .filter_map(|(id, entry)| entry.acknowledged_at_us.is_none().then_some(*id))
            .take(limit)
            .collect();
        let mut acknowledged = 0;
        let mut interrupted = false;
        for id in ids {
            if Instant::now() >= deadline {
                interrupted = true;
                break;
            }
            let entry = self.records.get(&id).ok_or(Failure::StorageUnknown)?;
            if now_us < entry.record.occurred_at_us {
                return Err(Failure::Invalid);
            }
            if sink.deliver(id, &entry.record, deadline).is_err() {
                interrupted = true;
                break;
            }
            // A sink success is persisted before the next delivery. If persistence
            // fails, the outbox is poisoned and recovery may resend this same ID.
            let mut next = self.records.clone();
            next.get_mut(&id)
                .ok_or(Failure::StorageUnknown)?
                .acknowledged_at_us = Some(now_us);
            self.persist(&next)?;
            self.records = next;
            acknowledged += 1;
        }
        let remaining = self
            .records
            .values()
            .filter(|entry| entry.acknowledged_at_us.is_none())
            .count();
        Ok((acknowledged, remaining, interrupted))
    }
    fn prune(&mut self, cutoff: u64) -> Result<usize, Failure> {
        if self.poisoned {
            return Err(Failure::StorageUnknown);
        }
        if cutoff == 0 || cutoff > MAX_UTC_MICROS {
            return Err(Failure::Invalid);
        }
        let mut next = self.records.clone();
        next.retain(|_, entry| entry.acknowledged_at_us.is_none_or(|at| at >= cutoff));
        let removed = self.records.len() - next.len();
        if removed > 0 {
            self.persist(&next)?;
            self.records = next;
        }
        Ok(removed)
    }
}

/// Single worker with bounded command and completion queues. Startup reads a
/// bounded snapshot and obtains an exclusive lock before returning.
pub struct Outbox {
    sender: Option<SyncSender<Command>>,
    output: Receiver<Completion>,
    pending: HashSet<u64>,
    worker: Option<JoinHandle<()>>,
    recovered_records: usize,
    recovered_pending: usize,
}
impl Outbox {
    pub fn open(directory: &Path, limits: Limits, sink: impl Sink) -> io::Result<Self> {
        let storage = Storage::open(directory, limits)?;
        Self::start(storage, sink)
    }
    fn start(mut storage: Storage, mut sink: impl Sink) -> io::Result<Self> {
        let recovered_records = storage.records.len();
        let recovered_pending = storage
            .records
            .values()
            .filter(|entry| entry.acknowledged_at_us.is_none())
            .count();
        let (sender, receiver) = mpsc::sync_channel::<Command>(MAX_OUTSTANDING);
        let (output_tx, output) = mpsc::sync_channel::<Completion>(MAX_OUTSTANDING);
        let worker = thread::Builder::new()
            .name("ksip-cdr-outbox".into())
            .spawn(move || {
                while let Ok(command) = receiver.recv() {
                    let operation = command.operation();
                    let result = match command {
                        Command::Enqueue { record, .. } => storage
                            .enqueue(record)
                            .map(|result| Completion::Enqueued { operation, result }),
                        Command::Deliver {
                            now_us,
                            limit,
                            deadline,
                            ..
                        } => storage.deliver(&mut sink, now_us, limit, deadline).map(
                            |(acknowledged, remaining, interrupted)| Completion::Delivered {
                                operation,
                                acknowledged,
                                remaining,
                                interrupted,
                            },
                        ),
                        Command::Prune {
                            acknowledged_before_us,
                            ..
                        } => storage
                            .prune(acknowledged_before_us)
                            .map(|removed| Completion::Pruned { operation, removed }),
                    };
                    let completion =
                        result.unwrap_or_else(|error| Completion::Failed { operation, error });
                    if output_tx.try_send(completion).is_err() {
                        return;
                    }
                }
            })?;
        Ok(Self {
            sender: Some(sender),
            output,
            pending: HashSet::new(),
            worker: Some(worker),
            recovered_records,
            recovered_pending,
        })
    }
    /// Count from the bounded startup snapshot, before any new commands.
    pub fn recovered_records(&self) -> usize {
        self.recovered_records
    }
    /// Pending startup records may already exist at the consumer after a lost ack.
    pub fn recovered_pending(&self) -> usize {
        self.recovered_pending
    }
    fn submit(&mut self, command: Command) -> Result<(), SubmitError> {
        let operation = command.operation();
        if operation == 0 {
            return Err(SubmitError::Invalid);
        }
        if self.pending.len() >= MAX_OUTSTANDING || self.pending.contains(&operation) {
            return Err(SubmitError::Busy);
        }
        match self
            .sender
            .as_ref()
            .ok_or(SubmitError::Unavailable)?
            .try_send(command)
        {
            Ok(()) => {
                self.pending.insert(operation);
                Ok(())
            }
            Err(TrySendError::Full(_)) => Err(SubmitError::Busy),
            Err(TrySendError::Disconnected(_)) => Err(SubmitError::Unavailable),
        }
    }
    /// Accepted into the worker queue; wait for Stored before relying on durability.
    pub fn try_enqueue(&mut self, operation: u64, record: Cdr) -> Result<(), SubmitError> {
        if !record.valid() {
            return Err(SubmitError::Invalid);
        }
        self.submit(Command::Enqueue { operation, record })
    }
    /// Attempts at most 32 pending records, stopping on sink failure or deadline.
    pub fn try_deliver(
        &mut self,
        operation: u64,
        now_us: u64,
        limit: usize,
        deadline: Instant,
    ) -> Result<(), SubmitError> {
        if now_us == 0
            || now_us > MAX_UTC_MICROS
            || limit == 0
            || limit > MAX_DELIVERY
            || deadline <= Instant::now()
        {
            return Err(SubmitError::Invalid);
        }
        self.submit(Command::Deliver {
            operation,
            now_us,
            limit,
            deadline,
        })
    }
    /// Retention policy is host-controlled. Only records acknowledged strictly
    /// before the cutoff are eligible; pending CDRs are never removed.
    pub fn try_prune(
        &mut self,
        operation: u64,
        acknowledged_before_us: u64,
    ) -> Result<(), SubmitError> {
        if acknowledged_before_us == 0 || acknowledged_before_us > MAX_UTC_MICROS {
            return Err(SubmitError::Invalid);
        }
        self.submit(Command::Prune {
            operation,
            acknowledged_before_us,
        })
    }
    pub fn try_recv(&mut self) -> Option<Completion> {
        let completion = self.output.try_recv().ok()?;
        self.pending.remove(&completion.operation());
        Some(completion)
    }
}
impl Drop for Outbox {
    fn drop(&mut self) {
        self.sender.take();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        collections::BTreeSet,
        os::unix::fs::{PermissionsExt, symlink},
        sync::{
            Arc, Mutex,
            atomic::{AtomicU64, Ordering},
        },
        thread,
        time::{Duration, Instant},
    };
    static NEXT: AtomicU64 = AtomicU64::new(1);
    fn directory() -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "ksip-cdr-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&p).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o700)).unwrap();
        p
    }
    fn limits(records: usize) -> Limits {
        Limits {
            records,
            bytes: 1024 * 1024,
        }
    }
    fn cdr(value: u8) -> Cdr {
        Cdr {
            event_id: Id([value; 16]),
            tenant_id: Id([8; 16]),
            call_id: Id([9; 16]),
            branch_id: Some(Id([10; 16])),
            kind: Kind::FinalResponse,
            occurred_at_us: 100,
            sip_status: Some(486),
            duration_us: Some(12),
        }
    }
    #[derive(Default)]
    struct SinkState {
        attempts: Vec<Id>,
        accepted: BTreeSet<Id>,
        ambiguous_first: bool,
    }
    struct TestSink(Arc<Mutex<SinkState>>);
    impl Sink for TestSink {
        fn deliver(&mut self, key: Id, record: &Cdr, _deadline: Instant) -> Result<(), SinkError> {
            assert!(key == record.event_id);
            let mut state = self.0.lock().unwrap();
            state.attempts.push(key);
            state.accepted.insert(key);
            if state.ambiguous_first {
                state.ambiguous_first = false;
                Err(SinkError)
            } else {
                Ok(())
            }
        }
    }
    fn recv(outbox: &mut Outbox) -> Completion {
        let until = Instant::now() + Duration::from_secs(3);
        loop {
            if let Some(output) = outbox.try_recv() {
                return output;
            }
            assert!(Instant::now() < until);
            thread::sleep(Duration::from_millis(2));
        }
    }
    fn deliver(outbox: &mut Outbox, operation: u64, now: u64) {
        outbox
            .try_deliver(operation, now, 8, Instant::now() + Duration::from_secs(1))
            .unwrap();
    }
    #[test]
    fn ambiguous_sink_delivery_restarts_with_same_key_and_ack_persists() {
        let dir = directory();
        let shared = Arc::new(Mutex::new(SinkState {
            ambiguous_first: true,
            ..Default::default()
        }));
        let mut box1 = Outbox::open(&dir, limits(4), TestSink(shared.clone())).unwrap();
        box1.try_enqueue(1, cdr(1)).unwrap();
        assert!(matches!(
            recv(&mut box1),
            Completion::Enqueued {
                result: Enqueue::Stored,
                ..
            }
        ));
        box1.try_enqueue(2, cdr(1)).unwrap();
        assert!(matches!(
            recv(&mut box1),
            Completion::Enqueued {
                result: Enqueue::AlreadyPending,
                ..
            }
        ));
        let mut conflict = cdr(1);
        conflict.duration_us = Some(99);
        box1.try_enqueue(3, conflict).unwrap();
        assert!(matches!(
            recv(&mut box1),
            Completion::Failed {
                error: Failure::Conflict,
                ..
            }
        ));
        deliver(&mut box1, 4, 200);
        assert!(matches!(
            recv(&mut box1),
            Completion::Delivered {
                acknowledged: 0,
                remaining: 1,
                interrupted: true,
                ..
            }
        ));
        drop(box1);
        let mut box2 = Outbox::open(&dir, limits(4), TestSink(shared.clone())).unwrap();
        deliver(&mut box2, 5, 201);
        assert!(matches!(
            recv(&mut box2),
            Completion::Delivered {
                acknowledged: 1,
                remaining: 0,
                interrupted: false,
                ..
            }
        ));
        drop(box2);
        let state = shared.lock().unwrap();
        assert_eq!(state.attempts.len(), 2);
        assert!(state.attempts.iter().all(|id| *id == Id([1; 16])));
        assert_eq!(state.accepted.len(), 1);
        drop(state);
        let mut box3 = Outbox::open(&dir, limits(4), TestSink(shared.clone())).unwrap();
        box3.try_enqueue(6, cdr(1)).unwrap();
        assert!(matches!(
            recv(&mut box3),
            Completion::Enqueued {
                result: Enqueue::AlreadyAcknowledged,
                ..
            }
        ));
        deliver(&mut box3, 7, 202);
        assert!(matches!(
            recv(&mut box3),
            Completion::Delivered {
                acknowledged: 0,
                remaining: 0,
                interrupted: false,
                ..
            }
        ));
        drop(box3);
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn retention_prunes_only_acknowledged_and_capacity_fails_closed() {
        let dir = directory();
        let state = Arc::new(Mutex::new(SinkState::default()));
        let mut o = Outbox::open(&dir, limits(1), TestSink(state)).unwrap();
        o.try_enqueue(1, cdr(1)).unwrap();
        assert!(matches!(
            recv(&mut o),
            Completion::Enqueued {
                result: Enqueue::Stored,
                ..
            }
        ));
        o.try_enqueue(2, cdr(2)).unwrap();
        assert!(matches!(
            recv(&mut o),
            Completion::Failed {
                error: Failure::Full,
                ..
            }
        ));
        o.try_prune(3, 500).unwrap();
        assert!(matches!(
            recv(&mut o),
            Completion::Pruned { removed: 0, .. }
        ));
        deliver(&mut o, 4, 200);
        assert!(matches!(
            recv(&mut o),
            Completion::Delivered {
                acknowledged: 1,
                ..
            }
        ));
        o.try_prune(5, 200).unwrap();
        assert!(matches!(
            recv(&mut o),
            Completion::Pruned { removed: 0, .. }
        ));
        o.try_prune(6, 201).unwrap();
        assert!(matches!(
            recv(&mut o),
            Completion::Pruned { removed: 1, .. }
        ));
        o.try_enqueue(7, cdr(2)).unwrap();
        assert!(matches!(
            recv(&mut o),
            Completion::Enqueued {
                result: Enqueue::Stored,
                ..
            }
        ));
        drop(o);
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn ack_persistence_failure_poisoned_then_recovery_retries_same_id() {
        let dir = directory();
        let shared = Arc::new(Mutex::new(SinkState::default()));
        let mut o = Outbox::open(&dir, limits(4), TestSink(shared.clone())).unwrap();
        o.try_enqueue(1, cdr(1)).unwrap();
        assert!(matches!(
            recv(&mut o),
            Completion::Enqueued {
                result: Enqueue::Stored,
                ..
            }
        ));
        fs::create_dir(dir.join(STAGING)).unwrap();
        deliver(&mut o, 2, 200);
        assert!(matches!(
            recv(&mut o),
            Completion::Failed {
                error: Failure::StorageUnknown,
                ..
            }
        ));
        o.try_enqueue(3, cdr(2)).unwrap();
        assert!(matches!(
            recv(&mut o),
            Completion::Failed {
                error: Failure::StorageUnknown,
                ..
            }
        ));
        drop(o);
        fs::remove_dir(dir.join(STAGING)).unwrap();
        let mut recovered = Outbox::open(&dir, limits(4), TestSink(shared.clone())).unwrap();
        deliver(&mut recovered, 4, 201);
        assert!(matches!(
            recv(&mut recovered),
            Completion::Delivered {
                acknowledged: 1,
                ..
            }
        ));
        drop(recovered);
        let state = shared.lock().unwrap();
        assert_eq!(state.attempts.len(), 2);
        assert_eq!(state.accepted.len(), 1);
        drop(state);
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn rejects_unprotected_locked_and_corrupt_storage() {
        let dir = directory();
        let shared = Arc::new(Mutex::new(SinkState::default()));
        let outbox = Outbox::open(&dir, limits(4), TestSink(shared.clone())).unwrap();
        assert!(Outbox::open(&dir, limits(4), TestSink(shared.clone())).is_err());
        drop(outbox);
        let file = dir.join(SNAPSHOT);
        fs::write(&file, b"not-json").unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(Outbox::open(&dir, limits(4), TestSink(shared.clone())).is_err());
        fs::remove_file(&file).unwrap();
        symlink("missing", &file).unwrap();
        assert!(Outbox::open(&dir, limits(4), TestSink(shared.clone())).is_err());
        fs::remove_file(&file).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(Outbox::open(&dir, limits(4), TestSink(shared)).is_err());
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn bounded_records_contain_no_sip_or_secret_text_and_invalid_input_fails() {
        let dir = directory();
        let shared = Arc::new(Mutex::new(SinkState::default()));
        let mut o = Outbox::open(&dir, limits(4), TestSink(shared)).unwrap();
        let mut invalid = cdr(1);
        invalid.event_id = Id([0; 16]);
        assert!(matches!(
            o.try_enqueue(1, invalid),
            Err(SubmitError::Invalid)
        ));
        let mut invalid = cdr(1);
        invalid.sip_status = Some(999);
        assert!(matches!(
            o.try_enqueue(1, invalid),
            Err(SubmitError::Invalid)
        ));
        o.try_enqueue(1, cdr(1)).unwrap();
        assert!(matches!(
            recv(&mut o),
            Completion::Enqueued {
                result: Enqueue::Stored,
                ..
            }
        ));
        let disk = fs::read_to_string(dir.join(SNAPSHOT)).unwrap();
        for forbidden in [
            "Authorization",
            "sip:",
            "pn-prid",
            "token",
            "Call-ID",
            "password",
        ] {
            assert!(!disk.contains(forbidden));
        }
        deliver(&mut o, 2, 99);
        assert!(matches!(
            recv(&mut o),
            Completion::Failed {
                error: Failure::Invalid,
                ..
            }
        ));
        drop(o);
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn bounded_outstanding_queue_rejects_overload_without_losing_records() {
        use std::sync::mpsc;
        struct Blocking {
            started: mpsc::Sender<()>,
            release: mpsc::Receiver<()>,
        }
        impl Sink for Blocking {
            fn deliver(&mut self, _: Id, _: &Cdr, _: Instant) -> Result<(), SinkError> {
                self.started.send(()).unwrap();
                self.release
                    .recv_timeout(Duration::from_secs(2))
                    .map_err(|_| SinkError)?;
                Ok(())
            }
        }
        let dir = directory();
        let (started_tx, started_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let mut o = Outbox::open(
            &dir,
            limits(32),
            Blocking {
                started: started_tx,
                release: release_rx,
            },
        )
        .unwrap();
        o.try_enqueue(1, cdr(1)).unwrap();
        assert!(matches!(
            recv(&mut o),
            Completion::Enqueued {
                result: Enqueue::Stored,
                ..
            }
        ));
        deliver(&mut o, 2, 200);
        started_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        for n in 0..15 {
            o.try_enqueue(3 + n, cdr((2 + n) as u8)).unwrap();
        }
        assert!(matches!(o.try_enqueue(18, cdr(20)), Err(SubmitError::Busy)));
        release_tx.send(()).unwrap();
        let mut completed = 0;
        for _ in 0..16 {
            match recv(&mut o) {
                Completion::Enqueued {
                    result: Enqueue::Stored,
                    ..
                } => completed += 1,
                Completion::Delivered {
                    acknowledged: 1, ..
                } => completed += 1,
                _ => panic!("unexpected completion"),
            }
        }
        assert_eq!(completed, 16);
        drop(o);
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn stale_staging_file_is_discarded_without_replacing_committed_snapshot() {
        let dir = directory();
        let shared = Arc::new(Mutex::new(SinkState::default()));
        let mut o = Outbox::open(&dir, limits(4), TestSink(shared.clone())).unwrap();
        o.try_enqueue(1, cdr(1)).unwrap();
        assert!(matches!(
            recv(&mut o),
            Completion::Enqueued {
                result: Enqueue::Stored,
                ..
            }
        ));
        drop(o);
        let stage = dir.join(STAGING);
        fs::write(&stage, b"incomplete stage").unwrap();
        fs::set_permissions(&stage, fs::Permissions::from_mode(0o600)).unwrap();
        let mut recovered = Outbox::open(&dir, limits(4), TestSink(shared)).unwrap();
        assert!(!stage.exists());
        recovered.try_enqueue(2, cdr(1)).unwrap();
        assert!(matches!(
            recv(&mut recovered),
            Completion::Enqueued {
                result: Enqueue::AlreadyPending,
                ..
            }
        ));
        drop(recovered);
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn byte_limit_reserves_space_for_all_future_acknowledgments() {
        let dir = directory();
        let shared = Arc::new(Mutex::new(SinkState::default()));
        let mut o = Outbox::open(
            &dir,
            Limits {
                records: 32,
                bytes: 1024,
            },
            TestSink(shared),
        )
        .unwrap();
        let mut stored = 0;
        for n in 1..=20u8 {
            o.try_enqueue(u64::from(n), cdr(n)).unwrap();
            match recv(&mut o) {
                Completion::Enqueued {
                    result: Enqueue::Stored,
                    ..
                } => stored += 1,
                Completion::Failed {
                    error: Failure::Full,
                    ..
                } => break,
                _ => panic!("unexpected enqueue result"),
            }
        }
        assert!(stored > 0 && stored < 20);
        deliver(&mut o, 100, 200);
        assert!(
            matches!(recv(&mut o),Completion::Delivered {acknowledged,remaining:0,interrupted:false,..} if acknowledged == stored)
        );
        drop(o);
        let _reopened = Outbox::open(
            &dir,
            Limits {
                records: 32,
                bytes: 1024,
            },
            TestSink(Arc::new(Mutex::new(SinkState::default()))),
        )
        .unwrap();
        drop(_reopened);
        fs::remove_dir_all(dir).unwrap();
    }
}
