//! Worker-only durable fencing for independent fixed-peer relay sessions.
//! A complete loss/rollback of the directory and its checkpoint is outside this
//! local store's guarantee. Incomplete writes require offline reconciliation.
use ksip_media::{Action, Client, Completion, Config, Error, Job};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
};

const LOCK: &str = "relay-recovery.lock";
const STATE: &str = "relay-recovery.json";
const STAGE: &str = "relay-recovery.tmp";
const MAX_BYTES: u64 = 512 * 1024;
type Hash = [u8; 32];

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    endpoint: std::net::SocketAddr,
    relay_ip: std::net::IpAddr,
    port_min: u16,
    port_max: u16,
    max_sessions: usize,
}
impl From<Config> for Binding {
    fn from(config: Config) -> Self {
        Self {
            endpoint: config.endpoint,
            relay_ip: config.relay_ip,
            port_min: config.port_min,
            port_max: config.port_max,
            max_sessions: config.max_sessions,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Phase {
    Pending,
    Confirmed,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    call: Hash,
    tag: Hash,
    previous: BTreeSet<Hash>,
    phase: Phase,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    version: u8,
    binding: Hash,
    sequence: u64,
    entries: Vec<Entry>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Anchor {
    version: u8,
    binding: Binding,
    sequence: u64,
    snapshot: Hash,
}
struct Owner {
    id: u64,
    generation: u64,
    tag: Hash,
    answer_started: bool,
    delete_started: bool,
}
#[derive(Clone, Copy)]
struct Work {
    call: Hash,
    tag: Hash,
    id: u64,
    generation: u64,
    action: Action,
}

pub(super) struct Journal {
    directory: File,
    original: PathBuf,
    anchored: PathBuf,
    lock: File,
    uid: u32,
    binding: Binding,
    entries: BTreeMap<Hash, Entry>,
    owners: BTreeMap<Hash, Owner>,
    sequence: u64,
    snapshot: Hash,
    failed: bool,
}

fn invalid() -> io::Error {
    io::Error::other("invalid relay recovery store")
}
fn hash(domain: &[u8], value: &[u8]) -> Hash {
    let mut hash = Sha256::new();
    hash.update(domain);
    hash.update(value);
    hash.finalize().into()
}
fn serialized<T: Serialize>(value: &T) -> io::Result<Vec<u8>> {
    serde_json::to_vec(value).map_err(|_| invalid())
}
fn decode<T: for<'de> Deserialize<'de>>(bytes: &[u8]) -> io::Result<T> {
    if bytes.first() != Some(&b'{') {
        return Err(invalid());
    }
    serde_json::from_slice(bytes).map_err(|_| invalid())
}
fn private_file(path: &Path, uid: u32) -> io::Result<File> {
    let file = crate::outbox::safe_file(path, uid, false)?;
    if file.metadata()?.mode() & 0o7777 != 0o600 {
        return Err(invalid());
    }
    Ok(file)
}
fn bounded_read(mut file: File, max: u64) -> io::Result<Vec<u8>> {
    if file.metadata()?.len() > max {
        return Err(invalid());
    }
    let mut bytes = Vec::new();
    (&mut file).take(max + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max {
        return Err(invalid());
    }
    Ok(bytes)
}
fn absent(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        _ => Err(invalid()),
    }
}
fn count(entries: &BTreeMap<Hash, Entry>) -> usize {
    entries.values().map(|entry| 1 + entry.previous.len()).sum()
}
fn reject(job: Job, error: Error) -> Completion {
    let mut completion = Client::fail_unsent(job);
    completion.result = Err(error);
    completion
}

impl Journal {
    pub(super) fn open(dir: &Path, config: Config) -> Result<Self, Error> {
        Client::new(config)?;
        Self::open_inner(dir, config).map_err(|_| Error::Unavailable)
    }

    fn open_inner(dir: &Path, config: Config) -> io::Result<Self> {
        let uid = crate::outbox::effective_uid()?;
        let directory = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(dir)?;
        let metadata = directory.metadata()?;
        if !metadata.is_dir() || metadata.uid() != uid || metadata.mode() & 0o7777 != 0o700 {
            return Err(invalid());
        }
        // Descriptor-relative paths keep all writes on the opened directory
        // without unsafe openat calls or following a replaced parent pathname.
        let anchored = PathBuf::from(format!("/proc/self/fd/{}", directory.as_raw_fd()));
        let lock_path = anchored.join(LOCK);
        let fresh = match fs::symlink_metadata(&lock_path) {
            Ok(_) => false,
            Err(error) if error.kind() == io::ErrorKind::NotFound => true,
            Err(error) => return Err(error),
        };
        let lock = if fresh {
            absent(&anchored.join(STATE))?;
            absent(&anchored.join(STAGE))?;
            OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(&lock_path)?
        } else {
            private_file(&lock_path, uid)?
        };
        lock.try_lock().map_err(|_| invalid())?;
        let lock_meta = lock.metadata()?;
        if !lock_meta.is_file()
            || lock_meta.uid() != uid
            || lock_meta.nlink() != 1
            || lock_meta.mode() & 0o7777 != 0o600
        {
            return Err(invalid());
        }
        let mut journal = Self {
            directory,
            original: dir.to_owned(),
            anchored,
            lock,
            uid,
            binding: config.into(),
            entries: BTreeMap::new(),
            owners: BTreeMap::new(),
            sequence: 0,
            snapshot: [0; 32],
            failed: false,
        };
        if fresh {
            journal.directory.sync_all()?;
            journal.write_snapshot(BTreeMap::new(), 0)?;
        } else {
            absent(&journal.anchored.join(STAGE))?;
            let anchor: Anchor = decode(&bounded_read(private_file(&lock_path, uid)?, 4096)?)?;
            if anchor.version != 1 || anchor.binding != journal.binding {
                return Err(invalid());
            }
            let bytes = bounded_read(private_file(&journal.anchored.join(STATE), uid)?, MAX_BYTES)?;
            if hash(b"ksip.media.snapshot.v1\0", &bytes) != anchor.snapshot {
                return Err(invalid());
            }
            let snapshot: Snapshot = decode(&bytes)?;
            if snapshot.version != 1
                || snapshot.sequence != anchor.sequence
                || snapshot.binding != journal.binding_hash()?
            {
                return Err(invalid());
            }
            if snapshot.entries.len() > journal.binding.max_sessions {
                return Err(invalid());
            }
            for entry in snapshot.entries {
                if entry.previous.len() >= journal.binding.max_sessions
                    || entry.previous.contains(&entry.tag)
                    || journal.entries.insert(entry.call, entry).is_some()
                {
                    return Err(invalid());
                }
            }
            if count(&journal.entries) > journal.binding.max_sessions {
                return Err(invalid());
            }
            journal.sequence = anchor.sequence;
            journal.snapshot = anchor.snapshot;
            journal.validate_current()?;
        }
        Ok(journal)
    }

    pub(super) fn retained(&self) -> usize {
        count(&self.entries)
    }
    pub(super) fn failed(&self) -> bool {
        self.failed
    }

    fn binding_hash(&self) -> io::Result<Hash> {
        Ok(hash(
            b"ksip.media.binding.v1\0",
            &serialized(&self.binding)?,
        ))
    }

    fn validate_current(&self) -> io::Result<()> {
        let original = fs::symlink_metadata(&self.original)?;
        let directory = self.directory.metadata()?;
        if !original.is_dir()
            || original.uid() != self.uid
            || original.mode() & 0o7777 != 0o700
            || original.dev() != directory.dev()
            || original.ino() != directory.ino()
        {
            return Err(invalid());
        }
        absent(&self.anchored.join(STAGE))?;
        let named_lock = private_file(&self.anchored.join(LOCK), self.uid)?;
        let named_meta = named_lock.metadata()?;
        let lock_meta = self.lock.metadata()?;
        if named_meta.dev() != lock_meta.dev() || named_meta.ino() != lock_meta.ino() {
            return Err(invalid());
        }
        let anchor: Anchor = decode(&bounded_read(named_lock, 4096)?)?;
        if anchor.version != 1
            || anchor.binding != self.binding
            || anchor.sequence != self.sequence
            || anchor.snapshot != self.snapshot
        {
            return Err(invalid());
        }
        let bytes = bounded_read(
            private_file(&self.anchored.join(STATE), self.uid)?,
            MAX_BYTES,
        )?;
        if hash(b"ksip.media.snapshot.v1\0", &bytes) != self.snapshot {
            return Err(invalid());
        }
        Ok(())
    }

    fn write_snapshot(&mut self, entries: BTreeMap<Hash, Entry>, sequence: u64) -> io::Result<()> {
        if count(&entries) > self.binding.max_sessions {
            return Err(invalid());
        }
        let state = Snapshot {
            version: 1,
            binding: self.binding_hash()?,
            sequence,
            entries: entries.values().cloned().collect(),
        };
        let bytes = serialized(&state)?;
        if bytes.len() as u64 > MAX_BYTES {
            return Err(invalid());
        }
        let snapshot = hash(b"ksip.media.snapshot.v1\0", &bytes);
        let stage = self.anchored.join(STAGE);
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&stage)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        fs::rename(stage, self.anchored.join(STATE))?;
        self.directory.sync_all()?;
        let anchor = serialized(&Anchor {
            version: 1,
            binding: self.binding.clone(),
            sequence,
            snapshot,
        })?;
        self.lock.seek(SeekFrom::Start(0))?;
        self.lock.write_all(&anchor)?;
        self.lock.set_len(anchor.len() as u64)?;
        self.lock.sync_all()?;
        self.entries = entries;
        self.sequence = sequence;
        self.snapshot = snapshot;
        Ok(())
    }

    fn commit(&mut self, entries: BTreeMap<Hash, Entry>) -> Result<(), Error> {
        if self.failed {
            return Err(Error::Unavailable);
        }
        let result = self.validate_current().and_then(|_| {
            let sequence = self.sequence.checked_add(1).ok_or_else(invalid)?;
            self.write_snapshot(entries, sequence)
        });
        if result.is_err() {
            self.failed = true;
        }
        result.map_err(|_| Error::Unavailable)
    }

    fn restore(&mut self, call: Hash, prior: Option<Entry>) -> Result<(), Error> {
        let mut entries = self.entries.clone();
        match prior {
            Some(entry) => {
                entries.insert(call, entry);
            }
            None => {
                entries.remove(&call);
            }
        }
        self.commit(entries)?;
        self.owners.remove(&call);
        Ok(())
    }

    pub(super) fn execute(
        &mut self,
        client: &Client,
        job: Job,
        cancelled: &AtomicBool,
    ) -> Completion {
        if cancelled.load(Ordering::Acquire) || self.failed {
            return reject(job, Error::Unavailable);
        }
        let Some(request) = job.plain_request() else {
            return reject(job, Error::Conflict);
        };
        let work = Work {
            call: hash(b"ksip.media.call.v1\0", request.call_id.as_bytes()),
            tag: hash(b"ksip.media.tag.v1\0", request.from_tag.as_bytes()),
            id: request.id,
            generation: request.generation,
            action: request.action,
        };
        if self.validate_current().is_err() {
            self.failed = true;
            return reject(job, Error::Unavailable);
        }
        if work.action == Action::Offer {
            return self.offer(client, job, work, cancelled);
        }
        let Some(owner) = self.owners.get_mut(&work.call) else {
            return reject(job, Error::Conflict);
        };
        if owner.id != work.id || owner.generation != work.generation || owner.tag != work.tag {
            return reject(job, Error::Conflict);
        }
        if cancelled.load(Ordering::Acquire) {
            return reject(job, Error::Unavailable);
        }
        match work.action {
            Action::Answer
                if !owner.answer_started
                    && !owner.delete_started
                    && self
                        .entries
                        .get(&work.call)
                        .is_some_and(|entry| entry.phase == Phase::Confirmed) =>
            {
                owner.answer_started = true
            }
            Action::Delete if !owner.delete_started => owner.delete_started = true,
            _ => return reject(job, Error::Conflict),
        }
        let mut completion = client.execute(job);
        if work.action == Action::Delete
            && completion.result.is_ok()
            && self.restore(work.call, None).is_err()
        {
            // The relay may already have changed: never label this unsent.
            completion.result = Err(Error::Indeterminate);
        }
        completion
    }

    fn offer(
        &mut self,
        client: &Client,
        job: Job,
        work: Work,
        cancelled: &AtomicBool,
    ) -> Completion {
        let prior = self.entries.get(&work.call).cloned();
        let mut entry = if let Some(previous) = &prior {
            if self.owners.contains_key(&work.call)
                || previous.phase != Phase::Confirmed
                || previous.tag == work.tag
                || previous.previous.contains(&work.tag)
            {
                return reject(job, Error::Conflict);
            }
            if self.retained() >= self.binding.max_sessions {
                return reject(job, Error::Capacity);
            }
            if cancelled.load(Ordering::Acquire) {
                return reject(job, Error::Unavailable);
            }
            if !client.recovery_absent(&job) {
                return reject(job, Error::Conflict);
            }
            let mut entry = previous.clone();
            entry.previous.insert(previous.tag);
            entry.tag = work.tag;
            entry
        } else {
            if self.retained() >= self.binding.max_sessions {
                return reject(job, Error::Capacity);
            }
            Entry {
                call: work.call,
                tag: work.tag,
                previous: BTreeSet::new(),
                phase: Phase::Pending,
            }
        };
        if cancelled.load(Ordering::Acquire) {
            return reject(job, Error::Unavailable);
        }
        entry.phase = Phase::Pending;
        let mut entries = self.entries.clone();
        entries.insert(work.call, entry);
        if self.commit(entries).is_err() {
            return reject(job, Error::Unavailable);
        }
        if cancelled.load(Ordering::Acquire) {
            let _ = self.restore(work.call, prior);
            return reject(job, Error::Unavailable);
        }
        self.owners.insert(
            work.call,
            Owner {
                id: work.id,
                generation: work.generation,
                tag: work.tag,
                answer_started: false,
                delete_started: false,
            },
        );
        let mut completion = client.execute(job);
        if completion.is_unsent() {
            if self.restore(work.call, prior).is_err() {
                completion.result = Err(Error::Unavailable);
            }
        } else if completion.result.is_ok() {
            let mut entries = self.entries.clone();
            entries
                .get_mut(&work.call)
                .expect("reserved media owner")
                .phase = Phase::Confirmed;
            if self.commit(entries).is_err() {
                completion.result = Err(Error::Indeterminate);
            }
        }
        completion
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{os::unix::fs::PermissionsExt, sync::atomic::AtomicU64};

    static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(1);
    struct Directory(PathBuf);
    impl Directory {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "ksip-media-recovery-unit-{}-{}",
                std::process::id(),
                NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&path).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
            Self(path)
        }
    }
    impl Drop for Directory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    fn config() -> Config {
        Config {
            endpoint: "172.29.92.12:2223".parse().unwrap(),
            relay_ip: "172.29.92.12".parse().unwrap(),
            port_min: 30000,
            port_max: 30100,
            timeout_ms: 100,
            max_sessions: 2,
        }
    }
    fn entry() -> Entry {
        Entry {
            call: hash(b"ksip.media.call.v1\0", b"synthetic-call"),
            tag: hash(b"ksip.media.tag.v1\0", b"synthetic-tag"),
            previous: BTreeSet::new(),
            phase: Phase::Confirmed,
        }
    }

    #[test]
    fn private_exclusive_checkpoint_binds_relay_and_counts_bounded_tag_history() {
        let directory = Directory::new();
        let mut journal = Journal::open(&directory.0, config()).unwrap();
        assert!(Journal::open(&directory.0, config()).is_err());
        let mut record = entry();
        record
            .previous
            .insert(hash(b"ksip.media.tag.v1\0", b"older-tag"));
        journal
            .commit(BTreeMap::from([(record.call, record)]))
            .unwrap();
        assert_eq!(journal.retained(), 2);
        assert!(!journal.failed());
        for item in fs::read_dir(&directory.0).unwrap() {
            let item = item.unwrap();
            assert_eq!(item.metadata().unwrap().mode() & 0o7777, 0o600);
            let bytes = fs::read(item.path()).unwrap();
            assert!(
                !bytes
                    .windows(b"synthetic-call".len())
                    .any(|part| part == b"synthetic-call")
            );
            assert!(
                !bytes
                    .windows(b"synthetic-tag".len())
                    .any(|part| part == b"synthetic-tag")
            );
        }
        drop(journal);
        let reopened = Journal::open(&directory.0, config()).unwrap();
        assert_eq!(reopened.retained(), 2);
        assert!(reopened.owners.is_empty());
        drop(reopened);
        let mut changed = config();
        changed.endpoint.set_port(2224);
        assert!(Journal::open(&directory.0, changed).is_err());
    }

    #[test]
    fn missing_or_corrupt_snapshot_lock_and_interrupted_stage_fail_closed() {
        for fault in 0..5 {
            let directory = Directory::new();
            drop(Journal::open(&directory.0, config()).unwrap());
            match fault {
                0 => fs::remove_file(directory.0.join(STATE)).unwrap(),
                1 => fs::write(directory.0.join(STATE), b"corrupt").unwrap(),
                2 => fs::write(directory.0.join(LOCK), b"corrupt").unwrap(),
                3 => {
                    let mut stage = OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .mode(0o600)
                        .open(directory.0.join(STAGE))
                        .unwrap();
                    stage.write_all(b"interrupted snapshot").unwrap();
                    stage.sync_all().unwrap();
                }
                4 => fs::remove_file(directory.0.join(LOCK)).unwrap(),
                _ => unreachable!(),
            }
            assert!(
                Journal::open(&directory.0, config()).is_err(),
                "accepted fault {fault}"
            );
        }
    }

    #[test]
    fn checkpoint_rejects_snapshot_rollback_and_crash_between_atomic_replacements() {
        for rollback in [false, true] {
            let directory = Directory::new();
            let mut journal = Journal::open(&directory.0, config()).unwrap();
            let old = fs::read(directory.0.join(STATE)).unwrap();
            let record = entry();
            journal
                .commit(BTreeMap::from([(record.call, record)]))
                .unwrap();
            let new = fs::read(directory.0.join(STATE)).unwrap();
            let old_checkpoint = if !rollback {
                let empty = Directory::new();
                drop(Journal::open(&empty.0, config()).unwrap());
                Some(fs::read(empty.0.join(LOCK)).unwrap())
            } else {
                None
            };
            drop(journal);
            if rollback {
                fs::write(directory.0.join(STATE), old).unwrap();
            } else {
                fs::write(directory.0.join(STATE), new).unwrap();
                fs::write(directory.0.join(LOCK), old_checkpoint.unwrap()).unwrap();
            }
            assert!(Journal::open(&directory.0, config()).is_err());
        }
    }

    #[test]
    fn live_snapshot_mutation_and_checkpoint_replacement_poison_further_commits() {
        for replace_lock in [false, true] {
            let directory = Directory::new();
            let mut journal = Journal::open(&directory.0, config()).unwrap();
            let state = fs::read(directory.0.join(STATE)).unwrap();
            if replace_lock {
                let old = directory.0.join("displaced.lock");
                fs::rename(directory.0.join(LOCK), &old).unwrap();
                let bytes = fs::read(old).unwrap();
                let mut replacement = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(directory.0.join(LOCK))
                    .unwrap();
                replacement.write_all(&bytes).unwrap();
                replacement.sync_all().unwrap();
            } else {
                fs::write(directory.0.join(STATE), b"corrupt").unwrap();
            }
            assert!(journal.commit(BTreeMap::new()).is_err());
            assert!(journal.failed());
            fs::write(directory.0.join(STATE), state).unwrap();
            assert!(
                journal.commit(BTreeMap::new()).is_err(),
                "poison was cleared"
            );
        }
    }
}
