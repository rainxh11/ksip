//! Single-writer durable reservation journal. Records contain effect IDs only.
//! Every accepted record is synchronized before its completion is published.
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeSet, HashSet},
    fs::{self, File, OpenOptions},
    io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
    sync::mpsc::{self, Receiver, SyncSender, TrySendError},
    thread::{self, JoinHandle},
};

const MAX_IDS: usize = 4096;
const MAX_CAPACITY: usize = 1_048_576;
const QUEUE: usize = 16;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Invalid,
    Duplicate,
    Full,
    Unavailable,
}
/// Aggregate resource pressure. Counts include IDs still awaiting sync.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Usage {
    pub records: usize,
    pub held: usize,
    pub limit: usize,
    pub bytes_available: u64,
    pub failed: bool,
}
impl Usage {
    /// A native wake and its matching cancel require 70 and 72 bytes.
    pub fn has_wake_space(self) -> bool {
        self.records + self.held + 2 <= self.limit && self.bytes_available >= 142
    }
}

pub struct Completion {
    pub id: String,
    pub result: Result<(), Error>,
}
/// Reservations persist until explicit offline reconciliation; no automatic compaction.
pub struct FileJournal {
    sender: Option<SyncSender<String>>,
    output: Receiver<Completion>,
    known: KnownIds,
    max_ids: usize,
    journal_bytes: u64,
    cancel_slots: HashSet<String>,
    cancel_bytes: u64,
    outstanding: usize,
    failed: bool,
    worker: Option<JoinHandle<()>>,
}
#[derive(Default)]
struct KnownIds(BTreeSet<[u8; 32]>);
impl KnownIds {
    fn contains(&self, id: &str) -> bool {
        self.0
            .contains(&<[u8; 32]>::from(Sha256::digest(id.as_bytes())))
    }
    fn insert(&mut self, id: &str) -> bool {
        self.0.insert(Sha256::digest(id.as_bytes()).into())
    }
    fn len(&self) -> usize {
        self.0.len()
    }
}

// Read at most one record into a fixed-size buffer, including optional CR.
fn read_records(file: &mut File, max_ids: usize, max_file: u64) -> io::Result<(KnownIds, u64)> {
    let mut reader = BufReader::new(file);
    let mut known = KnownIds::default();
    let mut record = Vec::with_capacity(130);
    let mut bytes = 0u64;
    loop {
        record.clear();
        let count = (&mut reader).take(130).read_until(b'\n', &mut record)?;
        if count == 0 {
            break;
        }
        bytes += count as u64;
        if bytes > max_file {
            return Err(io::Error::other("invalid journal file"));
        }
        let line = record
            .strip_suffix(b"\n")
            .ok_or_else(|| io::Error::other("incomplete journal record"))?;
        let id = std::str::from_utf8(line.strip_suffix(b"\r").unwrap_or(line))
            .map_err(|_| io::Error::other("invalid journal record"))?;
        if !valid_id(id) || known.len() >= max_ids || !known.insert(id) {
            return Err(io::Error::other("invalid journal record"));
        }
    }
    Ok((known, bytes))
}
fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.:".contains(&b))
}
fn effect_suffix<'a>(id: &'a str, prefix: &str) -> Option<&'a str> {
    let suffix = id.strip_prefix(prefix)?;
    (suffix.len() == 64
        && suffix
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
    .then_some(suffix)
}
impl FileJournal {
    /// The parent directory must already exist and be private (mode 0700 or
    /// stricter). The journal is created mode 0600 and locked for its lifetime.
    pub fn open(path: &Path) -> io::Result<Self> {
        Self::open_with_capacity(path, MAX_IDS)
    }
    /// Open a journal with a bounded lifetime capacity of 4096 to 1048576 IDs.
    pub fn open_with_capacity(path: &Path, max_ids: usize) -> io::Result<Self> {
        if !(MAX_IDS..=MAX_CAPACITY).contains(&max_ids) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid journal capacity",
            ));
        }
        let max_file = (max_ids as u64) * 129;
        let parent = path
            .parent()
            .ok_or_else(|| io::Error::other("journal directory"))?;
        let dir = fs::symlink_metadata(parent)?;
        if !dir.is_dir() || dir.mode() & 0o077 != 0 {
            return Err(io::Error::other("journal directory is not private"));
        }
        if path.file_name().is_none() {
            return Err(io::Error::other("journal filename"));
        }
        let existed = path.exists();
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)?;
        let meta = file.metadata()?;
        if !meta.is_file()
            || meta.mode() & 0o077 != 0
            || meta.uid() != dir.uid()
            || meta.nlink() != 1
            || meta.len() > max_file
        {
            return Err(io::Error::other("invalid journal file"));
        }
        file.try_lock()
            .map_err(|_| io::Error::other("journal locked"))?;
        if !existed {
            File::open(parent)?.sync_all()?;
        }
        let (known, journal_bytes) = read_records(&mut file, max_ids, max_file)?;
        file.seek(SeekFrom::End(0))?;
        let (sender, receiver) = mpsc::sync_channel::<String>(QUEUE);
        let (tx, output) = mpsc::sync_channel::<Completion>(QUEUE);
        let worker = thread::Builder::new()
            .name("ksip-push-journal".into())
            .spawn(move || {
                let mut failed = false;
                while let Ok(id) = receiver.recv() {
                    let result = if failed {
                        Err(Error::Unavailable)
                    } else {
                        if file
                            .write_all(id.as_bytes())
                            .and_then(|_| file.write_all(b"\n"))
                            .and_then(|_| file.sync_data())
                            .is_err()
                        {
                            failed = true;
                            Err(Error::Unavailable)
                        } else {
                            Ok(())
                        }
                    };
                    if tx.try_send(Completion { id, result }).is_err() {
                        return;
                    }
                }
            })?;
        Ok(Self {
            sender: Some(sender),
            output,
            known,
            max_ids,
            journal_bytes,
            cancel_slots: HashSet::new(),
            cancel_bytes: 0,
            outstanding: 0,
            failed: false,
            worker: Some(worker),
        })
    }
    pub fn usage(&self) -> Usage {
        Usage {
            records: self.known.len(),
            held: self.cancel_slots.len(),
            limit: self.max_ids,
            bytes_available: self.max_ids as u64 * 129 - self.journal_bytes - self.cancel_bytes,
            failed: self.failed,
        }
    }
    /// Nonblocking. Full/disconnected admission never submits a disk write.
    pub fn reserve(&mut self, id: &str) -> Result<(), Error> {
        if self.failed {
            return Err(Error::Unavailable);
        }
        if !valid_id(id) {
            return Err(Error::Invalid);
        }
        if self.known.contains(id) {
            return Err(Error::Duplicate);
        }
        let wake_cancel = effect_suffix(id, "wake:").map(|suffix| format!("cancel:{suffix}"));
        if wake_cancel
            .as_ref()
            .is_some_and(|cancel| self.known.contains(cancel))
        {
            return Err(Error::Duplicate);
        }
        let consumes_slot = self.cancel_slots.contains(id);
        let added_slots = usize::from(wake_cancel.is_some()) + 1 - usize::from(consumes_slot);
        let consumed_bytes = if consumes_slot {
            id.len() as u64 + 1
        } else {
            0
        };
        let new_cancel_bytes = wake_cancel
            .as_ref()
            .map_or(0, |cancel| cancel.len() as u64 + 1);
        if self.known.len() + self.cancel_slots.len() + added_slots > self.max_ids
            || self.journal_bytes + self.cancel_bytes + id.len() as u64 + 1 + new_cancel_bytes
                - consumed_bytes
                > (self.max_ids as u64) * 129
            || self.outstanding >= QUEUE
        {
            return Err(Error::Full);
        }
        match self
            .sender
            .as_ref()
            .ok_or(Error::Unavailable)?
            .try_send(id.to_owned())
        {
            Ok(()) => {
                self.known.insert(id);
                self.journal_bytes += id.len() as u64 + 1;
                if consumes_slot {
                    self.cancel_slots.remove(id);
                    self.cancel_bytes -= consumed_bytes;
                }
                if let Some(cancel) = wake_cancel {
                    self.cancel_bytes += new_cancel_bytes;
                    self.cancel_slots.insert(cancel);
                }
                self.outstanding += 1;
                Ok(())
            }
            Err(TrySendError::Full(_)) => Err(Error::Full),
            Err(TrySendError::Disconnected(_)) => Err(Error::Unavailable),
        }
    }
    /// Release only a live wake's transient cancel capacity after a definitive no-send.
    pub(super) fn release_cancel_slot(&mut self, wake_id: &str) {
        if let Some(suffix) = effect_suffix(wake_id, "wake:") {
            let cancel = format!("cancel:{suffix}");
            if self.cancel_slots.remove(&cancel) {
                self.cancel_bytes -= cancel.len() as u64 + 1;
            }
        }
    }
    pub fn try_recv(&mut self) -> Option<Completion> {
        let result = self.output.try_recv().ok()?;
        self.outstanding = self.outstanding.saturating_sub(1);
        if result.result.is_err() {
            self.failed = true;
        }
        Some(result)
    }
}
impl Drop for FileJournal {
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
        os::unix::fs::{PermissionsExt, symlink},
        path::PathBuf,
        sync::atomic::{AtomicU64, Ordering},
        time::{Duration, Instant},
    };
    static NEXT: AtomicU64 = AtomicU64::new(1);
    fn directory() -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "ksip-journal-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        path
    }
    fn recv(j: &mut FileJournal) -> Completion {
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            if let Some(c) = j.try_recv() {
                return c;
            }
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(2));
        }
    }
    #[test]
    fn synchronized_claim_survives_restart_and_lock_prevents_second_owner() {
        let dir = directory();
        let path = dir.join("effects");
        let mut j = FileJournal::open(&path).unwrap();
        assert!(FileJournal::open(&path).is_err());
        j.reserve("effect-1").unwrap();
        assert_eq!(j.reserve("effect-1"), Err(Error::Duplicate));
        assert_eq!(recv(&mut j).result, Ok(()));
        drop(j);
        let mut reopened = FileJournal::open(&path).unwrap();
        assert_eq!(reopened.reserve("effect-1"), Err(Error::Duplicate));
        reopened.reserve("effect-2").unwrap();
        assert_eq!(recv(&mut reopened).result, Ok(()));
        drop(reopened);
        assert_eq!(fs::read_to_string(&path).unwrap(), "effect-1\neffect-2\n");
        fs::remove_dir_all(dir).unwrap();
    }
    fn seed(path: &Path, count: usize) {
        let content: String = (0..count).map(|i| format!("seed-{i}\n")).collect();
        fs::write(path, content).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    fn effect(kind: &str, digit: char) -> String {
        format!("{kind}:{}", digit.to_string().repeat(64))
    }
    #[test]
    fn cancel_capacity_is_reserved_across_interleaved_admissions() {
        let dir = directory();
        let path = dir.join("effects");
        seed(&path, MAX_IDS - 3);
        let mut j = FileJournal::open(&path).unwrap();
        let wake = effect("wake", 'a');
        let cancel = effect("cancel", 'a');
        j.reserve(&wake).unwrap();
        assert_eq!(j.reserve(&wake), Err(Error::Duplicate));
        assert_eq!(recv(&mut j).result, Ok(()));
        assert_eq!(j.reserve(&effect("wake", 'b')), Err(Error::Full));
        j.reserve("registration").unwrap();
        assert_eq!(recv(&mut j).result, Ok(()));
        assert_eq!(j.reserve("unrelated"), Err(Error::Full));
        assert_eq!(j.reserve(&effect("cancel", 'b')), Err(Error::Full));
        j.reserve(&cancel).unwrap();
        assert_eq!(j.reserve(&cancel), Err(Error::Duplicate));
        assert_eq!(recv(&mut j).result, Ok(()));
        drop(j);
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn single_free_slot_rejects_wake_without_mutation() {
        let dir = directory();
        let path = dir.join("effects");
        seed(&path, MAX_IDS - 1);
        let mut j = FileJournal::open(&path).unwrap();
        let wake = effect("wake", 'a');
        assert_eq!(j.reserve(&wake), Err(Error::Full));
        assert!(!j.known.contains(&wake));
        assert!(j.cancel_slots.is_empty());
        j.reserve("registration").unwrap();
        assert_eq!(recv(&mut j).result, Ok(()));
        drop(j);
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn full_queue_does_not_change_reservations() {
        let dir = directory();
        let path = dir.join("effects");
        let mut j = FileJournal::open(&path).unwrap();
        let wake = effect("wake", 'a');
        let cancel = effect("cancel", 'a');
        j.reserve(&wake).unwrap();
        assert_eq!(recv(&mut j).result, Ok(()));
        j.outstanding = QUEUE;
        assert_eq!(j.reserve(&cancel), Err(Error::Full));
        assert!(!j.known.contains(&cancel));
        assert!(j.cancel_slots.contains(&cancel));
        assert_eq!(j.reserve(&effect("wake", 'b')), Err(Error::Full));
        assert_eq!(j.cancel_slots.len(), 1);
        j.outstanding = 0;
        j.reserve(&cancel).unwrap();
        assert_eq!(recv(&mut j).result, Ok(()));
        drop(j);
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn restart_does_not_hold_capacity_for_historical_wake() {
        let dir = directory();
        let path = dir.join("effects");
        seed(&path, MAX_IDS - 2);
        let wake = effect("wake", 'a');
        let mut j = FileJournal::open(&path).unwrap();
        j.reserve(&wake).unwrap();
        assert_eq!(recv(&mut j).result, Ok(()));
        drop(j);
        let mut j = FileJournal::open(&path).unwrap();
        assert_eq!(j.reserve(&wake), Err(Error::Duplicate));
        j.reserve("registration").unwrap();
        assert_eq!(recv(&mut j).result, Ok(()));
        drop(j);
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn preexisting_cancel_blocks_wake_and_release_preserves_record() {
        let dir = directory();
        let path = dir.join("effects");
        seed(&path, MAX_IDS - 3);
        let wake = effect("wake", 'a');
        let cancel = effect("cancel", 'a');
        let mut j = FileJournal::open(&path).unwrap();
        j.reserve(&cancel).unwrap();
        assert_eq!(recv(&mut j).result, Ok(()));
        assert_eq!(j.reserve(&wake), Err(Error::Duplicate));
        let wake_b = effect("wake", 'b');
        j.reserve(&wake_b).unwrap();
        assert_eq!(recv(&mut j).result, Ok(()));
        assert_eq!(j.reserve("registration"), Err(Error::Full));
        j.release_cancel_slot(&wake_b);
        j.release_cancel_slot(&wake_b);
        assert_eq!(j.reserve(&wake_b), Err(Error::Duplicate));
        j.reserve("registration").unwrap();
        assert_eq!(recv(&mut j).result, Ok(()));
        drop(j);
        let content = fs::read_to_string(&path).unwrap();
        assert!(content.lines().any(|id| id == wake_b));
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn streaming_parser_accepts_crlf_and_rejects_invalid_records() {
        let dir = directory();
        let path = dir.join("effects");
        fs::write(&path, b"first\r\nsecond\n").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let mut journal = FileJournal::open_with_capacity(&path, MAX_IDS + 1).unwrap();
        assert_eq!(
            journal.usage(),
            Usage {
                records: 2,
                held: 0,
                limit: MAX_IDS + 1,
                bytes_available: (MAX_IDS as u64 + 1) * 129 - 14,
                failed: false,
            }
        );
        assert_eq!(journal.reserve("first"), Err(Error::Duplicate));
        drop(journal);
        for invalid in [
            b"first\r\nfirst\n".as_slice(),
            b"incomplete\r",
            b"bad\rvalue\n",
            b"\n",
            b"\xff\n",
        ] {
            fs::write(&path, invalid).unwrap();
            assert!(FileJournal::open(&path).is_err());
        }
        fs::write(&path, vec![b'x'; 1024 * 1024]).unwrap();
        assert!(FileJournal::open(&path).is_err());
        assert!(FileJournal::open_with_capacity(&path, MAX_IDS - 1).is_err());
        assert!(FileJournal::open_with_capacity(&path, MAX_CAPACITY + 1).is_err());
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn crlf_bytes_are_counted_when_admitting_new_records() {
        let dir = directory();
        let path = dir.join("effects");
        let mut content = String::new();
        for i in 0..4064 {
            content.push_str(&format!("{i:0128}\r\n"));
        }
        fs::write(&path, content).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let mut journal = FileJournal::open(&path).unwrap();
        assert_eq!(journal.reserve(&"x".repeat(64)), Err(Error::Full));
        journal.reserve("short").unwrap();
        assert_eq!(recv(&mut journal).result, Ok(()));
        drop(journal);
        assert!(FileJournal::open(&path).is_ok());
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn crlf_byte_limit_protects_the_cancel_even_with_unused_record_slots() {
        let dir = directory();
        let path = dir.join("effects");
        // 4094 maximum-width IDs, with 116 extra CR bytes: 142 bytes free.
        let mut content = String::new();
        for i in 0..4094 {
            content.push_str(&format!("{i:0128}"));
            if i < 116 {
                content.push('\r');
            }
            content.push('\n');
        }
        fs::write(&path, &content).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let mut j = FileJournal::open(&path).unwrap();
        assert_eq!(j.usage().bytes_available, 142);
        assert!(j.usage().has_wake_space());
        j.reserve(&effect("wake", 'a')).unwrap();
        assert_eq!(j.usage().bytes_available, 0);
        assert_eq!(j.usage().held, 1);
        j.reserve(&effect("cancel", 'a')).unwrap();
        assert_eq!(j.usage().held, 0);
        assert_eq!(recv(&mut j).result, Ok(()));
        assert_eq!(recv(&mut j).result, Ok(()));
        drop(j);
        assert_eq!(FileJournal::open(&path).unwrap().usage().bytes_available, 0);

        content.insert(content.len() - 1, '\r');
        fs::write(&path, content).unwrap();
        let mut j = FileJournal::open(&path).unwrap();
        assert!(!j.usage().has_wake_space());
        assert_eq!(j.reserve(&effect("wake", 'a')), Err(Error::Full));
        assert_eq!(j.usage().records, 4094);
        drop(j);
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn corrupt_or_unprotected_files_fail_closed() {
        let dir = directory();
        let path = dir.join("effects");
        fs::write(&path, b"partial").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(FileJournal::open(&path).is_err());
        fs::write(&path, b"duplicate\nduplicate\n").unwrap();
        assert!(FileJournal::open(&path).is_err());
        fs::remove_file(&path).unwrap();
        symlink("missing", &path).unwrap();
        assert!(FileJournal::open(&path).is_err());
        fs::remove_file(&path).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(FileJournal::open(&path).is_err());
        fs::remove_dir_all(dir).unwrap();
    }
}
