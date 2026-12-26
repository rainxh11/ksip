//! Single-writer durable reservation journal. Records contain effect IDs only.
//! Every accepted record is synchronized before its completion is published.
use std::{
    collections::HashSet,
    fs::{self, File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
    sync::mpsc::{self, Receiver, SyncSender, TrySendError},
    thread::{self, JoinHandle},
};
const MAX_IDS: usize = 4096;
const MAX_FILE: u64 = (MAX_IDS as u64) * 129;
const QUEUE: usize = 16;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Invalid,
    Duplicate,
    Full,
    Unavailable,
}
pub struct Completion {
    pub id: String,
    pub result: Result<(), Error>,
}
/// Reservations persist until explicit offline reconciliation; no automatic compaction.
pub struct FileJournal {
    sender: Option<SyncSender<String>>,
    output: Receiver<Completion>,
    known: HashSet<String>,
    outstanding: usize,
    failed: bool,
    worker: Option<JoinHandle<()>>,
}
fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.:".contains(&b))
}
impl FileJournal {
    /// The parent directory must already exist and be private (mode 0700 or
    /// stricter). The journal is created mode 0600 and locked for its lifetime.
    pub fn open(path: &Path) -> io::Result<Self> {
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
            || meta.len() > MAX_FILE
        {
            return Err(io::Error::other("invalid journal file"));
        }
        file.try_lock()
            .map_err(|_| io::Error::other("journal locked"))?;
        if !existed {
            File::open(parent)?.sync_all()?;
        }
        let mut content = String::new();
        file.read_to_string(&mut content)?;
        if !content.is_empty() && !content.ends_with('\n') {
            return Err(io::Error::other("incomplete journal"));
        }
        let mut known = HashSet::new();
        for id in content.lines() {
            if !valid_id(id) || !known.insert(id.to_owned()) || known.len() > MAX_IDS {
                return Err(io::Error::other("invalid journal record"));
            }
        }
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
            outstanding: 0,
            failed: false,
            worker: Some(worker),
        })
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
        if self.known.len() >= MAX_IDS || self.outstanding >= QUEUE {
            return Err(Error::Full);
        }
        match self
            .sender
            .as_ref()
            .ok_or(Error::Unavailable)?
            .try_send(id.to_owned())
        {
            Ok(()) => {
                self.known.insert(id.to_owned());
                self.outstanding += 1;
                Ok(())
            }
            Err(TrySendError::Full(_)) => Err(Error::Full),
            Err(TrySendError::Disconnected(_)) => Err(Error::Unavailable),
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
