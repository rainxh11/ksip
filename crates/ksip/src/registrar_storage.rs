//! Bounded authenticated registrar snapshot I/O on a dedicated worker.
//! A valid MAC does not detect rollback to an older valid snapshot. The owner
//! must enforce an independently trusted generation fence before recovery.
//! The owner publishes candidate state and responds to REGISTER only after a
//! matching Stored completion, and must fail closed on any uncertain outcome.
use ring::hmac;
use std::{
    ffi::CStr,
    fs::{File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, SyncSender, TryRecvError, TrySendError},
    },
    thread,
    time::Instant,
};
use zeroize::Zeroizing;

const MAX_BYTES: usize = 4 * 1024 * 1024;
const MAGIC: &[u8; 8] = b"KSIPST01";
const SNAPSHOT: &CStr = c"registrar.snapshot";
const STAGING: &CStr = c"registrar.snapshot.next";
const LOCK: &CStr = c"registrar.snapshot.lock";
const OVERHEAD: usize = 8 + 8 + 4 + 32;
fn snapshot_generation(bytes: &[u8]) -> Option<u64> {
    if bytes.len() < 16 || &bytes[..8] != b"KSIPREG1" {
        return None;
    }
    Some(u64::from_be_bytes(bytes[8..16].try_into().ok()?))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    Invalid,
    Unavailable,
    Busy,
    Stale,
    Unknown,
}
/// The payload is host-only and deliberately has no Debug implementation.
pub struct Snapshot {
    pub generation: u64,
    pub bytes: Zeroizing<Vec<u8>>,
}
pub enum Completion {
    Ready(Result<Option<Snapshot>, Failure>),
    Stored {
        operation: u64,
        generation: u64,
        result: Result<(), Failure>,
    },
}
struct Job {
    operation: u64,
    generation: u64,
    bytes: Zeroizing<Vec<u8>>,
    deadline: Instant,
}
/// One bounded in-flight write; caller must poll completions on its owner loop.
pub struct Worker {
    input: Option<SyncSender<Job>>,
    output: Receiver<Completion>,
    pending: AtomicBool,
    ready: AtomicBool,
}

fn secure_directory(path: &Path) -> io::Result<File> {
    let directory = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    let metadata = directory.metadata()?;
    // SAFETY: geteuid takes no arguments and has no side effects.
    let uid = unsafe { libc::geteuid() };
    if !metadata.is_dir() || metadata.uid() != uid || metadata.mode() & 0o077 != 0 {
        return Err(io::Error::from(io::ErrorKind::PermissionDenied));
    }
    Ok(directory)
}
fn secure_file(directory: &File, name: &CStr, create: bool) -> io::Result<File> {
    let flags = libc::O_RDWR
        | libc::O_NOFOLLOW
        | libc::O_NONBLOCK
        | libc::O_CLOEXEC
        | if create { libc::O_CREAT } else { 0 };
    // SAFETY: directory is live and name is a static NUL-terminated basename.
    let fd = unsafe { libc::openat(directory.as_raw_fd(), name.as_ptr(), flags, 0o600) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fd was just returned by openat and has no other owner.
    let file = unsafe { File::from_raw_fd(fd) };
    let metadata = file.metadata()?;
    // SAFETY: geteuid takes no arguments and has no side effects.
    let uid = unsafe { libc::geteuid() };
    if !metadata.is_file()
        || metadata.uid() != uid
        || metadata.mode() & 0o077 != 0
        || metadata.nlink() != 1
    {
        return Err(io::Error::from(io::ErrorKind::PermissionDenied));
    }
    Ok(file)
}
fn lock(directory: &File) -> io::Result<File> {
    let lock = secure_file(directory, LOCK, true)?;
    // SAFETY: lock is a live owned descriptor and flock does not retain pointers.
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(lock)
}
fn load(directory: &File, key: &hmac::Key) -> Result<Option<Snapshot>, Failure> {
    let file = match secure_file(directory, SNAPSHOT, false) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(Failure::Unavailable),
    };
    let mut bytes = Zeroizing::new(Vec::new());
    file.take((MAX_BYTES + OVERHEAD + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| Failure::Unavailable)?;
    if bytes.len() < OVERHEAD || bytes.len() > MAX_BYTES + OVERHEAD || &bytes[..8] != MAGIC {
        return Err(Failure::Invalid);
    }
    let generation = u64::from_be_bytes(bytes[8..16].try_into().map_err(|_| Failure::Invalid)?);
    let size = u32::from_be_bytes(bytes[16..20].try_into().map_err(|_| Failure::Invalid)?) as usize;
    if generation == 0 || size == 0 || size > MAX_BYTES || bytes.len() != size + OVERHEAD {
        return Err(Failure::Invalid);
    }
    let end = 20 + size;
    hmac::verify(key, &bytes[..end], &bytes[end..]).map_err(|_| Failure::Invalid)?;
    if snapshot_generation(&bytes[20..end]) != Some(generation) {
        return Err(Failure::Invalid);
    }
    Ok(Some(Snapshot {
        generation,
        bytes: Zeroizing::new(bytes[20..end].to_vec()),
    }))
}
fn store(
    dir: &File,
    key: &hmac::Key,
    generation: u64,
    body: &[u8],
    deadline: Instant,
) -> Result<(), Failure> {
    if Instant::now() >= deadline {
        return Err(Failure::Stale);
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(body.len() + OVERHEAD));
    bytes.extend_from_slice(MAGIC);
    bytes.extend_from_slice(&generation.to_be_bytes());
    bytes.extend_from_slice(&(body.len() as u32).to_be_bytes());
    bytes.extend_from_slice(body);
    let tag = hmac::sign(key, &bytes);
    bytes.extend_from_slice(tag.as_ref());
    let mut file = secure_file(dir, STAGING, true).map_err(|_| Failure::Unavailable)?;
    file.set_len(0)
        .and_then(|_| file.seek(SeekFrom::Start(0)).map(|_| ()))
        .and_then(|_| file.write_all(&bytes))
        .and_then(|_| file.sync_all())
        .map_err(|_| Failure::Unavailable)?;
    if Instant::now() >= deadline {
        return Err(Failure::Stale);
    }
    // Once rename is attempted, any failure is an unknown durable outcome.
    // SAFETY: names are static NUL-terminated basenames under the held descriptor.
    if unsafe {
        libc::renameat(
            dir.as_raw_fd(),
            STAGING.as_ptr(),
            dir.as_raw_fd(),
            SNAPSHOT.as_ptr(),
        )
    } != 0
    {
        return Err(Failure::Unknown);
    }
    dir.sync_all().map_err(|_| Failure::Unknown)?;
    Ok(())
}
impl Worker {
    /// No filesystem access occurs on the caller. A private owned directory is
    /// required; Ready reports missing, authenticated state or a sanitized error.
    pub fn start(directory: PathBuf, key: Zeroizing<Vec<u8>>) -> Result<Self, Failure> {
        if !directory.is_absolute() || key.len() < 32 || key.len() > 4096 {
            return Err(Failure::Invalid);
        }
        let (input, receiver) = mpsc::sync_channel::<Job>(1);
        let (sender, output) = mpsc::sync_channel(2);
        thread::Builder::new()
            .name("ksip-registrar-storage".into())
            .spawn(move || {
                let hmac_key = hmac::Key::new(hmac::HMAC_SHA256, &key);
                drop(key);
                let result = (|| {
                    let dir = secure_directory(&directory).map_err(|_| Failure::Unavailable)?;
                    let lock = lock(&dir).map_err(|_| Failure::Unavailable)?;
                    let snapshot = load(&dir, &hmac_key)?;
                    Ok((dir, lock, snapshot))
                })();
                let (dir, _lock, snapshot) = match result {
                    Ok(v) => v,
                    Err(e) => {
                        let _ = sender.send(Completion::Ready(Err(e)));
                        return;
                    }
                };
                let mut generation = snapshot.as_ref().map_or(0, |s| s.generation);
                if sender.send(Completion::Ready(Ok(snapshot))).is_err() {
                    return;
                }
                for job in receiver {
                    let result = if job.generation <= generation {
                        Err(Failure::Stale)
                    } else {
                        store(&dir, &hmac_key, job.generation, &job.bytes, job.deadline)
                    };
                    if result.is_ok() {
                        generation = job.generation;
                    }
                    let stop = matches!(result, Err(Failure::Unknown | Failure::Unavailable));
                    if sender
                        .send(Completion::Stored {
                            operation: job.operation,
                            generation: job.generation,
                            result,
                        })
                        .is_err()
                        || stop
                    {
                        return;
                    }
                }
            })
            .map_err(|_| Failure::Unavailable)?;
        Ok(Self {
            input: Some(input),
            output,
            pending: AtomicBool::new(false),
            ready: AtomicBool::new(false),
        })
    }
    /// Nonblocking. Never issue a second mutation until its predecessor is acknowledged.
    pub fn submit(
        &self,
        operation: u64,
        generation: u64,
        bytes: Zeroizing<Vec<u8>>,
        deadline: Instant,
    ) -> Result<(), Failure> {
        if operation == 0
            || generation == 0
            || bytes.len() > MAX_BYTES
            || snapshot_generation(&bytes) != Some(generation)
            || Instant::now() >= deadline
        {
            return Err(Failure::Invalid);
        }
        if !self.ready.load(Ordering::Acquire) || self.pending.swap(true, Ordering::AcqRel) {
            return Err(Failure::Busy);
        }
        let job = Job {
            operation,
            generation,
            bytes,
            deadline,
        };
        match self
            .input
            .as_ref()
            .ok_or(Failure::Unavailable)?
            .try_send(job)
        {
            Ok(()) => Ok(()),
            Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => {
                self.pending.store(false, Ordering::Release);
                Err(Failure::Unavailable)
            }
        }
    }
    pub fn try_recv(&self) -> Result<Option<Completion>, Failure> {
        let result = match self.output.try_recv() {
            Ok(result) => result,
            Err(TryRecvError::Empty) => return Ok(None),
            Err(TryRecvError::Disconnected) => return Err(Failure::Unavailable),
        };
        match &result {
            Completion::Ready(Ok(_)) => self.ready.store(true, Ordering::Release),
            Completion::Ready(Err(_)) => {}
            Completion::Stored { result, .. } => {
                self.pending.store(false, Ordering::Release);
                if matches!(result, Err(Failure::Unknown | Failure::Unavailable)) {
                    self.ready.store(false, Ordering::Release);
                }
            }
        }
        Ok(Some(result))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        os::unix::fs::{PermissionsExt, symlink},
        sync::atomic::{AtomicU64, Ordering},
        time::Duration,
    };
    static NEXT: AtomicU64 = AtomicU64::new(0);
    struct Temp(PathBuf);
    impl Temp {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "ksip-regstore-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&path).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
            Self(path)
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    fn key() -> Zeroizing<Vec<u8>> {
        Zeroizing::new(vec![42; 32])
    }
    fn bytes(generation: u64) -> Zeroizing<Vec<u8>> {
        let mut value = b"KSIPREG1".to_vec();
        value.extend_from_slice(&generation.to_be_bytes());
        value.extend_from_slice(b"synthetic");
        Zeroizing::new(value)
    }
    fn completion(worker: &Worker) -> Completion {
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            if let Some(value) = worker.try_recv().unwrap() {
                return value;
            }
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(2));
        }
    }
    fn open(directory: &Path) -> Worker {
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            let worker = Worker::start(directory.to_owned(), key()).unwrap();
            match completion(&worker) {
                Completion::Ready(Ok(_)) => return worker,
                Completion::Ready(Err(Failure::Unavailable)) if Instant::now() < deadline => {
                    drop(worker);
                    thread::sleep(Duration::from_millis(3));
                }
                _ => panic!("startup failed"),
            }
        }
    }
    #[test]
    fn asynchronous_atomic_snapshot_reopens_and_authenticates() {
        let dir = Temp::new();
        let worker = Worker::start(dir.0.clone(), key()).unwrap();
        assert!(matches!(completion(&worker), Completion::Ready(Ok(None))));
        worker
            .submit(1, 5, bytes(5), Instant::now() + Duration::from_secs(2))
            .unwrap();
        assert!(matches!(
            completion(&worker),
            Completion::Stored {
                operation: 1,
                generation: 5,
                result: Ok(())
            }
        ));
        assert!(matches!(
            worker.submit(2, 6, bytes(5), Instant::now() + Duration::from_secs(2)),
            Err(Failure::Invalid)
        ));
        worker
            .submit(2, 5, bytes(5), Instant::now() + Duration::from_secs(2))
            .unwrap();
        assert!(matches!(
            completion(&worker),
            Completion::Stored {
                result: Err(Failure::Stale),
                ..
            }
        ));
        let raw = fs::read(dir.0.join("registrar.snapshot")).unwrap();
        let directory = secure_directory(&dir.0).unwrap();
        let loaded = load(&directory, &hmac::Key::new(hmac::HMAC_SHA256, &key()))
            .unwrap()
            .unwrap();
        assert_eq!(loaded.generation, 5);
        assert_eq!(&*loaded.bytes, &*bytes(5));
        assert_ne!(raw, *bytes(5));
        drop(worker);
        let worker = open(&dir.0);
        worker
            .submit(3, 6, bytes(6), Instant::now() + Duration::from_secs(2))
            .unwrap();
        assert!(matches!(
            completion(&worker),
            Completion::Stored {
                generation: 6,
                result: Ok(()),
                ..
            }
        ));
        drop(worker);
    }
    #[test]
    fn wrong_key_tampering_and_untrusted_file_rejected() {
        let dir = Temp::new();
        let worker = Worker::start(dir.0.clone(), key()).unwrap();
        assert!(matches!(completion(&worker), Completion::Ready(Ok(None))));
        worker
            .submit(1, 1, bytes(1), Instant::now() + Duration::from_secs(2))
            .unwrap();
        assert!(matches!(
            completion(&worker),
            Completion::Stored { result: Ok(()), .. }
        ));
        let directory = secure_directory(&dir.0).unwrap();
        assert!(matches!(
            load(&directory, &hmac::Key::new(hmac::HMAC_SHA256, &[7; 32])),
            Err(Failure::Invalid)
        ));
        let path = dir.0.join("registrar.snapshot");
        let mut data = fs::read(&path).unwrap();
        data[22] ^= 1;
        fs::write(&path, data).unwrap();
        assert!(matches!(
            load(&directory, &hmac::Key::new(hmac::HMAC_SHA256, &key())),
            Err(Failure::Invalid)
        ));
        fs::remove_file(&path).unwrap();
        symlink("missing", &path).unwrap();
        assert!(matches!(
            load(&directory, &hmac::Key::new(hmac::HMAC_SHA256, &key())),
            Err(Failure::Unavailable)
        ));
        drop(worker);
    }
    #[test]
    fn exclusive_writer_and_bounded_submission() {
        let dir = Temp::new();
        let worker = Worker::start(dir.0.clone(), key()).unwrap();
        assert!(matches!(completion(&worker), Completion::Ready(Ok(None))));
        let competitor = Worker::start(dir.0.clone(), key()).unwrap();
        assert!(matches!(
            completion(&competitor),
            Completion::Ready(Err(Failure::Unavailable))
        ));
        worker
            .submit(1, 1, bytes(1), Instant::now() + Duration::from_secs(2))
            .unwrap();
        assert!(matches!(
            worker.submit(2, 2, bytes(2), Instant::now() + Duration::from_secs(2)),
            Err(Failure::Busy)
        ));
        assert!(matches!(
            completion(&worker),
            Completion::Stored { result: Ok(()), .. }
        ));
        assert!(matches!(
            worker.submit(3, 3, bytes(3), Instant::now()),
            Err(Failure::Invalid)
        ));
    }
}
