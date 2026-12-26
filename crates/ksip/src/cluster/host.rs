//! Single-host, supervisor-fenced cluster snapshot bridge. No SIP routing.
//! Same-UID peers are trusted; the supervisor must fence epochs and PIDs.
use super::reconcile::{Checkpoint, Coordinator, Failure, Storage, Worker};
use super::{Cluster, Error as ClusterError, Limits, Owner, RemoteContact, Scope};
use std::{
    ffi::CStr,
    fs::{File, OpenOptions},
    io::{self, Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{
            fs::{MetadataExt, OpenOptionsExt},
            net::{UnixListener, UnixStream},
        },
    },
    path::{Component, Path},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, SyncSender, TryRecvError, TrySendError},
    },
    thread,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

const MAX_FRAME: usize = 4 * 1024 * 1024;
const IDLE_TIMEOUT: Duration = Duration::from_secs(3);
const LOCK: &CStr = c"cluster.lock";
const STAGE: &CStr = c"cluster.snapshot.next";
const SNAPSHOT: &CStr = c"cluster.snapshot";

/// A fixed identity supplied by a trusted, externally fenced supervisor.
#[derive(Clone, Copy)]
pub struct Peer {
    pub owner: Owner,
    pub uid: u32,
    pub pid: u32,
}

/// Open once; all persistent files and the local socket are relative to this
/// pinned private directory. The same UID and its supervisor are trusted.
pub struct PrivateDir(File);
impl PrivateDir {
    pub fn open(path: &Path) -> io::Result<Self> {
        if !path.is_absolute()
            || path
                .components()
                .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)?;
        let meta = file.metadata()?;
        // SAFETY: geteuid has no arguments and does not access caller memory.
        let uid = unsafe { libc::geteuid() };
        if !meta.is_dir() || meta.uid() != uid || meta.mode() & 0o077 != 0 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(Self(file))
    }
    fn socket_path(&self, delivery: bool) -> String {
        let name = if delivery {
            "delivery.sock"
        } else {
            "cluster.sock"
        };
        format!("/proc/self/fd/{}/{name}", self.0.as_raw_fd())
    }
    fn open_file(&self, name: &CStr, flags: i32) -> io::Result<File> {
        // SAFETY: fd is a live owned directory descriptor and name is a static NUL-terminated basename.
        let fd = unsafe {
            libc::openat(
                self.0.as_raw_fd(),
                name.as_ptr(),
                flags | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK,
                0o600,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: openat returned a fresh owned descriptor.
        let file = unsafe { File::from_raw_fd(fd) };
        let meta = file.metadata()?;
        // SAFETY: geteuid has no arguments and does not access caller memory.
        let uid = unsafe { libc::geteuid() };
        if !meta.is_file() || meta.uid() != uid || meta.mode() & 0o077 != 0 || meta.nlink() != 1 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(file)
    }
}

fn verify_peer(stream: &UnixStream, peer: Peer) -> io::Result<()> {
    if peer.pid == 0 {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut creds = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut size = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: stream is live; creds and size are valid writable storage of the requested size.
    let status = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut creds as *mut libc::ucred).cast(),
            &mut size,
        )
    };
    if status != 0 {
        return Err(io::Error::last_os_error());
    }
    if size as usize != std::mem::size_of::<libc::ucred>()
        || creds.pid <= 0
        || creds.pid as u32 != peer.pid
        || creds.uid != peer.uid
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    stream.set_read_timeout(Some(IDLE_TIMEOUT))?;
    stream.set_write_timeout(Some(IDLE_TIMEOUT))?;
    Ok(())
}

/// Socket whose peer credentials were checked by the guarded constructor.
pub struct VerifiedStream {
    stream: UnixStream,
    peer: Peer,
}
impl VerifiedStream {
    pub(crate) fn into_parts(self) -> (UnixStream, Peer) {
        (self.stream, self.peer)
    }
}

/// The listener never unlinks an existing path; stale sockets require operator cleanup.
pub fn bind(dir: &PrivateDir) -> io::Result<UnixListener> {
    bind_socket(dir, false)
}
/// Separate fixed-name socket for owner-mediated delivery.
pub fn bind_delivery(dir: &PrivateDir) -> io::Result<UnixListener> {
    bind_socket(dir, true)
}
fn bind_socket(dir: &PrivateDir, delivery: bool) -> io::Result<UnixListener> {
    let listener = UnixListener::bind(dir.socket_path(delivery))?;
    listener.set_nonblocking(true)?;
    Ok(listener)
}
/// Verify the OS peer PID and UID before accepting data. Call only for the
/// configured trusted peer; a supervisor must externally fence its epoch.
pub fn accept(listener: &UnixListener, peer: Peer) -> io::Result<VerifiedStream> {
    let (stream, _) = listener.accept()?;
    verify_peer(&stream, peer)?;
    Ok(VerifiedStream { stream, peer })
}
/// Bounded nonblocking connect. Call from startup or a worker, never from the
/// SIP packet loop; an unavailable peer is not retried automatically.
pub fn connect(dir: &PrivateDir, peer: Peer) -> io::Result<VerifiedStream> {
    connect_socket(dir, peer, false)
}
/// Connect to the separate delivery socket using identical peer verification.
pub fn connect_delivery(dir: &PrivateDir, peer: Peer) -> io::Result<VerifiedStream> {
    connect_socket(dir, peer, true)
}
fn connect_socket(dir: &PrivateDir, peer: Peer, delivery: bool) -> io::Result<VerifiedStream> {
    let path = dir.socket_path(delivery);
    let bytes = path.as_bytes();
    // SAFETY: sockaddr_un is a plain C structure for which all-zero is valid.
    let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    if bytes.len() >= address.sun_path.len() || bytes.contains(&0) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    address.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (slot, byte) in address.sun_path.iter_mut().zip(bytes) {
        *slot = *byte as libc::c_char;
    }
    // SAFETY: socket has no pointer arguments and returns a fresh owned fd.
    let fd = unsafe {
        libc::socket(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fd was just returned by socket and has no other owner.
    let stream = unsafe { UnixStream::from_raw_fd(fd) };
    let length =
        (std::mem::offset_of!(libc::sockaddr_un, sun_path) + bytes.len() + 1) as libc::socklen_t;
    // SAFETY: address is initialized and length covers its family and NUL-terminated path.
    let result =
        unsafe { libc::connect(fd, (&address as *const libc::sockaddr_un).cast(), length) };
    if result != 0 {
        let error = io::Error::last_os_error();
        if !matches!(
            error.raw_os_error(),
            Some(libc::EINPROGRESS) | Some(libc::EAGAIN)
        ) {
            return Err(error);
        }
        let mut event = libc::pollfd {
            fd,
            events: libc::POLLOUT,
            revents: 0,
        };
        // SAFETY: event is a valid writable pollfd and the deadline is finite.
        let status = unsafe { libc::poll(&mut event, 1, IDLE_TIMEOUT.as_millis() as i32) };
        if status == 0 {
            return Err(io::ErrorKind::TimedOut.into());
        }
        if status < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut socket_error: i32 = 0;
        let mut error_len = std::mem::size_of::<i32>() as libc::socklen_t;
        // SAFETY: socket_error and error_len are valid writable storage.
        if unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_ERROR,
                (&mut socket_error as *mut i32).cast(),
                &mut error_len,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        if socket_error != 0 {
            return Err(io::Error::from_raw_os_error(socket_error));
        }
    }
    stream.set_nonblocking(false)?;
    verify_peer(&stream, peer)?;
    Ok(VerifiedStream { stream, peer })
}

/// A guarded atomic checkpoint store. Existing staging files fail closed;
/// manual reconciliation is required after an ambiguous or interrupted write.
pub struct DiskStore {
    dir: PrivateDir,
    _lock: File,
    expected: Owner,
    previous: Option<Checkpoint>,
}
impl DiskStore {
    pub fn open(path: &Path, expected: Owner) -> io::Result<Self> {
        let dir = PrivateDir::open(path)?;
        let lock = dir.open_file(LOCK, libc::O_RDWR | libc::O_CREAT)?;
        // SAFETY: lock is a live owned file descriptor; flock retains no pointers.
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(io::Error::last_os_error());
        }
        match dir.open_file(STAGE, libc::O_RDONLY) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Ok(_) => return Err(io::ErrorKind::AlreadyExists.into()),
            Err(error) => return Err(error),
        }
        let mut store = Self {
            dir,
            _lock: lock,
            expected,
            previous: None,
        };
        if let Some(previous) = store.inspect()?
            && previous.owner() == expected
        {
            store.previous = Some(previous);
        }
        Ok(store)
    }
    /// Inspect only: this does not restore remote-flow authority.
    pub fn inspect(&self) -> io::Result<Option<Checkpoint>> {
        let file = match self.dir.open_file(SNAPSHOT, libc::O_RDONLY) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        let mut bytes = Zeroizing::new(Vec::new());
        file.take((MAX_FRAME + 1) as u64).read_to_end(&mut bytes)?;
        let checkpoint = Checkpoint::decode(&bytes).map_err(|_| io::ErrorKind::InvalidData)?;
        if checkpoint.owner().node != self.expected.node
            || checkpoint.owner().epoch > self.expected.epoch
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(Some(checkpoint))
    }
}
impl Storage for DiskStore {
    fn commit(&mut self, checkpoint: &Checkpoint) -> Result<(), Failure> {
        if checkpoint.owner() != self.expected {
            return Err(Failure::Invalid);
        }
        let bytes = checkpoint.encode()?;
        let mut stage = self
            .dir
            .open_file(STAGE, libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL)
            .map_err(|_| Failure::Storage)?;
        stage
            .write_all(&bytes)
            .and_then(|_| stage.sync_all())
            .map_err(|_| Failure::Storage)?;
        // SAFETY: both names are static NUL-terminated basenames under the live directory descriptor.
        if unsafe {
            libc::renameat(
                self.dir.0.as_raw_fd(),
                STAGE.as_ptr(),
                self.dir.0.as_raw_fd(),
                SNAPSHOT.as_ptr(),
            )
        } != 0
        {
            return Err(Failure::Storage);
        }
        self.dir.0.sync_all().map_err(|_| Failure::Storage)
    }
}

/// A single queued frame and bounded socket deadlines. An overflow or read
/// failure permanently invalidates this instance; no automatic reconnect.
pub struct Inbox {
    rx: Receiver<Checkpoint>,
    alive: Arc<AtomicBool>,
    expected: Owner,
}
fn read_bounded(
    stream: &mut UnixStream,
    mut bytes: &mut [u8],
    deadline: Instant,
) -> io::Result<()> {
    while !bytes.is_empty() {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .ok_or(io::ErrorKind::TimedOut)?;
        if remaining.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        stream.set_read_timeout(Some(remaining))?;
        let read = stream.read(bytes)?;
        if read == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        bytes = &mut bytes[read..];
    }
    Ok(())
}
fn write_bounded(stream: &mut UnixStream, mut bytes: &[u8], deadline: Instant) -> io::Result<()> {
    while !bytes.is_empty() {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .ok_or(io::ErrorKind::TimedOut)?;
        if remaining.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        stream.set_write_timeout(Some(remaining))?;
        let written = stream.write(bytes)?;
        if written == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        bytes = &bytes[written..];
    }
    Ok(())
}
impl Inbox {
    pub fn start(verified: VerifiedStream) -> io::Result<Self> {
        let expected = verified.peer.owner;
        let mut stream = verified.stream;
        stream.set_read_timeout(Some(IDLE_TIMEOUT))?;
        let (tx, rx) = mpsc::sync_channel(1);
        let alive = Arc::new(AtomicBool::new(true));
        let flag = Arc::clone(&alive);
        thread::Builder::new()
            .name("ksip-cluster-inbox".into())
            .spawn(move || {
                let mut last_frame: Option<Instant> = None;
                loop {
                    let mut prefix = [0u8; 4];
                    let deadline = Instant::now() + IDLE_TIMEOUT;
                    if read_bounded(&mut stream, &mut prefix, deadline).is_err() {
                        break;
                    }
                    let len = u32::from_be_bytes(prefix) as usize;
                    if len == 0 || len > MAX_FRAME {
                        break;
                    }
                    let mut bytes = Zeroizing::new(vec![0; len]);
                    if read_bounded(&mut stream, &mut bytes, deadline).is_err() {
                        break;
                    }
                    if last_frame.is_some_and(|last| last.elapsed() < Duration::from_millis(200)) {
                        break;
                    }
                    last_frame = Some(Instant::now());
                    let Ok(checkpoint) = Checkpoint::decode(&bytes) else {
                        break;
                    };
                    if checkpoint.owner() != expected || tx.try_send(checkpoint).is_err() {
                        break;
                    }
                }
                flag.store(false, Ordering::Release);
            })?;
        Ok(Self {
            rx,
            alive,
            expected,
        })
    }
    fn alive(&self) -> bool {
        self.alive.load(Ordering::Acquire)
    }
}

/// A nonblocking one-slot submission API; the worker owns all socket writes.
pub struct Outbox {
    tx: SyncSender<Zeroizing<Vec<u8>>>,
    rx: Receiver<io::Result<()>>,
    pending: bool,
    owner: Owner,
}
impl Outbox {
    pub fn start(verified: VerifiedStream, owner: Owner) -> io::Result<Self> {
        let mut stream = verified.stream;
        stream.set_write_timeout(Some(IDLE_TIMEOUT))?;
        let (tx, input) = mpsc::sync_channel::<Zeroizing<Vec<u8>>>(1);
        let (output, rx) = mpsc::sync_channel(1);
        thread::Builder::new()
            .name("ksip-cluster-outbox".into())
            .spawn(move || {
                while let Ok(bytes) = input.recv() {
                    let deadline = Instant::now() + IDLE_TIMEOUT;
                    let result =
                        write_bounded(&mut stream, &(bytes.len() as u32).to_be_bytes(), deadline)
                            .and_then(|_| write_bounded(&mut stream, &bytes, deadline));
                    let failed = result.is_err();
                    if output.send(result).is_err() || failed {
                        break;
                    }
                }
            })?;
        Ok(Self {
            tx,
            rx,
            pending: false,
            owner,
        })
    }
    pub fn submit(&mut self, checkpoint: &Checkpoint) -> Result<(), Failure> {
        if self.pending {
            return Err(Failure::Busy);
        }
        if checkpoint.owner() != self.owner {
            return Err(Failure::Invalid);
        }
        let bytes = checkpoint.encode()?;
        match self.tx.try_send(bytes) {
            Ok(()) => {
                self.pending = true;
                Ok(())
            }
            Err(TrySendError::Full(_)) => Err(Failure::Busy),
            Err(TrySendError::Disconnected(_)) => Err(Failure::Storage),
        }
    }
    pub fn poll(&mut self) -> Result<bool, Failure> {
        match self.rx.try_recv() {
            Ok(result) => {
                self.pending = false;
                result.map(|_| true).map_err(|_| Failure::Storage)
            }
            Err(TryRecvError::Empty) => Ok(false),
            Err(TryRecvError::Disconnected) => Err(Failure::Storage),
        }
    }
}

/// Serialized replica owner. Snapshot publication follows only the matching
/// definitive durable completion. A peer loss invalidates even in-flight work.
pub struct Replica {
    coordinator: Coordinator,
    storage: Worker,
    inbox: Inbox,
    owner: Owner,
    failed: bool,
    live_committed: bool,
    previous: Option<Checkpoint>,
    allowed: Vec<Scope>,
}
impl Replica {
    /// True while a submitted snapshot awaits a definitive durable result.
    pub fn pending(&self) -> bool {
        self.coordinator.has_pending()
    }
    pub fn new(
        local: Owner,
        peer: Owner,
        inbox: Inbox,
        mut store: DiskStore,
        allowed: Vec<Scope>,
    ) -> Result<Self, Failure> {
        if local == peer
            || local.node == peer.node
            || inbox.expected != peer
            || store.expected != peer
            || allowed.is_empty()
            || allowed.len() > 64
            || allowed
                .iter()
                .enumerate()
                .any(|(i, scope)| allowed[..i].contains(scope))
        {
            return Err(Failure::Invalid);
        }
        let mut cluster = Cluster::new(local, Limits::default()).map_err(Failure::Cluster)?;
        cluster.authorize_epoch(peer).map_err(Failure::Cluster)?;
        let previous = store.previous.take();
        Ok(Self {
            coordinator: Coordinator::new(cluster),
            storage: Worker::start(store)?,
            inbox,
            owner: peer,
            failed: false,
            live_committed: false,
            previous,
            allowed,
        })
    }
    fn fail(&mut self) -> Failure {
        self.failed = true;
        let _ = self.coordinator.invalidate_owner(self.owner);
        Failure::Storage
    }
    pub fn poll(&mut self) -> Result<bool, Failure> {
        if self.failed || !self.inbox.alive() {
            return Err(self.fail());
        }
        if self.coordinator.has_pending() {
            match self.storage.poll() {
                Ok(Some(done)) => {
                    if self
                        .coordinator
                        .finish(done.ticket, done.result.is_ok())
                        .is_err()
                    {
                        return Err(self.fail());
                    }
                    if !self.inbox.alive() {
                        return Err(self.fail());
                    }
                    self.live_committed = true;
                    return Ok(true);
                }
                Ok(None) => return Ok(false),
                Err(_) => return Err(self.fail()),
            }
        }
        match self.inbox.rx.try_recv() {
            Ok(checkpoint) => {
                if checkpoint
                    .records()
                    .iter()
                    .any(|record| !self.allowed.contains(&record.scope))
                {
                    return Err(self.fail());
                }
                if let Some(previous) = &self.previous {
                    if checkpoint.watermark() < previous.watermark() {
                        return Err(self.fail());
                    }
                    if checkpoint.watermark() == previous.watermark() {
                        if checkpoint.records() != previous.records() {
                            return Err(self.fail());
                        }
                        // A disk checkpoint alone cannot establish authority.
                        // After live reconciliation, keep the durable view
                        // readable throughout an identical peer heartbeat.
                        if self.live_committed {
                            return Ok(false);
                        }
                    }
                }
                let work = match self.coordinator.stage_authoritative(
                    self.owner,
                    checkpoint.watermark(),
                    checkpoint.records().to_vec(),
                ) {
                    Ok(work) => work,
                    Err(_) => return Err(self.fail()),
                };
                let ticket = work.ticket;
                if self.storage.submit(work).is_err() {
                    let _ = self.coordinator.finish(ticket, false);
                    return Err(self.fail());
                }
                self.previous = Some(checkpoint);
                Ok(false)
            }
            Err(TryRecvError::Empty) => Ok(false),
            Err(TryRecvError::Disconnected) => Err(self.fail()),
        }
    }
    pub fn contacts(
        &mut self,
        scope: &Scope,
        now: u64,
    ) -> Result<Vec<RemoteContact>, ClusterError> {
        if !self.allowed.contains(scope) {
            return Err(ClusterError::NotLocal);
        }
        if self.failed || !self.inbox.alive() {
            let _ = self.fail();
            return Err(ClusterError::NeedsReconciliation);
        }
        self.coordinator.contacts(self.owner, scope, now)
    }
    /// A proof is available only while the authenticated peer is live and its
    /// explicit empty record has received the matching durable acknowledgement.
    pub fn offline(
        &mut self,
        scope: &Scope,
        now: u64,
    ) -> Result<Option<(Owner, u64)>, ClusterError> {
        if !self.allowed.contains(scope) {
            return Err(ClusterError::NotLocal);
        }
        if self.failed || !self.inbox.alive() {
            let _ = self.fail();
            return Err(ClusterError::NeedsReconciliation);
        }
        // Drain any already-observed update before offering the older proof.
        // A newly staged checkpoint blocks all reads until its durable ack.
        self.poll().map_err(|_| ClusterError::NeedsReconciliation)?;
        if !self.coordinator.has_pending() {
            self.poll().map_err(|_| ClusterError::NeedsReconciliation)?;
        }
        if self.failed || !self.inbox.alive() {
            let _ = self.fail();
            return Err(ClusterError::NeedsReconciliation);
        }
        self.coordinator.offline(self.owner, scope, now)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::num::NonZeroU64;
    fn identity() -> Owner {
        Owner {
            node: NonZeroU64::new(1).unwrap(),
            epoch: NonZeroU64::new(1).unwrap(),
        }
    }
    #[test]
    fn peer_credentials_reject_wrong_pid_and_uid() {
        let (a, _b) = UnixStream::pair().unwrap();
        // SAFETY: geteuid has no arguments and does not access caller memory.
        let uid = unsafe { libc::geteuid() };
        let pid = std::process::id();
        assert!(
            verify_peer(
                &a,
                Peer {
                    owner: identity(),
                    uid,
                    pid
                }
            )
            .is_ok()
        );
        assert!(
            verify_peer(
                &a,
                Peer {
                    owner: identity(),
                    uid,
                    pid: pid + 1
                }
            )
            .is_err()
        );
        assert!(
            verify_peer(
                &a,
                Peer {
                    owner: identity(),
                    uid: uid.wrapping_add(1),
                    pid
                }
            )
            .is_err()
        );
    }
}
