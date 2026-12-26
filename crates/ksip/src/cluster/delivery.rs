//! Bounded, owner-authorized inter-node SIP admission envelopes.
//!
//! A replica's contact is only a hint. The owning packet loop must recheck the
//! epoch, scope, revision and flow against its live registrar before admitting
//! a request into a native transaction. This module conveys no UDP authority.
use super::host::VerifiedStream;
use super::{Owner, Scope};
use std::num::NonZeroU64;
use std::{
    io::{self, Read, Write},
    os::{fd::AsRawFd, unix::net::UnixStream},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, SyncSender, TryRecvError, TrySendError},
    },
    thread,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

const MAX_PACKET: usize = 60 * 1024;
const MAX_FRAME: usize = MAX_PACKET + 1024;

/// Host-only request. SIP data and identity deliberately have no Debug output.
pub struct Request {
    owner: Owner,
    scope: Scope,
    revision: u64,
    flow: NonZeroU64,
    packet: Zeroizing<Vec<u8>>,
}

impl Request {
    pub fn new(
        owner: Owner,
        scope: Scope,
        revision: u64,
        flow: NonZeroU64,
        packet: Vec<u8>,
    ) -> Result<Self, Invalid> {
        if revision == 0 || packet.is_empty() || packet.len() > MAX_PACKET {
            return Err(Invalid);
        }
        Ok(Self {
            owner,
            scope,
            revision,
            flow,
            packet: Zeroizing::new(packet),
        })
    }
    pub fn owner(&self) -> Owner {
        self.owner
    }
    pub fn scope(&self) -> &Scope {
        &self.scope
    }
    pub fn revision(&self) -> u64 {
        self.revision
    }
    pub fn flow(&self) -> NonZeroU64 {
        self.flow
    }
    pub fn packet(&self) -> &[u8] {
        &self.packet
    }

    fn encode(&self) -> Zeroizing<Vec<u8>> {
        let tenant = self.scope.tenant().as_bytes();
        let aor = self.scope.aor().as_bytes();
        let mut bytes = Zeroizing::new(Vec::with_capacity(
            45 + tenant.len() + aor.len() + self.packet.len(),
        ));
        bytes.push(1);
        for value in [
            self.owner.node.get(),
            self.owner.epoch.get(),
            self.revision,
            self.flow.get(),
        ] {
            bytes.extend_from_slice(&value.to_be_bytes());
        }
        bytes.extend_from_slice(&(tenant.len() as u16).to_be_bytes());
        bytes.extend_from_slice(&(aor.len() as u16).to_be_bytes());
        bytes.extend_from_slice(&(self.packet.len() as u32).to_be_bytes());
        bytes.extend_from_slice(tenant);
        bytes.extend_from_slice(aor);
        bytes.extend_from_slice(&self.packet);
        bytes
    }

    fn decode(bytes: &[u8]) -> Result<Self, Invalid> {
        if bytes.len() < 41 || bytes.len() > MAX_FRAME || bytes[0] != 1 {
            return Err(Invalid);
        }
        let number = |start: usize| -> u64 {
            u64::from_be_bytes(bytes[start..start + 8].try_into().unwrap())
        };
        let owner = Owner {
            node: NonZeroU64::new(number(1)).ok_or(Invalid)?,
            epoch: NonZeroU64::new(number(9)).ok_or(Invalid)?,
        };
        let revision = number(17);
        let flow = NonZeroU64::new(number(25)).ok_or(Invalid)?;
        let tenant_len = u16::from_be_bytes(bytes[33..35].try_into().unwrap()) as usize;
        let aor_len = u16::from_be_bytes(bytes[35..37].try_into().unwrap()) as usize;
        let packet_len = u32::from_be_bytes(bytes[37..41].try_into().unwrap()) as usize;
        let end_tenant = 41usize.checked_add(tenant_len).ok_or(Invalid)?;
        let end_aor = end_tenant.checked_add(aor_len).ok_or(Invalid)?;
        let end_packet = end_aor.checked_add(packet_len).ok_or(Invalid)?;
        if end_packet != bytes.len() {
            return Err(Invalid);
        }
        let tenant =
            std::str::from_utf8(bytes.get(41..end_tenant).ok_or(Invalid)?).map_err(|_| Invalid)?;
        let aor = std::str::from_utf8(bytes.get(end_tenant..end_aor).ok_or(Invalid)?)
            .map_err(|_| Invalid)?;
        let scope = Scope::new(tenant, aor).map_err(|_| Invalid)?;
        Self::new(
            owner,
            scope,
            revision,
            flow,
            bytes[end_aor..end_packet].to_vec(),
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Invalid;

const DEADLINE: Duration = Duration::from_secs(3);

fn read_exact_until(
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
        let n = stream.read(bytes)?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        bytes = &mut bytes[n..];
    }
    Ok(())
}
fn write_all_until(stream: &mut UnixStream, mut bytes: &[u8], deadline: Instant) -> io::Result<()> {
    while !bytes.is_empty() {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .ok_or(io::ErrorKind::TimedOut)?;
        if remaining.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        stream.set_write_timeout(Some(remaining))?;
        let n = stream.write(bytes)?;
        if n == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        bytes = &bytes[n..];
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    Invalid,
    Busy,
    Unavailable,
}

/// A single outstanding submission. Any transport failure has an ambiguous
/// outcome and permanently closes this handle; it must not be replayed here.
pub struct Sender {
    tx: SyncSender<Zeroizing<Vec<u8>>>,
    rx: Receiver<bool>,
    owner: Owner,
    pending: bool,
    shutdown: UnixStream,
}
impl Sender {
    pub fn start(verified: VerifiedStream, owner: Owner) -> io::Result<Self> {
        let (mut stream, peer) = verified.into_parts();
        if peer.owner != owner {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let shutdown = stream.try_clone()?;
        let (tx, input) = mpsc::sync_channel::<Zeroizing<Vec<u8>>>(1);
        let (output, rx) = mpsc::sync_channel(1);
        thread::Builder::new()
            .name("ksip-delivery-send".into())
            .spawn(move || {
                while let Ok(bytes) = input.recv() {
                    let deadline = Instant::now() + DEADLINE;
                    let mut reply = [0u8; 1];
                    let result =
                        write_all_until(&mut stream, &(bytes.len() as u32).to_be_bytes(), deadline)
                            .and_then(|()| write_all_until(&mut stream, &bytes, deadline))
                            .and_then(|()| read_exact_until(&mut stream, &mut reply, deadline));
                    if result.is_err() || !matches!(reply[0], 0 | 1) {
                        break;
                    }
                    if output.send(reply[0] == 1).is_err() {
                        break;
                    }
                }
            })?;
        Ok(Self {
            tx,
            rx,
            owner,
            pending: false,
            shutdown,
        })
    }
    pub fn submit(&mut self, request: &Request) -> Result<(), Failure> {
        if self.pending {
            return Err(Failure::Busy);
        }
        if request.owner != self.owner {
            return Err(Failure::Invalid);
        }
        match self.tx.try_send(request.encode()) {
            Ok(()) => {
                self.pending = true;
                Ok(())
            }
            Err(TrySendError::Full(_)) => Err(Failure::Busy),
            Err(TrySendError::Disconnected(_)) => Err(Failure::Unavailable),
        }
    }
    pub fn poll(&mut self) -> Result<Option<bool>, Failure> {
        if !self.pending {
            return Ok(None);
        }
        match self.rx.try_recv() {
            Ok(result) => {
                self.pending = false;
                Ok(Some(result))
            }
            Err(TryRecvError::Empty) => Ok(None),
            Err(TryRecvError::Disconnected) => Err(Failure::Unavailable),
        }
    }
}
impl Drop for Sender {
    fn drop(&mut self) {
        let _ = self.shutdown.shutdown(std::net::Shutdown::Both);
    }
}

/// A pending envelope is single-use. The callback runs on the packet owner and
/// must recheck current registration and enter the native transaction there.
pub struct Pending {
    request: Request,
    deadline: Instant,
    alive: Arc<AtomicBool>,
    result: SyncSender<bool>,
}
impl Pending {
    pub fn admit(self, validate_and_admit: impl FnOnce(&Request) -> bool) -> bool {
        let accepted = self.alive.load(Ordering::Acquire)
            && Instant::now() < self.deadline
            && validate_and_admit(&self.request);
        let _ = self.result.try_send(accepted);
        accepted
    }
}

/// Peer-authenticated, one-slot queue. The worker handles all socket I/O;
/// only the owning packet loop may call `Pending::admit`.
pub struct ReceiverQueue {
    rx: Receiver<Pending>,
    alive: Arc<AtomicBool>,
    shutdown: UnixStream,
}
impl ReceiverQueue {
    pub fn start(verified: VerifiedStream, local: Owner, allowed: Vec<Scope>) -> io::Result<Self> {
        if allowed.is_empty()
            || allowed.len() > 64
            || allowed
                .iter()
                .enumerate()
                .any(|(i, s)| allowed[..i].contains(s))
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let (mut stream, peer) = verified.into_parts();
        if peer.owner.node == local.node {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let shutdown = stream.try_clone()?;
        let (tx, rx) = mpsc::sync_channel(1);
        let alive = Arc::new(AtomicBool::new(true));
        let flag = Arc::clone(&alive);
        thread::Builder::new()
            .name("ksip-delivery-recv".into())
            .spawn(move || {
                loop {
                    let mut size = [0; 4];
                    if stream.set_read_timeout(None).is_err()
                        || stream.read_exact(&mut size[..1]).is_err()
                    {
                        break;
                    }
                    let deadline = Instant::now() + DEADLINE;
                    if read_exact_until(&mut stream, &mut size[1..], deadline).is_err() {
                        break;
                    }
                    let size = u32::from_be_bytes(size) as usize;
                    if size == 0 || size > MAX_FRAME {
                        break;
                    }
                    let mut bytes = Zeroizing::new(vec![0; size]);
                    if read_exact_until(&mut stream, &mut bytes, deadline).is_err() {
                        break;
                    }
                    let Ok(request) = Request::decode(&bytes) else {
                        break;
                    };
                    if request.owner != local || !allowed.contains(&request.scope) {
                        break;
                    }
                    let (result, answer) = mpsc::sync_channel(1);
                    let work = Pending {
                        request,
                        deadline,
                        alive: Arc::clone(&flag),
                        result,
                    };
                    if tx.try_send(work).is_err() {
                        break;
                    }
                    let accepted = loop {
                        match answer.try_recv() {
                            Ok(value) => break Some(value),
                            Err(TryRecvError::Disconnected) => break None,
                            Err(TryRecvError::Empty) => (),
                        }
                        let Some(left) = deadline.checked_duration_since(Instant::now()) else {
                            break None;
                        };
                        if left.is_zero() {
                            break None;
                        }
                        let mut event = libc::pollfd {
                            fd: stream.as_raw_fd(),
                            events: libc::POLLIN,
                            revents: 0,
                        };
                        let millis = left.as_millis().clamp(1, 20) as i32;
                        // SAFETY: event is initialized and points to one valid pollfd.
                        let ready = unsafe { libc::poll(&mut event, 1, millis) };
                        // A one-slot protocol disallows further peer input until its reply;
                        // readability, EOF, or errors therefore terminate the channel.
                        if ready < 0 || (ready > 0 && event.revents != 0) {
                            break None;
                        }
                    };
                    let Some(accepted) = accepted else {
                        break;
                    };
                    if write_all_until(&mut stream, &[u8::from(accepted)], deadline).is_err() {
                        break;
                    }
                }
                flag.store(false, Ordering::Release);
            })?;
        Ok(Self {
            rx,
            alive,
            shutdown,
        })
    }
    pub fn poll(&self) -> Result<Option<Pending>, Failure> {
        if !self.alive.load(Ordering::Acquire) {
            return Err(Failure::Unavailable);
        }
        match self.rx.try_recv() {
            Ok(work) => Ok(Some(work)),
            Err(TryRecvError::Empty) => Ok(None),
            Err(TryRecvError::Disconnected) => Err(Failure::Unavailable),
        }
    }
}
impl Drop for ReceiverQueue {
    fn drop(&mut self) {
        self.alive.store(false, Ordering::Release);
        let _ = self.shutdown.shutdown(std::net::Shutdown::Both);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cluster::host::{self, Peer, PrivateDir};
    use std::{
        fs,
        os::unix::fs::PermissionsExt,
        time::{SystemTime, UNIX_EPOCH},
    };

    fn owner(n: u64) -> Owner {
        Owner {
            node: NonZeroU64::new(n).unwrap(),
            epoch: NonZeroU64::new(7).unwrap(),
        }
    }
    fn scope() -> Scope {
        Scope::new("tenant", "sip:alice@example.test").unwrap()
    }
    fn request() -> Request {
        Request::new(
            owner(1),
            scope(),
            3,
            NonZeroU64::new(4).unwrap(),
            b"INVITE sip:alice@example.test SIP/2.0\r\n\r\n".to_vec(),
        )
        .unwrap()
    }
    #[test]
    fn envelope_rejects_malformed_lengths_and_invalid_fields() {
        let req = request();
        let bytes = req.encode();
        let decoded = Request::decode(&bytes).unwrap();
        assert_eq!(decoded.owner(), req.owner());
        assert!(decoded.scope() == req.scope());
        assert_eq!(decoded.packet(), req.packet());
        for len in 0..bytes.len() {
            assert!(Request::decode(&bytes[..len]).is_err());
        }
        let mut bad = bytes.to_vec();
        bad[25..33].fill(0);
        assert!(Request::decode(&bad).is_err());
        bad = bytes.to_vec();
        bad.extend_from_slice(b"extra");
        assert!(Request::decode(&bad).is_err());
        assert!(Request::new(owner(1), scope(), 0, NonZeroU64::new(1).unwrap(), vec![1]).is_err());
        assert!(
            Request::new(
                owner(1),
                scope(),
                1,
                NonZeroU64::new(1).unwrap(),
                vec![0; MAX_PACKET + 1]
            )
            .is_err()
        );
    }

    #[test]
    fn expired_or_disconnected_work_cannot_enter_owner_callback() {
        for (deadline, alive) in [(Instant::now(), true), (Instant::now() + DEADLINE, false)] {
            let (result, _) = mpsc::sync_channel(1);
            let work = Pending {
                request: request(),
                deadline,
                alive: Arc::new(AtomicBool::new(alive)),
                result,
            };
            assert!(!work.admit(|_| panic!("stale work must not be admitted")));
        }
    }

    #[test]
    fn verified_channel_admits_only_once_and_checks_owner_callback() {
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path =
            std::env::temp_dir().join(format!("ksip-delivery-{}-{suffix}", std::process::id()));
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        let dir = PrivateDir::open(&path).unwrap();
        let listener = host::bind_delivery(&dir).unwrap();
        let uid = unsafe { libc::geteuid() };
        let target = Peer {
            owner: owner(1),
            uid,
            pid: std::process::id(),
        };
        let origin = Peer {
            owner: owner(2),
            uid,
            pid: std::process::id(),
        };
        let client = host::connect_delivery(&dir, target).unwrap();
        let server = loop {
            match host::accept(&listener, origin) {
                Ok(stream) => break stream,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => thread::yield_now(),
                Err(e) => panic!("accept: {e}"),
            }
        };
        let mut sender = Sender::start(client, owner(1)).unwrap();
        let queue = ReceiverQueue::start(server, owner(1), vec![scope()]).unwrap();
        sender.submit(&request()).unwrap();
        assert_eq!(sender.submit(&request()), Err(Failure::Busy));
        let deadline = Instant::now() + DEADLINE;
        let pending = loop {
            if let Some(item) = queue.poll().unwrap() {
                break item;
            }
            assert!(Instant::now() < deadline);
            thread::yield_now();
        };
        assert!(!pending.admit(|r| r.revision() == 99));
        loop {
            if let Some(accepted) = sender.poll().unwrap() {
                assert!(!accepted);
                break;
            }
            assert!(Instant::now() < deadline);
            thread::yield_now();
        }
        sender.submit(&request()).unwrap();
        let pending = loop {
            if let Some(item) = queue.poll().unwrap() {
                break item;
            }
            assert!(Instant::now() < deadline);
            thread::yield_now();
        };
        assert!(pending.admit(|r| r.revision() == 3 && r.flow().get() == 4));
        loop {
            if let Some(accepted) = sender.poll().unwrap() {
                assert!(accepted);
                break;
            }
            assert!(Instant::now() < deadline);
            thread::yield_now();
        }
        sender.submit(&request()).unwrap();
        let pending = loop {
            if let Some(item) = queue.poll().unwrap() {
                break item;
            }
            assert!(Instant::now() < deadline);
            thread::yield_now();
        };
        drop(sender);
        while queue.poll().is_ok() {
            assert!(Instant::now() < deadline);
            thread::yield_now();
        }
        assert!(!pending.admit(|_| panic!("disconnected peer must not be admitted")));
        drop(queue);
        drop(listener);
        fs::remove_file(path.join("delivery.sock")).unwrap();
        fs::remove_dir(path).unwrap();
    }
}
