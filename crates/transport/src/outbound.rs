//! Bounded, single-owner outbound TCP and mutually authenticated TLS flows.
//!
//! The caller must authorize the concrete destination before starting a flow.
//! Messages are never retried: a failed write may already have sent a prefix.
use crate::connection::{Admission, Connection, Limits, PollEvent, VerifiedClientConfig};
use crate::framing::StreamEvent;
use ksip_sip::Message;
use std::io;
use std::net::SocketAddr;
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicU64, Ordering},
    mpsc::{self, SyncSender, TryRecvError, TrySendError},
};
use std::thread::{self, JoinHandle};
use std::time::Duration;

const WRITE_QUEUE: usize = 16;

struct Liveness {
    alive: Arc<AtomicBool>,
    ready: Arc<AtomicBool>,
}
impl Drop for Liveness {
    fn drop(&mut self) {
        self.ready.store(false, Ordering::Release);
        self.alive.store(false, Ordering::Release);
    }
}

#[derive(Clone)]
pub enum Mode {
    Tcp,
    Tls {
        server_name: String,
        config: VerifiedClientConfig,
    },
}

pub enum Event {
    Opened {
        id: u64,
        peer: SocketAddr,
    },
    Message {
        id: u64,
        peer: SocketAddr,
        message: Message,
    },
    Closed {
        id: u64,
        peer: SocketAddr,
    },
}

/// A host retains this handle until all dependent native state is released.
pub struct OutboundFlow {
    id: u64,
    peer: SocketAddr,
    output: Option<SyncSender<Vec<u8>>>,
    alive: Arc<AtomicBool>,
    ready: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
    max_write_bytes: usize,
}

impl OutboundFlow {
    #[allow(clippy::too_many_arguments)] // Explicit ownership and limits at the I/O boundary.
    pub fn start(
        peer: SocketAddr,
        mode: Mode,
        admission: Arc<Admission>,
        limits: Limits,
        ids: Arc<AtomicU64>,
        events: SyncSender<Event>,
        stopping: Arc<AtomicBool>,
    ) -> io::Result<Self> {
        Self::start_inner(peer, mode, admission, limits, ids, events, stopping, None)
    }

    /// Allow a clean connected flow to remain idle while retaining the frame deadline.
    /// The idle deadline starts after TCP connection or verified TLS establishment.
    #[allow(clippy::too_many_arguments)] // Explicit ownership and limits at the I/O boundary.
    pub fn start_with_idle_timeout(
        peer: SocketAddr,
        mode: Mode,
        admission: Arc<Admission>,
        limits: Limits,
        ids: Arc<AtomicU64>,
        events: SyncSender<Event>,
        stopping: Arc<AtomicBool>,
        idle_timeout: Duration,
    ) -> io::Result<Self> {
        if idle_timeout.is_zero()
            || std::time::Instant::now()
                .checked_add(idle_timeout)
                .is_none()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid outbound idle timeout",
            ));
        }
        Self::start_inner(
            peer,
            mode,
            admission,
            limits,
            ids,
            events,
            stopping,
            Some(idle_timeout),
        )
    }

    #[allow(clippy::too_many_arguments)] // Shared setup preserves the original start policy.
    fn start_inner(
        peer: SocketAddr,
        mode: Mode,
        admission: Arc<Admission>,
        limits: Limits,
        ids: Arc<AtomicU64>,
        events: SyncSender<Event>,
        stopping: Arc<AtomicBool>,
        idle_timeout: Option<Duration>,
    ) -> io::Result<Self> {
        limits.validate()?;
        if peer.port() == 0 || peer.ip().is_unspecified() || peer.ip().is_multicast() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid outbound peer",
            ));
        }
        if let Mode::Tls { server_name, .. } = &mode
            && (server_name.is_empty() || server_name.len() > 253 || !server_name.is_ascii())
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid TLS server name",
            ));
        }
        let permit = admission.acquire()?;
        let id = ids
            .try_update(Ordering::AcqRel, Ordering::Acquire, |value| {
                if value == 0 {
                    None
                } else {
                    value.checked_add(1)
                }
            })
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "flow IDs exhausted"))?;
        let (output, writes) = mpsc::sync_channel::<Vec<u8>>(WRITE_QUEUE);
        let alive = Arc::new(AtomicBool::new(true));
        let worker_alive = Arc::clone(&alive);
        let ready = Arc::new(AtomicBool::new(false));
        let worker_ready = Arc::clone(&ready);
        let worker = thread::Builder::new()
            .name("ksip-outbound-flow".into())
            .spawn(move || {
                let _liveness = Liveness {
                    alive: worker_alive,
                    ready: Arc::clone(&worker_ready),
                };
                let result = Connection::connect_reserved(peer, permit, limits)
                    .and_then(|connection| match mode {
                        Mode::Tcp => Ok(connection),
                        Mode::Tls {
                            server_name,
                            config,
                        } => connection.into_tls_client(&server_name, config),
                    })
                    .and_then(|mut connection| {
                        if let Some(timeout) = idle_timeout {
                            connection.enable_idle_timeout(timeout)?;
                        }
                        Ok(connection)
                    });
                if let Ok(mut connection) = result {
                    worker_ready.store(true, Ordering::Release);
                    if events.try_send(Event::Opened { id, peer }).is_err() {
                        return;
                    }
                    while !stopping.load(Ordering::Acquire) {
                        match writes.try_recv() {
                            Ok(bytes) => {
                                if connection.write_frame(&bytes).is_err() {
                                    break;
                                }
                            }
                            Err(TryRecvError::Disconnected) => break,
                            Err(TryRecvError::Empty) => {}
                        }
                        match connection
                            .poll_event(Duration::from_millis(20).min(limits.read_timeout))
                        {
                            Ok(PollEvent::Pending | PollEvent::Event(StreamEvent::KeepAlive)) => {}
                            Ok(PollEvent::Event(StreamEvent::Message(message))) => {
                                if events
                                    .try_send(Event::Message { id, peer, message })
                                    .is_err()
                                {
                                    break;
                                }
                            }
                            Ok(PollEvent::Closed) | Err(_) => break,
                        }
                    }
                }
                worker_ready.store(false, Ordering::Release);
                _liveness.alive.store(false, Ordering::Release);
                let _ = events.try_send(Event::Closed { id, peer });
            })?;
        Ok(Self {
            id,
            peer,
            output: Some(output),
            alive,
            ready,
            worker: Some(worker),
            max_write_bytes: limits.max_write_bytes,
        })
    }
    pub fn id(&self) -> u64 {
        self.id
    }
    pub fn peer(&self) -> SocketAddr {
        self.peer
    }
    pub fn is_alive(&self) -> bool {
        self.alive.load(Ordering::Acquire)
    }
    /// Enqueue once; success means only local queue admission, not network delivery.
    pub fn try_send(&self, bytes: Vec<u8>) -> io::Result<()> {
        if bytes.is_empty() || bytes.len() > self.max_write_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid frame size",
            ));
        }
        if !self.is_alive() {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "flow closed"));
        }
        if !self.ready.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "flow not connected",
            ));
        }
        self.output
            .as_ref()
            .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "flow closed"))?
            .try_send(bytes)
            .map_err(|error| match error {
                TrySendError::Full(_) => {
                    io::Error::new(io::ErrorKind::WouldBlock, "flow queue full")
                }
                TrySendError::Disconnected(_) => {
                    io::Error::new(io::ErrorKind::BrokenPipe, "flow closed")
                }
            })
    }
    /// Drop the output and wait for this worker; do not call while holding state locks.
    pub fn join(mut self) {
        self.output.take();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}
