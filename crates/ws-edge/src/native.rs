use ksip_sip::{Message as SipMessage, ParseLimits};
use ntex::{
    codec::Decoder,
    io::{Io, Sealed},
    util::{BytesMut, Either},
    ws,
};
use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use std::{
    cell::Cell,
    io,
    net::{IpAddr, SocketAddr, TcpListener},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc::SyncSender,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};
use tungstenite::{
    error::ProtocolError,
    handshake::{
        machine::TryParse,
        server::{ErrorResponse, Request, Response, create_response, write_response},
    },
    http::{HeaderValue, StatusCode},
};

mod close;

pub use close::CloseSnapshot;
use close::{CloseCounters, CloseReason};

const MAX_CONNECTIONS: usize = 64;
const MAX_MESSAGE: usize = 65_535;
const WRITE_QUEUE: usize = 16;

/// Build a server identity from bounded PEM material, without granting client trust.
#[allow(deprecated)] // The workspace pins the ring provider.
pub fn server_tls_pem(certificate: &[u8], private_key: &[u8]) -> io::Result<Arc<ServerConfig>> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidInput, "invalid TLS identity");
    if certificate.is_empty()
        || certificate.len() > 65536
        || private_key.is_empty()
        || private_key.len() > 65536
    {
        return Err(invalid());
    }
    let certs = CertificateDer::pem_slice_iter(certificate)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| invalid())?;
    let mut keys = PrivateKeyDer::pem_slice_iter(private_key);
    let key = keys.next().ok_or_else(invalid)?.map_err(|_| invalid())?;
    if certs.is_empty() || keys.next().is_some() {
        return Err(invalid());
    }
    let tls =
        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .map_err(|_| invalid())?
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .map_err(|_| invalid())?;
    Ok(Arc::new(tls))
}

/// Bounded per-flow output. A successful enqueue does not guarantee network delivery.
#[derive(Clone)]
pub struct Output(tokio::sync::mpsc::Sender<Vec<u8>>);

#[derive(Debug, PartialEq, Eq)]
pub enum WriteError {
    InvalidMessage,
    Full,
    Closed,
}

impl Output {
    pub fn try_send(&self, bytes: Vec<u8>) -> Result<(), WriteError> {
        if bytes.len() > MAX_MESSAGE
            || SipMessage::parse_datagram(&bytes, &ParseLimits::default()).is_err()
        {
            return Err(WriteError::InvalidMessage);
        }
        self.0.try_send(bytes).map_err(|e| match e {
            tokio::sync::mpsc::error::TrySendError::Full(_) => WriteError::Full,
            tokio::sync::mpsc::error::TrySendError::Closed(_) => WriteError::Closed,
        })
    }
}

/// Events are ordered per flow. The liveness flag clears even when the event queue is full.
pub enum Event {
    Open {
        id: u64,
        peer: SocketAddr,
        secure: bool,
        output: Output,
        alive: Arc<AtomicBool>,
    },
    Message {
        id: u64,
        peer: SocketAddr,
        secure: bool,
        message: SipMessage,
    },
    Closed {
        id: u64,
    },
}

/// Owns a listener and its bounded collection of connection workers.
pub struct Server {
    address: SocketAddr,
    thread: JoinHandle<()>,
    counters: Arc<HandshakeCounters>,
}

#[derive(Default)]
struct HandshakeCounters {
    closed: CloseCounters,
    accepted: AtomicU64,
    upgraded: AtomicU64,
    rejected: AtomicU64,
    timeout_or_interrupted: AtomicU64,
    invalid: AtomicU64,
    invalid_http_parse: AtomicU64,
    invalid_http_format: AtomicU64,
    invalid_key: AtomicU64,
    invalid_missing_headers: AtomicU64,
    invalid_incomplete: AtomicU64,
    invalid_junk: AtomicU64,
    invalid_capacity: AtomicU64,
    invalid_attack: AtomicU64,
    invalid_utf8: AtomicU64,
    invalid_other: AtomicU64,
    io_failure: AtomicU64,
    other_failure: AtomicU64,
    capacity_saturation: AtomicU64,
    accept_failure: AtomicU64,
    worker_start_failure: AtomicU64,
    post_upgrade_failure: AtomicU64,
}

/// Bounded aggregate counters for one listener; concurrent reads are not atomic as a group.
/// Counts saturate at `u64::MAX` and contain no client metadata. Each invalid
/// handshake increments `invalid` and one `invalid_*` reason; concurrent
/// snapshots can observe those increments at different moments.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HandshakeSnapshot {
    /// Established-flow terminations, counted only after a successful open-event handoff.
    pub closed: CloseSnapshot,
    pub accepted: u64,
    pub upgraded: u64,
    /// Complete requests denied by the configured path, origin, or SIP subprotocol policy.
    pub rejected: u64,
    /// Would-block/interrupted handshakes or timed-out I/O; not necessarily proof of the deadline.
    pub timeout_or_interrupted: u64,
    /// Invalid HTTP/WebSocket protocol, encoding or bounded-size input.
    pub invalid: u64,
    pub invalid_http_parse: u64,
    pub invalid_http_format: u64,
    pub invalid_key: u64,
    pub invalid_missing_headers: u64,
    pub invalid_incomplete: u64,
    pub invalid_junk: u64,
    pub invalid_capacity: u64,
    pub invalid_attack: u64,
    pub invalid_utf8: u64,
    pub invalid_other: u64,
    pub io_failure: u64,
    pub other_failure: u64,
    /// Transitions into the listener's worker limit, not a count of rejected clients.
    pub capacity_saturation: u64,
    pub accept_failure: u64,
    pub worker_start_failure: u64,
    /// Upgrade completed, but socket setup, ID allocation or open-event enqueue failed.
    pub post_upgrade_failure: u64,
}

fn increment(counter: &AtomicU64) {
    let _ = counter.try_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
        Some(n.saturating_add(1))
    });
}

// Match variants only; never retain formatted errors, header names or request data.
fn invalid_reason<'a>(
    c: &'a HandshakeCounters,
    error: &tungstenite::Error,
) -> Option<&'a AtomicU64> {
    Some(match error {
        tungstenite::Error::Protocol(reason) => match reason {
            ProtocolError::HttparseError(_) => &c.invalid_http_parse,
            ProtocolError::InvalidSecWebSocketKey => &c.invalid_key,
            ProtocolError::MissingConnectionUpgradeHeader
            | ProtocolError::MissingUpgradeWebSocketHeader
            | ProtocolError::MissingSecWebSocketVersionHeader
            | ProtocolError::MissingSecWebSocketKey
            | ProtocolError::InvalidHeader(_) => &c.invalid_missing_headers,
            ProtocolError::HandshakeIncomplete => &c.invalid_incomplete,
            ProtocolError::JunkAfterRequest => &c.invalid_junk,
            _ => &c.invalid_other,
        },
        tungstenite::Error::HttpFormat(_) => &c.invalid_http_format,
        tungstenite::Error::Capacity(_) => &c.invalid_capacity,
        tungstenite::Error::AttackAttempt => &c.invalid_attack,
        tungstenite::Error::Utf8(_) => &c.invalid_utf8,
        _ => return None,
    })
}

impl HandshakeCounters {
    fn snapshot(&self) -> HandshakeSnapshot {
        HandshakeSnapshot {
            closed: self.closed.snapshot(),
            accepted: self.accepted.load(Ordering::Relaxed),
            upgraded: self.upgraded.load(Ordering::Relaxed),
            rejected: self.rejected.load(Ordering::Relaxed),
            timeout_or_interrupted: self.timeout_or_interrupted.load(Ordering::Relaxed),
            invalid: self.invalid.load(Ordering::Relaxed),
            invalid_http_parse: self.invalid_http_parse.load(Ordering::Relaxed),
            invalid_http_format: self.invalid_http_format.load(Ordering::Relaxed),
            invalid_key: self.invalid_key.load(Ordering::Relaxed),
            invalid_missing_headers: self.invalid_missing_headers.load(Ordering::Relaxed),
            invalid_incomplete: self.invalid_incomplete.load(Ordering::Relaxed),
            invalid_junk: self.invalid_junk.load(Ordering::Relaxed),
            invalid_capacity: self.invalid_capacity.load(Ordering::Relaxed),
            invalid_attack: self.invalid_attack.load(Ordering::Relaxed),
            invalid_utf8: self.invalid_utf8.load(Ordering::Relaxed),
            invalid_other: self.invalid_other.load(Ordering::Relaxed),
            io_failure: self.io_failure.load(Ordering::Relaxed),
            other_failure: self.other_failure.load(Ordering::Relaxed),
            capacity_saturation: self.capacity_saturation.load(Ordering::Relaxed),
            accept_failure: self.accept_failure.load(Ordering::Relaxed),
            worker_start_failure: self.worker_start_failure.load(Ordering::Relaxed),
            post_upgrade_failure: self.post_upgrade_failure.load(Ordering::Relaxed),
        }
    }
}
struct UpgradePolicy {
    origins: Vec<String>,
    trusted_wss_proxy: Option<IpAddr>,
}

impl UpgradePolicy {
    // A browser Via is not a transport credential. Only the configured peer
    // may attest to the outer TLS hop, and only on this exact upgrade.
    fn forwarded_tls(&self, peer: IpAddr, request: &Request) -> bool {
        let mut values = request.headers().get_all("x-forwarded-proto").iter();
        self.trusted_wss_proxy == Some(peer)
            && values
                .next()
                .is_some_and(|value| value == "https" || value == "wss")
            && values.next().is_none()
    }
}

impl Server {
    /// Supply one shared, initially nonzero ID allocator across reliable transports.
    pub fn start(
        address: SocketAddr,
        tls: Option<Arc<ServerConfig>>,
        ids: Arc<AtomicU64>,
        events: SyncSender<Event>,
        stopping: Arc<AtomicBool>,
    ) -> io::Result<Self> {
        Self::start_with_origins(address, tls, ids, events, stopping, Vec::new())
    }

    /// Browser origins must be explicitly allowed. Requests without Origin remain valid.
    pub fn start_with_origins(
        address: SocketAddr,
        tls: Option<Arc<ServerConfig>>,
        ids: Arc<AtomicU64>,
        events: SyncSender<Event>,
        stopping: Arc<AtomicBool>,
        origins: Vec<String>,
    ) -> io::Result<Self> {
        Self::start_with_proxy(address, tls, ids, events, stopping, origins, None)
    }

    /// A trusted TLS terminator may attest WSS on a private WS listener.
    pub fn start_with_proxy(
        address: SocketAddr,
        tls: Option<Arc<ServerConfig>>,
        ids: Arc<AtomicU64>,
        events: SyncSender<Event>,
        stopping: Arc<AtomicBool>,
        origins: Vec<String>,
        trusted_wss_proxy: Option<IpAddr>,
    ) -> io::Result<Self> {
        if origins.len() > 16
            || origins
                .iter()
                .any(|v| v.is_empty() || v.len() > 512 || v.contains(['\r', '\n']))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid origins",
            ));
        }
        let listener = TcpListener::bind(address)?;
        let address = listener.local_addr()?;
        listener.set_nonblocking(true)?;
        let counters = Arc::new(HandshakeCounters::default());
        let owner = Listener {
            tls,
            ids,
            events,
            policy: Arc::new(UpgradePolicy {
                origins,
                trusted_wss_proxy,
            }),
            counters: Arc::clone(&counters),
        };
        let thread = thread::Builder::new()
            .name("ksip-ws-ntex".into())
            .spawn(move || {
                ntex::rt::System::new("ksip-ws", ntex::rt::DefaultRuntime)
                    .block_on(owner.run(listener, stopping))
            })?;
        Ok(Self {
            address,
            thread,
            counters,
        })
    }
    pub fn local_addr(&self) -> SocketAddr {
        self.address
    }
    /// Read this listener's bounded, aggregate handshake and termination counters.
    pub fn handshake_snapshot(&self) -> HandshakeSnapshot {
        self.counters.snapshot()
    }
    /// Set the shared stop flag before joining.
    pub fn join(self) {
        let _ = self.join_with_snapshot();
    }
    /// Join the listener and its workers, then capture their final counters.
    /// This has the same blocking behavior as `join`; a listener panic is returned.
    pub fn join_with_snapshot(self) -> thread::Result<HandshakeSnapshot> {
        let Self {
            thread, counters, ..
        } = self;
        thread.join()?;
        Ok(counters.snapshot())
    }
}

#[derive(Clone)]
struct Listener {
    tls: Option<Arc<ServerConfig>>,
    ids: Arc<AtomicU64>,
    events: SyncSender<Event>,
    policy: Arc<UpgradePolicy>,
    counters: Arc<HandshakeCounters>,
}

impl Listener {
    async fn run(self, socket: TcpListener, stopping: Arc<AtomicBool>) {
        let Ok(listener) = tokio::net::TcpListener::from_std(socket) else {
            increment(&self.counters.accept_failure);
            return;
        };
        let mut workers = tokio::task::JoinSet::new();
        let (stop, _) = tokio::sync::watch::channel(());
        let mut tick = tokio::time::interval(Duration::from_millis(20));
        let mut saturated = false;
        while !stopping.load(Ordering::Acquire) {
            if workers.len() == MAX_CONNECTIONS && !saturated {
                increment(&self.counters.capacity_saturation);
                saturated = true;
            }
            tokio::select! {
                _ = tick.tick() => (),
                result = workers.join_next(), if !workers.is_empty() => {
                    if matches!(result, Some(Err(_))) {
                        increment(&self.counters.other_failure);
                    }
                    saturated = false;
                }
                accepted = listener.accept(), if workers.len() < MAX_CONNECTIONS => {
                    let Ok((socket, peer)) = accepted else {
                        increment(&self.counters.accept_failure);
                        tokio::time::sleep(Duration::from_millis(10)).await;
                        continue;
                    };
                    increment(&self.counters.accepted);
                    let owner = self.clone();
                    let shutdown = stop.subscribe();
                    workers.spawn_local(async move { owner.serve(socket, peer, shutdown).await });
                }
            }
        }
        drop(stop);
        while workers.join_next().await.is_some() {}
    }

    async fn serve(
        &self,
        socket: tokio::net::TcpStream,
        peer: SocketAddr,
        mut shutdown: tokio::sync::watch::Receiver<()>,
    ) {
        let local = socket.local_addr().ok();
        let counters = &self.counters;
        let upgraded = tokio::select! {
            _ = shutdown.changed() => return increment(&counters.timeout_or_interrupted),
            result = tokio::time::timeout(Duration::from_secs(3), self.upgrade(socket, peer)) => result,
        };
        let (io, secure) = match upgraded {
            Err(_) => return increment(&counters.timeout_or_interrupted),
            Ok(Err(error)) => {
                if let Some(reason) = invalid_reason(counters, &error) {
                    increment(&counters.invalid);
                    increment(reason);
                } else {
                    increment(&counters.io_failure);
                }
                return;
            }
            Ok(Ok(None)) => return increment(&counters.rejected),
            Ok(Ok(Some(upgraded))) => upgraded,
        };
        increment(&counters.upgraded);
        let Ok(id) = self
            .ids
            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                if n == 0 { None } else { n.checked_add(1) }
            })
        else {
            return increment(&counters.post_upgrade_failure);
        };
        let alive = Arc::new(AtomicBool::new(true));
        let (output, writes) = tokio::sync::mpsc::channel(WRITE_QUEUE);
        if self
            .events
            .try_send(Event::Open {
                id,
                peer,
                secure,
                output: Output(output),
                alive: alive.clone(),
            })
            .is_err()
        {
            return increment(&counters.post_upgrade_failure);
        }
        let mut flow = Flow {
            id,
            peer,
            local,
            secure,
            alive,
            owner: self,
            reason: CloseReason::Shutdown,
        };
        flow.reason = tokio::select! {
            _ = shutdown.changed() => CloseReason::Shutdown,
            reason = flow.pump(io, writes) => reason,
        };
    }

    async fn upgrade(
        &self,
        socket: tokio::net::TcpStream,
        peer: SocketAddr,
    ) -> tungstenite::Result<Option<(Io<Sealed>, bool)>> {
        socket.set_nodelay(true)?;
        let io = ntex::rt::from_tcp_stream(socket.into_std()?, Default::default())?;
        let io = match &self.tls {
            Some(config) => ntex::server::rustls::accept(io, config.clone())
                .await?
                .seal(),
            None => io.seal(),
        };
        let request = match io.recv(&Upgrade::default()).await {
            Ok(Some(request)) => request,
            Ok(None) => return Err(ProtocolError::HandshakeIncomplete.into()),
            Err(Either::Left(error)) => return Err(error),
            Err(Either::Right(error)) => return Err(error.into()),
        };
        let secure = self.tls.is_some() || self.policy.forwarded_tls(peer.ip(), &request);
        let response = create_response(&request)?;
        let mut bytes = Vec::with_capacity(256);
        let accepted = match handshake(&request, response, &self.policy.origins) {
            Ok(resp) => {
                write_response(&mut bytes, &resp)?;
                true
            }
            Err(resp) => {
                write_response(&mut bytes, &resp)?;
                if let Some(body) = resp.body() {
                    bytes.extend_from_slice(body.as_bytes());
                }
                false
            }
        };
        io.encode_slice(&bytes)?;
        io.flush(true).await?;
        Ok(accepted.then_some((io, secure)))
    }
}

// Keep the strict HTTP upgrade parser (including canonical keys) while ntex
// owns buffering, TLS and the subsequent WebSocket frame stream.
#[derive(Default)]
pub(super) struct Upgrade {
    reads: Cell<usize>,
    previous: Cell<usize>,
}

impl Decoder for Upgrade {
    type Item = Request;
    type Error = tungstenite::Error;

    fn decode(&self, src: &mut BytesMut) -> tungstenite::Result<Option<Request>> {
        if src.len() == self.previous.get() {
            return Ok(None);
        }
        self.previous.set(src.len());
        let reads = self.reads.get() + 1;
        self.reads.set(reads);
        if src.len() > 65536 || reads > 512 || (reads > 64 && reads * 128 > src.len()) {
            return Err(tungstenite::Error::AttackAttempt);
        }
        match Request::try_parse(src)? {
            None => Ok(None),
            Some((size, request)) if size == src.len() => {
                src.clear();
                Ok(Some(request))
            }
            Some(_) => Err(ProtocolError::JunkAfterRequest.into()),
        }
    }

    fn decode_eof(&self, src: &mut BytesMut) -> tungstenite::Result<Option<Request>> {
        self.decode(src)?
            .map(Some)
            .ok_or_else(|| ProtocolError::HandshakeIncomplete.into())
    }
}

fn handshake(
    req: &Request,
    mut response: Response,
    origins: &[String],
) -> Result<Response, ErrorResponse> {
    let origin_headers = req.headers().get_all("origin");
    let origin_count = origin_headers.iter().count();
    let origin_valid = origin_count == 0
        || (origin_count == 1
            && req
                .headers()
                .get("origin")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| origins.iter().any(|allowed| allowed == v)));
    let valid = req.uri().path() == "/ws"
        && origin_valid
        && req.uri().query().is_none()
        && req
            .headers()
            .get_all("sec-websocket-protocol")
            .iter()
            .count()
            == 1
        && req
            .headers()
            .get("sec-websocket-protocol")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.split(',').any(|p| p.trim() == "sip"));
    if !valid {
        return Err(tungstenite::http::Response::builder()
            .status(StatusCode::BAD_REQUEST)
            .body(Some("SIP WebSocket protocol required".into()))
            .expect("static response"));
    }
    response
        .headers_mut()
        .insert("sec-websocket-protocol", HeaderValue::from_static("sip"));
    Ok(response)
}

/// The codec enforces sequencing, aggregate size and UTF-8 across fragments.
/// Only complete messages reach the SIP parser. Control frames bypass this buffer.
#[derive(Default)]
pub(super) struct Fragments {
    text: bool,
    bytes: Vec<u8>,
}

impl Fragments {
    pub(super) fn push(&mut self, item: ws::Item) -> Option<ws::Frame> {
        let last = matches!(item, ws::Item::Last(_));
        let chunk = match item {
            ws::Item::FirstText(b) => {
                self.text = true;
                b
            }
            ws::Item::FirstBinary(b) => {
                self.text = false;
                b
            }
            ws::Item::Continue(b) | ws::Item::Last(b) => b,
        };
        self.bytes.extend_from_slice(&chunk);
        last.then(|| {
            let data = std::mem::take(&mut self.bytes).into();
            if self.text {
                ws::Frame::Text(data)
            } else {
                ws::Frame::Binary(data)
            }
        })
    }
}

struct Flow<'a> {
    id: u64,
    peer: SocketAddr,
    local: Option<SocketAddr>,
    secure: bool,
    alive: Arc<AtomicBool>,
    owner: &'a Listener,
    reason: CloseReason,
}

impl Drop for Flow<'_> {
    fn drop(&mut self) {
        self.finish(self.reason);
        let _ = self.owner.events.try_send(Event::Closed { id: self.id });
    }
}

impl Flow<'_> {
    // Also runs on cancellation during a stalled write. Only this task clears liveness.
    fn finish(&self, reason: CloseReason) {
        if self.alive.load(Ordering::Acquire) {
            self.owner.counters.closed.record(reason);
            self.alive.store(false, Ordering::Release);
        }
    }

    async fn pump(
        &self,
        io: Io<Sealed>,
        mut writes: tokio::sync::mpsc::Receiver<Vec<u8>>,
    ) -> CloseReason {
        let codec = ws::Codec::new()
            .max_size(MAX_MESSAGE)
            .max_message_size(MAX_MESSAGE)
            .validate_utf8(true);
        let mut fragments = Fragments::default();
        let mut window = Instant::now();
        let mut frames = 0;
        let transport = if self.secure {
            ksip_observe::Transport::Wss
        } else {
            ksip_observe::Transport::Ws
        };
        let mut budget = WRITE_QUEUE;
        loop {
            if budget == 0 {
                tokio::task::yield_now().await;
                budget = WRITE_QUEUE;
            }
            budget -= 1;
            let frame = tokio::select! {
                bytes = writes.recv() => {
                    let Some(bytes) = bytes else {return CloseReason::OutputClosed};
                    let frame = match String::from_utf8(bytes) {
                        Ok(text) => ws::Message::Text(text.into()),
                        Err(e) => ws::Message::Binary(e.into_bytes().into()),
                    };
                    let observation = ksip_observe::enabled().then(|| frame.clone());
                    if !send(&io, &codec, frame).await {
                        ksip_observe::send_failed();
                        return CloseReason::WriteIo;
                    }
                    match observation {
                        Some(ws::Message::Text(text)) => ksip_observe::wire(false, transport, self.local, Some(self.peer), text.as_bytes()),
                        Some(ws::Message::Binary(data)) => ksip_observe::wire(false, transport, self.local, Some(self.peer), &data),
                        _ => (),
                    }
                    continue;
                }
                received = io.recv(&codec) => match received {
                    Ok(Some(frame)) => frame,
                    Ok(None) => return CloseReason::Abrupt,
                    Err(error) => return CloseReason::read_error(&error),
                }
            };
            if window.elapsed() >= Duration::from_secs(1) {
                window = Instant::now();
                frames = 0;
            }
            frames += 1;
            if frames > 100 {
                return CloseReason::RateLimit;
            }
            let frame = match frame {
                ws::Frame::Continuation(item) => match fragments.push(item) {
                    Some(frame) => frame,
                    None => continue,
                },
                frame => frame,
            };
            let reply = match frame {
                ws::Frame::Close(reason) => {
                    let closed = CloseReason::peer(reason.as_ref());
                    self.finish(closed);
                    let _ = send(&io, &codec, ws::Message::Close(reason)).await;
                    return closed;
                }
                ws::Frame::Ping(data) => ws::Message::Pong(data),
                ws::Frame::Pong(_) => continue,
                ws::Frame::Text(data) if data.as_ref() == b"\r\n" => continue,
                ws::Frame::Text(data) if data.as_ref() == b"\r\n\r\n" => {
                    ws::Message::Text("\r\n".into())
                }
                ws::Frame::Text(data) | ws::Frame::Binary(data) => {
                    let Ok(message) = SipMessage::parse_datagram(&data, &ParseLimits::default())
                    else {
                        return CloseReason::InvalidSip;
                    };
                    ksip_observe::received(transport, self.local, Some(self.peer), &message);
                    if self
                        .owner
                        .events
                        .try_send(Event::Message {
                            id: self.id,
                            peer: self.peer,
                            secure: self.secure,
                            message,
                        })
                        .is_err()
                    {
                        return CloseReason::EventQueue;
                    }
                    continue;
                }
                ws::Frame::Continuation(_) => return CloseReason::Protocol,
            };
            if !send(&io, &codec, reply).await {
                return CloseReason::WriteIo;
            }
        }
    }
}

async fn send(io: &Io<Sealed>, codec: &ws::Codec, message: ws::Message) -> bool {
    matches!(
        tokio::time::timeout(Duration::from_secs(3), io.send(message, codec)).await,
        Ok(Ok(()))
    )
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{Read, Write},
        sync::mpsc::TryRecvError,
    };
    use std::{net::TcpStream, sync::mpsc, time::Instant};
    use tungstenite::Message;
    use tungstenite::{client, client::IntoClientRequest, http::HeaderValue};

    const REQUEST: &str = "OPTIONS sip:test@example.invalid SIP/2.0\r\nVia: SIP/2.0/WS client.invalid;branch=z9hG4bK1\r\nFrom: <sip:a@example.invalid>;tag=1\r\nTo: <sip:b@example.invalid>\r\nCall-ID: one\r\nCSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n";
    #[test]
    fn forwarded_tls_requires_the_pinned_peer_and_one_secure_scheme() {
        let peer = "10.77.6.2".parse().unwrap();
        let mut policy = UpgradePolicy {
            origins: vec![],
            trusted_wss_proxy: Some(peer),
        };
        let mut req = Request::default();
        assert!(!policy.forwarded_tls(peer, &req));
        req.headers_mut()
            .insert("x-forwarded-proto", HeaderValue::from_static("https"));
        assert!(policy.forwarded_tls(peer, &req));
        // Traefik sends the WebSocket scheme for an upgraded request.
        req.headers_mut()
            .insert("x-forwarded-proto", HeaderValue::from_static("wss"));
        assert!(policy.forwarded_tls(peer, &req));
        assert!(!policy.forwarded_tls("10.77.6.3".parse().unwrap(), &req));
        policy.trusted_wss_proxy = None;
        assert!(!policy.forwarded_tls(peer, &req));
        policy.trusted_wss_proxy = Some(peer);
        req.headers_mut()
            .append("x-forwarded-proto", HeaderValue::from_static("http"));
        assert!(!policy.forwarded_tls(peer, &req));
        req.headers_mut()
            .insert("x-forwarded-proto", HeaderValue::from_static("http"));
        assert!(!policy.forwarded_tls(peer, &req));
    }

    #[test]
    fn browser_origins_require_explicit_exact_allowlist() {
        let request = Request::builder()
            .uri("/ws")
            .header("origin", "https://example.invalid")
            .header("sec-websocket-protocol", "sip")
            .body(())
            .unwrap();
        let response = || Response::builder().status(101).body(()).unwrap();
        assert!(handshake(&request, response(), &[]).is_err());
        assert!(handshake(&request, response(), &["https://example.invalid".into()]).is_ok());
        assert!(handshake(&request, response(), &["https://other.invalid".into()]).is_err());
    }
    fn connect(
        address: SocketAddr,
        protocol: bool,
    ) -> Result<tungstenite::WebSocket<TcpStream>, ()> {
        let mut request = format!("ws://{address}/ws").into_client_request().unwrap();
        if protocol {
            request
                .headers_mut()
                .insert("sec-websocket-protocol", HeaderValue::from_static("sip"));
        }
        let stream = TcpStream::connect(address).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        client(request, stream).map(|v| v.0).map_err(|_| ())
    }

    struct CloseFixture {
        server: Server,
        stop: Arc<AtomicBool>,
        client: tungstenite::WebSocket<TcpStream>,
        output: Option<Output>,
        alive: Arc<AtomicBool>,
        events: mpsc::Receiver<Event>,
    }

    impl CloseFixture {
        fn open(capacity: usize) -> Self {
            let stop = Arc::new(AtomicBool::new(false));
            let (tx, events) = mpsc::sync_channel(capacity);
            let server = Server::start(
                "127.0.0.1:0".parse().unwrap(),
                None,
                Arc::new(AtomicU64::new(1)),
                tx,
                stop.clone(),
            )
            .unwrap();
            let client = connect(server.local_addr(), true).unwrap();
            let (output, alive) = match events.recv_timeout(Duration::from_secs(2)).unwrap() {
                Event::Open { output, alive, .. } => (Some(output), alive),
                _ => panic!("expected open"),
            };
            Self {
                server,
                stop,
                client,
                output,
                alive,
                events,
            }
        }

        fn wait_closed(&self) -> CloseSnapshot {
            let deadline = Instant::now() + Duration::from_secs(2);
            while self.alive.load(Ordering::Acquire) && Instant::now() < deadline {
                thread::yield_now();
            }
            assert!(!self.alive.load(Ordering::Acquire));
            let snapshot = self.server.handshake_snapshot();
            assert_eq!(snapshot.accepted, 1);
            assert_eq!(snapshot.upgraded, 1);
            assert_eq!(snapshot.invalid, 0);
            assert_eq!(snapshot.rejected, 0);
            assert_eq!(snapshot.io_failure, 0);
            assert_eq!(snapshot.other_failure, 0);
            assert_eq!(snapshot.post_upgrade_failure, 0);
            snapshot.closed
        }

        fn finish(self) -> HandshakeSnapshot {
            self.stop.store(true, Ordering::Release);
            self.server.join_with_snapshot().unwrap()
        }
    }

    #[test]
    fn established_peer_close_codes_are_counted_once_and_listener_local() {
        use tungstenite::protocol::{CloseFrame, frame::coding::CloseCode};
        let untouched = CloseFixture::open(4);
        for (code, expected) in [
            (
                None,
                CloseSnapshot {
                    peer_normal: 1,
                    ..CloseSnapshot::default()
                },
            ),
            (
                Some(CloseCode::Normal),
                CloseSnapshot {
                    peer_normal: 1,
                    ..CloseSnapshot::default()
                },
            ),
            (
                Some(CloseCode::Protocol),
                CloseSnapshot {
                    peer_protocol: 1,
                    ..CloseSnapshot::default()
                },
            ),
            (
                Some(CloseCode::Policy),
                CloseSnapshot {
                    peer_other: 1,
                    ..CloseSnapshot::default()
                },
            ),
        ] {
            let mut fixture = CloseFixture::open(4);
            fixture
                .client
                .close(code.map(|code| CloseFrame {
                    code,
                    reason: "synthetic private reason".into(),
                }))
                .unwrap();
            assert_eq!(fixture.wait_closed(), expected);
            let Message::Close(reply) = fixture.client.read().unwrap() else {
                panic!("expected peer-close reply");
            };
            assert_eq!(reply.map(|frame| frame.code), code);
            assert_eq!(fixture.finish().closed, expected);
            assert_eq!(
                untouched.server.handshake_snapshot().closed,
                CloseSnapshot::default()
            );
        }
        assert_eq!(
            untouched.finish().closed,
            CloseSnapshot {
                shutdown: 1,
                ..CloseSnapshot::default()
            }
        );
    }

    #[test]
    fn queued_output_is_ordered_while_the_peer_is_silent() {
        let mut fixture = CloseFixture::open(4);
        let output = fixture.output.as_ref().unwrap();
        assert_eq!(output.try_send(Vec::new()), Err(WriteError::InvalidMessage));
        for i in 0..WRITE_QUEUE {
            let request = REQUEST.replace("Call-ID: one", &format!("Call-ID: call-{i}"));
            output.try_send(request.into_bytes()).unwrap();
        }
        for i in 0..WRITE_QUEUE {
            let text = fixture.client.read().unwrap().into_text().unwrap();
            assert!(text.contains(&format!("Call-ID: call-{i}\r\n")));
        }
        fixture.client.send(Message::Text(REQUEST.into())).unwrap();
        assert!(matches!(
            fixture.events.recv_timeout(Duration::from_secs(2)).unwrap(),
            Event::Message { .. }
        ));
        assert_eq!(fixture.finish().closed.shutdown, 1);
    }

    #[test]
    fn established_empty_output_queue_and_read_timeout_are_not_terminations() {
        let mut fixture = CloseFixture::open(4);
        // Multiple native 30ms read timeouts and empty output polls must keep the flow live.
        thread::sleep(Duration::from_millis(120));
        assert!(fixture.alive.load(Ordering::Acquire));
        assert_eq!(
            fixture.server.handshake_snapshot().closed,
            CloseSnapshot::default()
        );
        fixture.client.send(Message::Text(REQUEST.into())).unwrap();
        assert!(matches!(
            fixture.events.recv_timeout(Duration::from_secs(2)).unwrap(),
            Event::Message { .. }
        ));
        assert_eq!(
            fixture.finish().closed,
            CloseSnapshot {
                shutdown: 1,
                ..CloseSnapshot::default()
            }
        );
    }

    #[test]
    fn established_output_disconnect_and_invalid_sip_are_separate() {
        let mut fixture = CloseFixture::open(4);
        drop(fixture.output.take());
        let expected = CloseSnapshot {
            output_closed: 1,
            ..CloseSnapshot::default()
        };
        assert_eq!(fixture.wait_closed(), expected);
        assert_eq!(fixture.finish().closed, expected);

        let mut fixture = CloseFixture::open(4);
        fixture
            .client
            .send(Message::Text("invalid SIP".into()))
            .unwrap();
        let expected = CloseSnapshot {
            invalid_sip: 1,
            ..CloseSnapshot::default()
        };
        assert_eq!(fixture.wait_closed(), expected);
        assert_eq!(fixture.finish().closed, expected);
    }

    #[test]
    fn fragmented_sip_accepts_interleaved_ping_and_split_utf8() {
        use tungstenite::protocol::frame::{
            Frame,
            coding::{Data, OpCode},
        };
        let mut fixture = CloseFixture::open(4);
        let text = REQUEST.replace("Call-ID:", "Subject: café\r\nCall-ID:");
        let split = text.find('é').unwrap() + 1;
        let (first, last) = text.as_bytes().split_at(split);
        fixture
            .client
            .send(Message::Frame(Frame::message(
                first.to_vec(),
                OpCode::Data(Data::Text),
                false,
            )))
            .unwrap();
        fixture.client.send(Message::Ping(vec![7].into())).unwrap();
        assert_eq!(
            fixture.client.read().unwrap(),
            Message::Pong(vec![7].into())
        );
        assert!(matches!(
            fixture.events.try_recv(),
            Err(TryRecvError::Empty)
        ));
        fixture
            .client
            .send(Message::Frame(Frame::message(
                last.to_vec(),
                OpCode::Data(Data::Continue),
                true,
            )))
            .unwrap();
        assert!(matches!(
            fixture.events.recv_timeout(Duration::from_secs(2)),
            Ok(Event::Message { id: 1, .. })
        ));
        assert_eq!(fixture.finish().closed.shutdown, 1);
    }

    #[test]
    fn large_binary_sip_round_trips_and_fragment_overflow_closes() {
        use tungstenite::protocol::frame::{
            Frame,
            coding::{Data, OpCode},
        };
        let mut fixture = CloseFixture::open(4);
        let body = ParseLimits::default().max_body_bytes;
        let mut bytes = REQUEST
            .replace("Length: 0", &format!("Length: {body}"))
            .into_bytes();
        bytes.resize(bytes.len() + body, 0xff);
        fixture
            .client
            .send(Message::Binary(bytes.clone().into()))
            .unwrap();
        assert!(matches!(
            fixture.events.recv_timeout(Duration::from_secs(2)),
            Ok(Event::Message { id: 1, .. })
        ));
        fixture
            .output
            .as_ref()
            .unwrap()
            .try_send(bytes.clone())
            .unwrap();
        assert_eq!(
            fixture.client.read().unwrap(),
            Message::Binary(bytes.into())
        );
        for (op, last) in [(Data::Binary, false), (Data::Continue, true)] {
            fixture
                .client
                .send(Message::Frame(Frame::message(
                    vec![0; 32768],
                    OpCode::Data(op),
                    last,
                )))
                .unwrap();
        }
        assert_eq!(fixture.wait_closed().capacity, 1);
        assert_eq!(fixture.finish().closed.capacity, 1);
    }

    #[test]
    fn established_local_protocol_capacity_and_abrupt_eof_are_separate() {
        // Raw unmasked and oversized frame headers exercise the server codec.
        for (bytes, expected) in [
            (
                vec![0x81, 0x00],
                CloseSnapshot {
                    protocol: 1,
                    ..CloseSnapshot::default()
                },
            ),
            (
                vec![0x82, 0xff, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0],
                CloseSnapshot {
                    capacity: 1,
                    ..CloseSnapshot::default()
                },
            ),
        ] {
            let mut fixture = CloseFixture::open(4);
            fixture.client.get_mut().write_all(&bytes).unwrap();
            assert_eq!(fixture.wait_closed(), expected);
            assert_eq!(fixture.finish().closed, expected);
        }

        let fixture = CloseFixture::open(4);
        fixture
            .client
            .get_ref()
            .shutdown(std::net::Shutdown::Both)
            .unwrap();
        let expected = CloseSnapshot {
            abrupt: 1,
            ..CloseSnapshot::default()
        };
        assert_eq!(fixture.wait_closed(), expected);
        assert_eq!(fixture.finish().closed, expected);
    }

    #[test]
    fn established_queue_failure_counts_even_when_closed_event_is_dropped() {
        let mut fixture = CloseFixture::open(1);
        fixture.client.send(Message::Text(REQUEST.into())).unwrap();
        fixture.client.send(Message::Text(REQUEST.into())).unwrap();
        let expected = CloseSnapshot {
            event_queue: 1,
            ..CloseSnapshot::default()
        };
        assert_eq!(fixture.wait_closed(), expected);
        fixture.stop.store(true, Ordering::Release);
        assert_eq!(
            fixture.server.join_with_snapshot().unwrap().closed,
            expected
        );
        assert!(matches!(
            fixture.events.try_recv().unwrap(),
            Event::Message { .. }
        ));
        assert!(matches!(
            fixture.events.try_recv(),
            Err(TryRecvError::Disconnected)
        ));
    }

    #[test]
    fn established_rate_limit_counts_once() {
        let mut fixture = CloseFixture::open(4);
        // Single-CRLF keepalives need no response and do not consume the event queue.
        let frames = [0x81, 0x82, 0, 0, 0, 0, b'\r', b'\n'].repeat(101);
        fixture.client.get_mut().write_all(&frames).unwrap();
        let expected = CloseSnapshot {
            rate_limit: 1,
            ..CloseSnapshot::default()
        };
        assert_eq!(fixture.wait_closed(), expected);
        assert_eq!(fixture.finish().closed, expected);
    }

    #[test]
    fn dart_style_upgrades_accept_shuffled_fragmented_headers() {
        let stop = Arc::new(AtomicBool::new(false));
        let (tx, rx) = mpsc::sync_channel(16);
        let server = Server::start(
            "127.0.0.1:0".parse().unwrap(),
            None,
            Arc::new(AtomicU64::new(1)),
            tx,
            stop.clone(),
        )
        .unwrap();
        let mut seed = 0x4b534950_u32;
        let mut random = || {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            seed
        };
        for attempt in 0..64 {
            // Dart's dart:io client adds Cache-Control and, by default, an
            // extension offer. No Origin is sent unless the caller supplies one.
            let host = format!("host: {}\r\n", server.local_addr());
            let mut headers = vec![
                host.as_str(),
                "connection: Upgrade\r\n",
                "upgrade: websocket\r\n",
                "sec-websocket-key: dGhlIHNhbXBsZSBub25jZQ==\r\n",
                "sec-websocket-version: 13\r\n",
                "sec-websocket-protocol: sip\r\n",
                "cache-control: no-cache\r\n",
                "sec-websocket-extensions: permessage-deflate; client_max_window_bits\r\n",
                "user-agent: Dart/3.0 (dart:io)\r\n",
            ];
            for i in (1..headers.len()).rev() {
                let j = random() as usize % (i + 1);
                headers.swap(i, j);
            }
            let wire = format!("GET /ws HTTP/1.1\r\n{}\r\n", headers.concat());
            let mut stream = TcpStream::connect(server.local_addr()).unwrap();
            stream.set_nodelay(true).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let mut pos = 0;
            let mut delayed = false;
            while pos < wire.len() {
                let end = (pos + 1 + random() as usize % 17).min(wire.len());
                stream.write_all(&wire.as_bytes()[pos..end]).unwrap();
                pos = end;
                if attempt == 0 && !delayed {
                    delayed = true;
                    thread::sleep(Duration::from_millis(1200));
                }
                if attempt % 4 == 0 {
                    thread::sleep(Duration::from_micros(500));
                }
            }
            let mut response = Vec::new();
            while !response.ends_with(b"\r\n\r\n") && response.len() < 8192 {
                let mut byte = [0_u8; 1];
                assert_eq!(
                    stream.read(&mut byte).unwrap(),
                    1,
                    "EOF in upgrade response at attempt {attempt}"
                );
                response.push(byte[0]);
            }
            let response = String::from_utf8(response).unwrap().to_ascii_lowercase();
            assert!(
                response.starts_with("http/1.1 101 "),
                "attempt {attempt}: {response}"
            );
            assert!(response.contains("sec-websocket-accept: s3pplmbitxaq9kygzzhzrbk+xoo=\r\n"));
            assert!(response.contains("sec-websocket-protocol: sip\r\n"));
            assert!(matches!(
                rx.recv_timeout(Duration::from_secs(2)).unwrap(),
                Event::Open { .. }
            ));
            drop(stream);
            assert!(matches!(
                rx.recv_timeout(Duration::from_secs(2)).unwrap(),
                Event::Closed { .. }
            ));
        }
        let counters = server.handshake_snapshot();
        assert_eq!(counters.accepted, 64);
        assert_eq!(counters.upgraded, 64);
        assert_eq!(counters.rejected, 0);
        assert_eq!(counters.timeout_or_interrupted, 0);
        stop.store(true, Ordering::Release);
        server.join();
    }

    #[test]
    fn shutdown_accounts_for_every_pending_upgrade_without_waiting_for_the_deadline() {
        let stop = Arc::new(AtomicBool::new(false));
        let (tx, _rx) = mpsc::sync_channel(1);
        let server = Server::start(
            "127.0.0.1:0".parse().unwrap(),
            None,
            Arc::new(AtomicU64::new(1)),
            tx,
            stop.clone(),
        )
        .unwrap();
        let clients: Vec<_> = (0..8)
            .map(|_| TcpStream::connect(server.local_addr()).unwrap())
            .collect();
        let deadline = Instant::now() + Duration::from_secs(2);
        while server.handshake_snapshot().accepted != clients.len() as u64 {
            assert!(Instant::now() < deadline);
            thread::yield_now();
        }
        stop.store(true, Ordering::Release);
        let snapshot = server.join_with_snapshot().unwrap();
        assert_eq!(snapshot.timeout_or_interrupted, clients.len() as u64);
        assert_eq!(snapshot.closed, CloseSnapshot::default());
    }

    #[test]
    fn incomplete_upgrade_closes_at_bounded_deadline() {
        let stop = Arc::new(AtomicBool::new(false));
        let (tx, rx) = mpsc::sync_channel(4);
        let server = Server::start(
            "127.0.0.1:0".parse().unwrap(),
            None,
            Arc::new(AtomicU64::new(1)),
            tx,
            stop.clone(),
        )
        .unwrap();
        let mut stream = TcpStream::connect(server.local_addr()).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let started = Instant::now();
        stream
            .write_all(b"GET /ws HTTP/1.1\r\nHost: localhost\r\n")
            .unwrap();
        let mut byte = [0_u8; 1];
        assert_eq!(stream.read(&mut byte).unwrap(), 0);
        assert!(started.elapsed() >= Duration::from_millis(2500));
        assert!(matches!(rx.try_recv(), Err(mpsc::TryRecvError::Empty)));
        let counters = server.handshake_snapshot();
        assert_eq!(counters.accepted, 1);
        assert_eq!(counters.timeout_or_interrupted, 1);
        assert_eq!(counters.upgraded, 0);
        stop.store(true, Ordering::Release);
        server.join();
    }

    #[test]
    fn missing_sip_subprotocol_returns_complete_bad_request() {
        let stop = Arc::new(AtomicBool::new(false));
        let (tx, _rx) = mpsc::sync_channel(4);
        let server = Server::start(
            "127.0.0.1:0".parse().unwrap(),
            None,
            Arc::new(AtomicU64::new(1)),
            tx,
            stop.clone(),
        )
        .unwrap();
        let mut stream = TcpStream::connect(server.local_addr()).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        stream.write_all(b"GET /ws HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n").unwrap();
        let mut response = Vec::new();
        while !response.ends_with(b"\r\n\r\n") && response.len() < 8192 {
            let mut byte = [0_u8; 1];
            assert_eq!(
                stream.read(&mut byte).unwrap(),
                1,
                "EOF before HTTP headers completed"
            );
            response.push(byte[0]);
        }
        assert!(response.starts_with(b"HTTP/1.1 400 "));
        let deadline = Instant::now() + Duration::from_secs(2);
        while server.handshake_snapshot().rejected == 0 && Instant::now() < deadline {
            thread::yield_now();
        }
        let counters = server.handshake_snapshot();
        assert_eq!(counters.accepted, 1);
        assert_eq!(counters.rejected, 1);
        assert_eq!(counters.upgraded, 0);
        stop.store(true, Ordering::Release);
        server.join();
    }

    #[test]
    fn handshake_counters_are_saturating_and_listener_local() {
        let max = AtomicU64::new(u64::MAX);
        increment(&max);
        assert_eq!(max.load(Ordering::Relaxed), u64::MAX);
        let stop = Arc::new(AtomicBool::new(false));
        let (tx, rx) = mpsc::sync_channel(4);
        let first = Server::start(
            "127.0.0.1:0".parse().unwrap(),
            None,
            Arc::new(AtomicU64::new(1)),
            tx,
            stop.clone(),
        )
        .unwrap();
        let (tx, _rx) = mpsc::sync_channel(4);
        let second = Server::start(
            "127.0.0.1:0".parse().unwrap(),
            None,
            Arc::new(AtomicU64::new(1)),
            tx,
            stop.clone(),
        )
        .unwrap();
        let client = connect(first.local_addr(), true).unwrap();
        assert!(matches!(
            rx.recv_timeout(Duration::from_secs(2)).unwrap(),
            Event::Open { .. }
        ));
        assert_eq!(first.handshake_snapshot().upgraded, 1);
        assert_eq!(second.handshake_snapshot(), HandshakeSnapshot::default());
        drop(client);
        stop.store(true, Ordering::Release);
        first.join();
        second.join();
    }

    #[test]
    fn malformed_upgrade_is_counted_without_request_data() {
        let stop = Arc::new(AtomicBool::new(false));
        let (tx, _rx) = mpsc::sync_channel(4);
        let server = Server::start(
            "127.0.0.1:0".parse().unwrap(),
            None,
            Arc::new(AtomicU64::new(1)),
            tx,
            stop.clone(),
        )
        .unwrap();
        let mut stream = TcpStream::connect(server.local_addr()).unwrap();
        stream.write_all(b"POST /ws HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: sip\r\n\r\n").unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        while server.handshake_snapshot().invalid == 0 && Instant::now() < deadline {
            thread::yield_now();
        }
        let counters = server.handshake_snapshot();
        assert_eq!(counters.accepted, 1);
        assert_eq!(counters.invalid, 1);
        assert_eq!(counters.invalid_other, 1);
        assert_eq!(counters.rejected, 0);
        assert_eq!(counters.upgraded, 0);
        stop.store(true, Ordering::Release);
        server.join();
    }

    #[test]
    fn invalid_handshake_reasons_are_static_and_exhaustive_for_known_variants() {
        use tungstenite::error::{CapacityError, ProtocolError};
        let counters = HandshakeCounters::default();
        let cases = [
            (
                tungstenite::Error::Protocol(ProtocolError::InvalidSecWebSocketKey),
                &counters.invalid_key,
            ),
            (
                tungstenite::Error::Protocol(ProtocolError::MissingConnectionUpgradeHeader),
                &counters.invalid_missing_headers,
            ),
            (
                tungstenite::Error::Protocol(ProtocolError::MissingUpgradeWebSocketHeader),
                &counters.invalid_missing_headers,
            ),
            (
                tungstenite::Error::Protocol(ProtocolError::MissingSecWebSocketVersionHeader),
                &counters.invalid_missing_headers,
            ),
            (
                tungstenite::Error::Protocol(ProtocolError::MissingSecWebSocketKey),
                &counters.invalid_missing_headers,
            ),
            (
                tungstenite::Error::Protocol(ProtocolError::InvalidHeader(Box::new(
                    tungstenite::http::header::HOST,
                ))),
                &counters.invalid_missing_headers,
            ),
            (
                tungstenite::Error::Protocol(ProtocolError::HandshakeIncomplete),
                &counters.invalid_incomplete,
            ),
            (
                tungstenite::Error::Protocol(ProtocolError::JunkAfterRequest),
                &counters.invalid_junk,
            ),
            (
                tungstenite::Error::Protocol(ProtocolError::WrongHttpMethod),
                &counters.invalid_other,
            ),
            (
                tungstenite::Error::Capacity(CapacityError::TooManyHeaders),
                &counters.invalid_capacity,
            ),
            (tungstenite::Error::AttackAttempt, &counters.invalid_attack),
            (
                tungstenite::Error::Utf8(String::new()),
                &counters.invalid_utf8,
            ),
        ];
        for (error, expected) in cases {
            assert!(std::ptr::eq(
                invalid_reason(&counters, &error).unwrap(),
                expected
            ));
        }
        let format_error: tungstenite::Error =
            tungstenite::http::HeaderValue::from_str("bad\nvalue")
                .unwrap_err()
                .into();
        assert!(std::ptr::eq(
            invalid_reason(&counters, &format_error).unwrap(),
            &counters.invalid_http_format
        ));
        assert!(
            invalid_reason(
                &counters,
                &tungstenite::Error::Io(io::Error::other("synthetic"))
            )
            .is_none()
        );
    }

    #[test]
    fn malformed_http_and_early_eof_are_distinguished() {
        use std::net::Shutdown;
        let stop = Arc::new(AtomicBool::new(false));
        let (tx, _rx) = mpsc::sync_channel(4);
        let server = Server::start(
            "127.0.0.1:0".parse().unwrap(),
            None,
            Arc::new(AtomicU64::new(1)),
            tx,
            stop.clone(),
        )
        .unwrap();
        let mut malformed = TcpStream::connect(server.local_addr()).unwrap();
        malformed
            .write_all(b"GET /ws HTTP/1.1\r\nBad Header: x\r\n\r\n")
            .unwrap();
        let mut incomplete = TcpStream::connect(server.local_addr()).unwrap();
        incomplete
            .write_all(b"GET /ws HTTP/1.1\r\nHost: localhost\r\n")
            .unwrap();
        incomplete.shutdown(Shutdown::Write).unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        while (server.handshake_snapshot().invalid_http_parse < 1
            || server.handshake_snapshot().invalid_incomplete < 1)
            && Instant::now() < deadline
        {
            thread::yield_now();
        }
        let snapshot = server.handshake_snapshot();
        assert_eq!(snapshot.invalid_http_parse, 1);
        assert_eq!(snapshot.invalid_incomplete, 1);
        assert_eq!(snapshot.invalid, 2);
        stop.store(true, Ordering::Release);
        server.join();
    }

    #[test]
    fn canonical_websocket_keys_pass_and_noncanonical_lowercase_keys_fail() {
        let stop = Arc::new(AtomicBool::new(false));
        let (tx, rx) = mpsc::sync_channel(8);
        let server = Server::start(
            "127.0.0.1:0".parse().unwrap(),
            None,
            Arc::new(AtomicU64::new(1)),
            tx,
            stop.clone(),
        )
        .unwrap();
        let request = |key: &str| {
            format!(
                "GET /ws HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: sip\r\n\r\n"
            )
        };
        // For sixteen decoded bytes, the last Base64 character is A, Q, g or w.
        for suffix in ['A', 'Q', 'g', 'w'] {
            let key = format!("{}{suffix}==", "A".repeat(21));
            let mut stream = TcpStream::connect(server.local_addr()).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            stream.write_all(request(&key).as_bytes()).unwrap();
            let mut response = Vec::new();
            while !response.ends_with(b"\r\n\r\n") && response.len() < 8192 {
                let mut byte = [0];
                assert_eq!(stream.read(&mut byte).unwrap(), 1);
                response.push(byte[0]);
            }
            assert!(response.starts_with(b"HTTP/1.1 101 "));
            assert!(matches!(
                rx.recv_timeout(Duration::from_secs(2)).unwrap(),
                Event::Open { .. }
            ));
            drop(stream);
            assert!(matches!(
                rx.recv_timeout(Duration::from_secs(2)).unwrap(),
                Event::Closed { .. }
            ));
        }
        for suffix in ['A', 'Q'] {
            let key = format!("{}{suffix}==", "A".repeat(21)).to_ascii_lowercase();
            let mut stream = TcpStream::connect(server.local_addr()).unwrap();
            stream.write_all(request(&key).as_bytes()).unwrap();
        }
        let deadline = Instant::now() + Duration::from_secs(2);
        while server.handshake_snapshot().invalid_key < 2 && Instant::now() < deadline {
            thread::yield_now();
        }
        let snapshot = server.handshake_snapshot();
        assert_eq!(snapshot.upgraded, 4);
        assert_eq!(snapshot.invalid, 2);
        assert_eq!(snapshot.invalid_key, 2);
        stop.store(true, Ordering::Release);
        server.join();
    }

    #[test]
    fn full_open_event_queue_is_counted_after_upgrade() {
        let stop = Arc::new(AtomicBool::new(false));
        let (tx, _rx) = mpsc::sync_channel(0);
        let server = Server::start(
            "127.0.0.1:0".parse().unwrap(),
            None,
            Arc::new(AtomicU64::new(1)),
            tx,
            stop.clone(),
        )
        .unwrap();
        let client = connect(server.local_addr(), true).unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        while server.handshake_snapshot().post_upgrade_failure == 0 && Instant::now() < deadline {
            thread::yield_now();
        }
        let counters = server.handshake_snapshot();
        assert_eq!(counters.accepted, 1);
        assert_eq!(counters.upgraded, 1);
        assert_eq!(counters.post_upgrade_failure, 1);
        assert_eq!(counters.closed, CloseSnapshot::default());
        drop(client);
        stop.store(true, Ordering::Release);
        server.join();
    }

    #[test]
    fn worker_capacity_transition_is_counted_once_while_saturated() {
        let stop = Arc::new(AtomicBool::new(false));
        let (tx, _rx) = mpsc::sync_channel(4);
        let server = Server::start(
            "127.0.0.1:0".parse().unwrap(),
            None,
            Arc::new(AtomicU64::new(1)),
            tx,
            stop.clone(),
        )
        .unwrap();
        let connections = (0..MAX_CONNECTIONS)
            .map(|_| TcpStream::connect(server.local_addr()).unwrap())
            .collect::<Vec<_>>();
        let deadline = Instant::now() + Duration::from_secs(2);
        while server.handshake_snapshot().capacity_saturation == 0 && Instant::now() < deadline {
            thread::yield_now();
        }
        let snapshot = server.handshake_snapshot();
        assert_eq!(snapshot.accepted, MAX_CONNECTIONS as u64);
        assert_eq!(snapshot.capacity_saturation, 1);
        thread::sleep(Duration::from_millis(40));
        assert_eq!(server.handshake_snapshot().capacity_saturation, 1);
        drop(connections);
        stop.store(true, Ordering::Release);
        server.join();
    }
    #[test]
    fn native_wire_affinity_keepalive_and_disconnect() {
        let stop = Arc::new(AtomicBool::new(false));
        let (tx, rx) = mpsc::sync_channel(16);
        let server = Server::start(
            "127.0.0.1:0".parse().unwrap(),
            None,
            Arc::new(AtomicU64::new(1)),
            tx,
            stop.clone(),
        )
        .unwrap();
        assert!(connect(server.local_addr(), false).is_err());
        let mut one = connect(server.local_addr(), true).unwrap();
        let (id, output, alive) = match rx.recv_timeout(Duration::from_secs(2)).unwrap() {
            Event::Open {
                id,
                output,
                alive,
                secure,
                ..
            } => {
                assert!(!secure);
                (id, output, alive)
            }
            _ => panic!("expected open"),
        };
        let mut two = connect(server.local_addr(), true).unwrap();
        let (id2, _output2) = match rx.recv_timeout(Duration::from_secs(2)).unwrap() {
            Event::Open { id, output, .. } => (id, output),
            _ => panic!("expected open"),
        };
        assert_ne!(id, id2);
        one.send(Message::Text("\r\n\r\n".into())).unwrap();
        assert_eq!(one.read().unwrap().into_text().unwrap().as_str(), "\r\n");
        one.send(Message::Text(REQUEST.into())).unwrap();
        match rx.recv_timeout(Duration::from_secs(2)).unwrap() {
            Event::Message { id: received, .. } => assert_eq!(received, id),
            _ => panic!("expected message"),
        }
        output.try_send(REQUEST.as_bytes().to_vec()).unwrap();
        assert_eq!(one.read().unwrap().into_text().unwrap().as_str(), REQUEST);
        two.close(None).unwrap();
        one.close(None).unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        while alive.load(Ordering::Acquire) && Instant::now() < deadline {
            thread::yield_now();
        }
        assert!(!alive.load(Ordering::Acquire));
        stop.store(true, Ordering::Release);
        server.join();
    }

    #[test]
    fn overloaded_events_close_flow_and_clear_liveness() {
        let stop = Arc::new(AtomicBool::new(false));
        let (tx, rx) = mpsc::sync_channel(1);
        let server = Server::start(
            "127.0.0.1:0".parse().unwrap(),
            None,
            Arc::new(AtomicU64::new(1)),
            tx,
            stop.clone(),
        )
        .unwrap();
        let mut client = connect(server.local_addr(), true).unwrap();
        let (output, alive) = match rx.recv_timeout(Duration::from_secs(2)).unwrap() {
            Event::Open { output, alive, .. } => (output, alive),
            _ => panic!("expected open"),
        };
        client.send(Message::Text(REQUEST.into())).unwrap();
        client.send(Message::Text(REQUEST.into())).unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        while alive.load(Ordering::Acquire) && Instant::now() < deadline {
            thread::yield_now();
        }
        assert!(!alive.load(Ordering::Acquire));
        drop(output);
        stop.store(true, Ordering::Release);
        server.join();
    }

    #[test]
    #[allow(deprecated)] // The workspace pins the ring provider.
    fn wss_real_wire_uses_verified_tls_and_sip_subprotocol() {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject};
        let cert_bytes = include_bytes!("../../../lab/ws-native/test-cert.pem");
        let key_bytes = include_bytes!("../../../lab/ws-native/test-key.pem");
        let cert = CertificateDer::from_pem_slice(cert_bytes).unwrap();
        let key = PrivateKeyDer::from_pem_slice(key_bytes).unwrap();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let server_tls = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.clone()], key)
            .unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert).unwrap();
        let client_tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let stop = Arc::new(AtomicBool::new(false));
        let (tx, rx) = mpsc::sync_channel(8);
        let server = Server::start(
            "127.0.0.1:0".parse().unwrap(),
            Some(Arc::new(server_tls)),
            Arc::new(AtomicU64::new(1)),
            tx,
            stop.clone(),
        )
        .unwrap();
        let tcp = TcpStream::connect(server.local_addr()).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let connection = rustls::ClientConnection::new(
            Arc::new(client_tls),
            ServerName::try_from("localhost").unwrap().to_owned(),
        )
        .unwrap();
        let tls = rustls::StreamOwned::new(connection, tcp);
        let mut request = format!("wss://localhost:{}/ws", server.local_addr().port())
            .into_client_request()
            .unwrap();
        request
            .headers_mut()
            .insert("sec-websocket-protocol", HeaderValue::from_static("sip"));
        let (mut socket, response) = client(request, tls).unwrap();
        assert_eq!(response.headers()["sec-websocket-protocol"], "sip");
        let output = match rx.recv_timeout(Duration::from_secs(2)).unwrap() {
            Event::Open { secure, output, .. } => {
                assert!(secure);
                output
            }
            _ => panic!("expected open"),
        };
        socket.send(Message::Text(REQUEST.into())).unwrap();
        assert!(matches!(
            rx.recv_timeout(Duration::from_secs(2)).unwrap(),
            Event::Message { secure: true, .. }
        ));
        output.try_send(REQUEST.as_bytes().to_vec()).unwrap();
        assert_eq!(
            socket.read().unwrap().into_text().unwrap().as_str(),
            REQUEST
        );
        stop.store(true, Ordering::Release);
        server.join();
    }
}
