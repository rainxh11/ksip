//! Bounded TCP connections and mutually authenticated TLS.
//!
//! Client connections verify the server name against an explicit trust store;
//! server connections require a client certificate from an explicit trust
//! store. No insecure certificate verifier or implicit trust store is provided.
use crate::framing::{FrameError, StreamDecoder, StreamEvent};
use ksip_sip::ParseLimits;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection, StreamOwned,
};
use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub max_connections: usize,
    pub read_timeout: Duration,
    pub write_timeout: Duration,
    pub handshake_timeout: Duration,
    pub max_write_bytes: usize,
    pub max_buffer_bytes: usize,
    pub max_events: usize,
    pub parse: ParseLimits,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            max_connections: 128,
            read_timeout: Duration::from_secs(5),
            write_timeout: Duration::from_secs(5),
            handshake_timeout: Duration::from_secs(5),
            max_write_bytes: 65_535,
            max_buffer_bytes: 131_070,
            max_events: 32,
            parse: ParseLimits::default(),
        }
    }
}
impl Limits {
    pub fn validate(&self) -> io::Result<()> {
        if self.max_connections == 0
            || self.max_connections > 4096
            || self.read_timeout.is_zero()
            || self.write_timeout.is_zero()
            || self.handshake_timeout.is_zero()
            || self.max_write_bytes == 0
            || self.max_write_bytes > self.parse.max_message_bytes
        {
            return Err(invalid("invalid connection limits"));
        }
        StreamDecoder::new(self.parse, self.max_buffer_bytes, self.max_events)
            .map_err(frame_error)?;
        Ok(())
    }
}
fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}
fn frame_error(error: FrameError) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("stream framing: {error:?}"),
    )
}
fn security_error(error: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, error.to_string())
}

/// Shared connection admission. Permits are released automatically on drop.
pub struct Admission {
    active: Arc<AtomicUsize>,
    max: usize,
}
impl Admission {
    pub fn new(max: usize) -> io::Result<Self> {
        if max == 0 || max > 4096 {
            return Err(invalid("invalid admission limit"));
        }
        Ok(Self {
            active: Arc::new(AtomicUsize::new(0)),
            max,
        })
    }
    pub fn active(&self) -> usize {
        self.active.load(Ordering::Acquire)
    }
    /// Reserve one connection slot before spawning or accepting work.
    pub fn acquire(&self) -> io::Result<Permit> {
        self.active
            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < self.max).then_some(n + 1)
            })
            .map_err(|_| io::Error::new(io::ErrorKind::WouldBlock, "connection limit reached"))?;
        Ok(Permit(Arc::clone(&self.active)))
    }
}
/// RAII admission reservation. Dropping it releases the connection slot.
pub struct Permit(Arc<AtomicUsize>);
impl Drop for Permit {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// A nonblocking acceptor: `accept` returns `None` if no client is waiting.
pub struct Listener {
    listener: TcpListener,
    limits: Limits,
    admission: Admission,
}
impl Listener {
    pub fn bind(addr: SocketAddr, limits: Limits) -> io::Result<Self> {
        limits.validate()?;
        let listener = TcpListener::bind(addr)?;
        listener.set_nonblocking(true)?;
        Ok(Self {
            listener,
            limits,
            admission: Admission::new(limits.max_connections)?,
        })
    }
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }
    pub fn active(&self) -> usize {
        self.admission.active()
    }
    pub fn accept(&self) -> io::Result<Option<Connection>> {
        let permit = self.admission.acquire()?;
        let (stream, _) = match self.listener.accept() {
            Ok(pair) => pair,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(None),
            Err(e) => return Err(e),
        };
        stream.set_nonblocking(false)?;
        Connection::new(
            Io::Plain(DeadlineSocket::new(stream, self.limits)),
            permit,
            self.limits,
        )
        .map(Some)
    }
}

struct DeadlineSocket {
    socket: TcpStream,
    deadline: Option<Instant>,
    limits: Limits,
}
impl DeadlineSocket {
    fn new(socket: TcpStream, limits: Limits) -> Self {
        Self {
            socket,
            deadline: None,
            limits,
        }
    }
    fn deadline(&mut self, deadline: Instant) {
        self.deadline = Some(deadline);
    }
    fn prepare(&self) -> io::Result<()> {
        let deadline = self
            .deadline
            .ok_or_else(|| invalid("missing I/O deadline"))?;
        apply_timeouts(
            &self.socket,
            deadline,
            self.limits.read_timeout,
            self.limits.write_timeout,
        )
    }
}
impl Read for DeadlineSocket {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.prepare()?;
        self.socket.read(buf)
    }
}
impl Write for DeadlineSocket {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.prepare()?;
        self.socket.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.prepare()?;
        self.socket.flush()
    }
}

enum Io {
    Plain(DeadlineSocket),
    Client(StreamOwned<ClientConnection, DeadlineSocket>),
    Server(StreamOwned<ServerConnection, DeadlineSocket>),
}

/// Result of a bounded polling read. Pending retains the original read deadline.
pub enum PollEvent {
    Event(StreamEvent),
    Pending,
    Closed,
}
impl Io {
    fn socket(&self) -> &DeadlineSocket {
        match self {
            Self::Plain(s) => s,
            Self::Client(s) => &s.sock,
            Self::Server(s) => &s.sock,
        }
    }
    fn socket_mut(&mut self) -> &mut DeadlineSocket {
        match self {
            Self::Plain(s) => s,
            Self::Client(s) => &mut s.sock,
            Self::Server(s) => &mut s.sock,
        }
    }
}
impl Read for Io {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Plain(s) => s.read(buf),
            Self::Client(s) => s.read(buf),
            Self::Server(s) => s.read(buf),
        }
    }
}
impl Write for Io {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Plain(s) => s.write(buf),
            Self::Client(s) => s.write(buf),
            Self::Server(s) => s.write(buf),
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Plain(s) => s.flush(),
            Self::Client(s) => s.flush(),
            Self::Server(s) => s.flush(),
        }
    }
}

/// One admitted connection; read and write operations have absolute deadlines.
pub struct Connection {
    io: Io,
    _permit: Permit,
    limits: Limits,
    decoder: StreamDecoder,
    events: VecDeque<StreamEvent>,
    failed: bool,
    plain_used: bool,
    poll_deadline: Option<Instant>,
    idle_timeout: Option<Duration>,
    frame_deadline: Option<Instant>,
}
impl Connection {
    fn new(io: Io, permit: Permit, limits: Limits) -> io::Result<Self> {
        limits.validate()?;
        let decoder = StreamDecoder::new(limits.parse, limits.max_buffer_bytes, limits.max_events)
            .map_err(frame_error)?;
        Ok(Self {
            io,
            _permit: permit,
            limits,
            decoder,
            events: VecDeque::new(),
            failed: false,
            plain_used: false,
            poll_deadline: None,
            idle_timeout: None,
            frame_deadline: None,
        })
    }
    pub fn connect(addr: SocketAddr, admission: &Admission, limits: Limits) -> io::Result<Self> {
        let permit = admission.acquire()?;
        Self::connect_reserved(addr, permit, limits)
    }
    /// Connect using a slot reserved before worker creation.
    pub fn connect_reserved(addr: SocketAddr, permit: Permit, limits: Limits) -> io::Result<Self> {
        limits.validate()?;
        let stream = TcpStream::connect_timeout(&addr, limits.handshake_timeout)?;
        Self::new(
            Io::Plain(DeadlineSocket::new(stream, limits)),
            permit,
            limits,
        )
    }
    pub fn peer_addr(&self) -> io::Result<SocketAddr> {
        self.io.socket().socket.peer_addr()
    }
    /// Upgrade a plain connection to TLS with strict server identity validation.
    pub fn into_tls_client(self, name: &str, config: VerifiedClientConfig) -> io::Result<Self> {
        let Self {
            io,
            _permit,
            limits,
            decoder,
            events,
            failed,
            plain_used,
            poll_deadline,
            idle_timeout,
            frame_deadline,
        } = self;
        if failed {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "connection closed",
            ));
        }
        let Io::Plain(mut socket) = io else {
            return Err(invalid("connection is already TLS"));
        };
        if plain_used || decoder.buffered_bytes() != 0 || !events.is_empty() {
            return Err(invalid("pending plaintext"));
        }
        let name = ServerName::try_from(name.to_owned()).map_err(security_error)?;
        let mut tls = ClientConnection::new(config.0, name).map_err(security_error)?;
        let deadline = Instant::now()
            .checked_add(limits.handshake_timeout)
            .ok_or_else(|| invalid("deadline overflow"))?;
        socket.deadline(deadline);
        while tls.is_handshaking() {
            let (read, written) = tls.complete_io(&mut socket)?;
            if read == 0 && written == 0 && tls.is_handshaking() {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "incomplete TLS handshake",
                ));
            }
        }
        Ok(Self {
            io: Io::Client(StreamOwned::new(tls, socket)),
            _permit,
            limits,
            decoder,
            events,
            failed: false,
            plain_used: false,
            poll_deadline,
            idle_timeout,
            frame_deadline,
        })
    }
    /// Upgrade an accepted connection; the server config requires verified client certificates.
    pub fn into_tls_server(self, config: VerifiedServerConfig) -> io::Result<Self> {
        let Self {
            io,
            _permit,
            limits,
            decoder,
            events,
            failed,
            plain_used,
            poll_deadline,
            idle_timeout,
            frame_deadline,
        } = self;
        if failed {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "connection closed",
            ));
        }
        let Io::Plain(mut socket) = io else {
            return Err(invalid("connection is already TLS"));
        };
        if plain_used || decoder.buffered_bytes() != 0 || !events.is_empty() {
            return Err(invalid("pending plaintext"));
        }
        let mut tls = ServerConnection::new(config.0).map_err(security_error)?;
        let deadline = Instant::now()
            .checked_add(limits.handshake_timeout)
            .ok_or_else(|| invalid("deadline overflow"))?;
        socket.deadline(deadline);
        while tls.is_handshaking() {
            let (read, written) = tls.complete_io(&mut socket)?;
            if read == 0 && written == 0 && tls.is_handshaking() {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "incomplete TLS handshake",
                ));
            }
        }
        Ok(Self {
            io: Io::Server(StreamOwned::new(tls, socket)),
            _permit,
            limits,
            decoder,
            events,
            failed: false,
            plain_used: false,
            poll_deadline,
            idle_timeout,
            frame_deadline,
        })
    }
    pub fn read_event(&mut self) -> io::Result<Option<StreamEvent>> {
        if self.poll_deadline.is_some() {
            return Err(invalid("cannot switch read mode while polling"));
        }
        if self.failed {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "connection closed",
            ));
        }
        if matches!(self.io, Io::Plain(_)) {
            self.plain_used = true;
        }
        let result = self.read_event_inner();
        if let Ok(Some(StreamEvent::Message(message))) = &result {
            self.observe_message(message);
        }
        if !matches!(result, Ok(Some(_))) {
            self.fail();
        }
        result
    }
    /// Opt polling into a separate idle budget at clean SIP frame boundaries.
    /// The caller must first admit the peer; keepalives alone are not admission.
    /// Partial frames retain the short absolute read budget, including bytes
    /// buffered behind complete events. Writes and draining events do not renew
    /// the idle deadline. This policy can be enabled only once.
    pub fn enable_idle_timeout(&mut self, timeout: Duration) -> io::Result<()> {
        if self.failed {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "connection closed",
            ));
        }
        if timeout.is_zero() || self.idle_timeout.is_some() {
            return Err(invalid("invalid idle timeout"));
        }
        let now = Instant::now();
        let deadline = now
            .checked_add(timeout)
            .ok_or_else(|| invalid("deadline overflow"))?;
        if self.decoder.buffered_bytes() != 0 && self.frame_deadline.is_none() {
            self.frame_deadline = Some(
                now.checked_add(self.limits.read_timeout)
                    .ok_or_else(|| invalid("deadline overflow"))?,
            );
        }
        self.idle_timeout = Some(timeout);
        self.poll_deadline = Some(deadline);
        Ok(())
    }
    /// Poll for a frame while allowing the connection owner to service writes.
    /// Repeated polls share one absolute read deadline. An admitted idle policy
    /// separates clean-boundary silence from the short partial-frame deadline.
    pub fn poll_event(&mut self, quantum: Duration) -> io::Result<PollEvent> {
        if self.failed {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "connection closed",
            ));
        }
        if quantum.is_zero() || quantum > self.limits.read_timeout {
            return Err(invalid("invalid poll interval"));
        }
        if matches!(self.io, Io::Plain(_)) {
            self.plain_used = true;
        }
        let deadline = match self.poll_deadline {
            Some(deadline) => deadline,
            None => {
                let deadline = Instant::now()
                    .checked_add(self.limits.read_timeout)
                    .ok_or_else(|| invalid("deadline overflow"))?;
                self.poll_deadline = Some(deadline);
                deadline
            }
        };
        let deadline = if self.idle_timeout.is_some() {
            self.frame_deadline.unwrap_or(deadline)
        } else {
            deadline
        };
        let result = self.poll_event_inner(deadline, quantum);
        if let Ok(PollEvent::Event(StreamEvent::Message(message))) = &result {
            self.observe_message(message);
        }
        match &result {
            Ok(PollEvent::Event(_)) if self.idle_timeout.is_none() => self.poll_deadline = None,
            Ok(PollEvent::Event(_)) => {}
            Ok(PollEvent::Pending) => {}
            Ok(PollEvent::Closed) | Err(_) => self.fail(),
        }
        result
    }
    fn poll_event_inner(&mut self, deadline: Instant, quantum: Duration) -> io::Result<PollEvent> {
        // Decoder backlog can contain already-complete frames. Drain those
        // within the idle budget, retaining any trailing partial-frame budget
        // until another socket read is needed.
        if self.idle_timeout.is_some()
            && self
                .poll_deadline
                .is_some_and(|idle| Instant::now() >= idle)
        {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "read deadline exceeded",
            ));
        }
        if let Some(event) = self.events.pop_front() {
            return Ok(PollEvent::Event(event));
        }
        self.events
            .extend(self.decoder.feed(&[]).map_err(frame_error)?);
        self.track_frame_deadline(deadline);
        if let Some(event) = self.events.pop_front() {
            return Ok(PollEvent::Event(event));
        }
        let now = Instant::now();
        if now >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "read deadline exceeded",
            ));
        }
        let poll_until = now.checked_add(quantum).unwrap_or(deadline).min(deadline);
        self.io.socket_mut().deadline(poll_until);
        let mut buf = [0_u8; 4096];
        match self.io.read(&mut buf) {
            Ok(0) if self.decoder.buffered_bytes() == 0 => Ok(PollEvent::Closed),
            Ok(0) => Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "incomplete SIP frame",
            )),
            Ok(n) => {
                let received = Instant::now();
                if self.idle_timeout.is_some() && received >= deadline {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "read deadline exceeded",
                    ));
                }
                let decoded = self.decoder.feed(&buf[..n]).map_err(frame_error)?;
                // A socket read occurs only after decoder/event backlog is
                // drained. Emitting an event therefore completes the prior
                // partial frame; any remaining bytes begin a new frame.
                if self.idle_timeout.is_some() && !decoded.is_empty() {
                    self.frame_deadline = None;
                }
                self.events.extend(decoded);
                let frame_deadline = if let Some(timeout) = self.idle_timeout {
                    self.poll_deadline = Some(
                        received
                            .checked_add(timeout)
                            .ok_or_else(|| invalid("deadline overflow"))?,
                    );
                    received
                        .checked_add(self.limits.read_timeout)
                        .ok_or_else(|| invalid("deadline overflow"))?
                } else {
                    deadline
                };
                self.track_frame_deadline(frame_deadline);
                Ok(self
                    .events
                    .pop_front()
                    .map_or(PollEvent::Pending, PollEvent::Event))
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) && Instant::now() < deadline =>
            {
                Ok(PollEvent::Pending)
            }
            Err(e) => Err(e),
        }
    }
    fn track_frame_deadline(&mut self, deadline: Instant) {
        if self.decoder.buffered_bytes() == 0 {
            self.frame_deadline = None;
        } else {
            self.frame_deadline.get_or_insert(deadline);
        }
    }
    fn read_event_inner(&mut self) -> io::Result<Option<StreamEvent>> {
        let deadline = Instant::now()
            .checked_add(self.limits.read_timeout)
            .ok_or_else(|| invalid("deadline overflow"))?;
        loop {
            if let Some(event) = self.events.pop_front() {
                return Ok(Some(event));
            }
            self.events
                .extend(self.decoder.feed(&[]).map_err(frame_error)?);
            if let Some(event) = self.events.pop_front() {
                return Ok(Some(event));
            }
            self.io.socket_mut().deadline(deadline);
            let mut buf = [0_u8; 4096];
            let n = self.io.read(&mut buf)?;
            if n == 0 {
                return if self.decoder.buffered_bytes() == 0 {
                    Ok(None)
                } else {
                    Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "incomplete SIP frame",
                    ))
                };
            }
            self.events
                .extend(self.decoder.feed(&buf[..n]).map_err(frame_error)?);
        }
    }
    fn observe_transport(&self) -> ksip_observe::Transport {
        if matches!(self.io, Io::Plain(_)) {
            ksip_observe::Transport::Tcp
        } else {
            ksip_observe::Transport::Tls
        }
    }
    fn observe_message(&self, message: &ksip_sip::Message) {
        if ksip_observe::enabled() {
            ksip_observe::received(
                self.observe_transport(),
                self.io.socket().socket.local_addr().ok(),
                self.peer_addr().ok(),
                message,
            );
        }
    }
    /// A failed write may have sent a prefix; callers must not blindly replay it.
    /// Any I/O failure poisons and shuts down the connection.
    pub fn write_frame(&mut self, frame: &[u8]) -> io::Result<()> {
        if self.failed {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "connection closed",
            ));
        }
        if frame.len() > self.limits.max_write_bytes {
            return Err(invalid("write exceeds limit"));
        }
        if matches!(self.io, Io::Plain(_)) && !frame.is_empty() {
            self.plain_used = true;
        }
        let result = self.write_frame_inner(frame);
        if result.is_err() {
            ksip_observe::send_failed();
            self.fail();
        } else if ksip_observe::enabled() && !frame.starts_with(b"\r\n") {
            ksip_observe::wire(
                false,
                self.observe_transport(),
                self.io.socket().socket.local_addr().ok(),
                self.peer_addr().ok(),
                frame,
            );
        }
        result
    }
    fn write_frame_inner(&mut self, frame: &[u8]) -> io::Result<()> {
        let deadline = Instant::now()
            .checked_add(self.limits.write_timeout)
            .ok_or_else(|| invalid("deadline overflow"))?;
        self.io.socket_mut().deadline(deadline);
        let mut remaining = frame;
        while !remaining.is_empty() {
            let n = self.io.write(remaining)?;
            if n == 0 {
                return Err(io::Error::new(io::ErrorKind::WriteZero, "zero-byte write"));
            }
            remaining = &remaining[n..];
        }
        self.io.flush()
    }
    fn fail(&mut self) {
        self.failed = true;
        let _ = self.io.socket().socket.shutdown(Shutdown::Both);
    }
}

fn apply_timeouts(
    socket: &TcpStream,
    deadline: Instant,
    read: Duration,
    write: Duration,
) -> io::Result<()> {
    let remaining = deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "deadline exceeded"))?;
    socket.set_read_timeout(Some(read.min(remaining)))?;
    socket.set_write_timeout(Some(write.min(remaining)))?;
    Ok(())
}

/// Opaque verified TLS configuration; callers cannot install an insecure verifier.
#[derive(Clone)]
pub struct VerifiedClientConfig(Arc<ClientConfig>);
/// Opaque server configuration requiring a verified client certificate.
#[derive(Clone)]
pub struct VerifiedServerConfig(Arc<ServerConfig>);

// Ring is deliberately chosen for this initial, pinned toolchain; see build ADR.
#[allow(deprecated)]
fn crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Build a client configuration with a trust store and client certificate.
pub fn client_config(
    roots: RootCertStore,
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> io::Result<VerifiedClientConfig> {
    if roots.is_empty() || certs.is_empty() {
        return Err(invalid("empty trust store or identity"));
    }
    let provider = crypto_provider();
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(security_error)?
        .with_root_certificates(roots)
        .with_client_auth_cert(certs, key)
        .map_err(security_error)?;
    Ok(VerifiedClientConfig(Arc::new(config)))
}
/// Build a server configuration that requires and verifies a client certificate.
pub fn server_config(
    roots: RootCertStore,
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> io::Result<VerifiedServerConfig> {
    if roots.is_empty() || certs.is_empty() {
        return Err(invalid("empty trust store or identity"));
    }
    let provider = crypto_provider();
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),
        Arc::clone(&provider),
    )
    .build()
    .map_err(security_error)?;
    let config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(security_error)?
        .with_client_cert_verifier(verifier)
        .with_single_cert(certs, key)
        .map_err(security_error)?;
    Ok(VerifiedServerConfig(Arc::new(config)))
}

/// Parse bounded caller-supplied PEM data into a client-authenticated server config.
pub fn server_config_pem(
    certificate: &[u8],
    private_key: &[u8],
    client_ca: &[u8],
) -> io::Result<VerifiedServerConfig> {
    if [certificate, private_key, client_ca]
        .iter()
        .any(|v| v.is_empty() || v.len() > 64 * 1024)
    {
        return Err(invalid("invalid TLS material size"));
    }
    let certs = CertificateDer::pem_slice_iter(certificate)
        .collect::<Result<Vec<_>, _>>()
        .map_err(security_error)?;
    let ca_certs = CertificateDer::pem_slice_iter(client_ca)
        .collect::<Result<Vec<_>, _>>()
        .map_err(security_error)?;
    let mut keys = PrivateKeyDer::pem_slice_iter(private_key);
    let key = keys
        .next()
        .ok_or_else(|| invalid("missing TLS private key"))?
        .map_err(security_error)?;
    if keys.next().is_some() {
        return Err(invalid("multiple TLS private keys"));
    }
    let mut roots = RootCertStore::empty();
    for cert in ca_certs {
        roots.add(cert).map_err(security_error)?;
    }
    server_config(roots, certs, key)
}

/// Parse bounded PEM material for a client with an explicit server trust store.
/// Server identity is still checked against the name supplied at connection time.
pub fn client_config_pem(
    certificate: &[u8],
    private_key: &[u8],
    server_ca: &[u8],
) -> io::Result<VerifiedClientConfig> {
    if [certificate, private_key, server_ca]
        .iter()
        .any(|v| v.is_empty() || v.len() > 64 * 1024)
    {
        return Err(invalid("invalid TLS material size"));
    }
    let certs = CertificateDer::pem_slice_iter(certificate)
        .collect::<Result<Vec<_>, _>>()
        .map_err(security_error)?;
    let ca_certs = CertificateDer::pem_slice_iter(server_ca)
        .collect::<Result<Vec<_>, _>>()
        .map_err(security_error)?;
    let mut keys = PrivateKeyDer::pem_slice_iter(private_key);
    let key = keys
        .next()
        .ok_or_else(|| invalid("missing TLS private key"))?
        .map_err(security_error)?;
    if keys.next().is_some() {
        return Err(invalid("multiple TLS private keys"));
    }
    let mut roots = RootCertStore::empty();
    for cert in ca_certs {
        roots.add(cert).map_err(security_error)?;
    }
    client_config(roots, certs, key)
}
