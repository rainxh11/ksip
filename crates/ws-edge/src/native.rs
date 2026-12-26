use crate::{Io, timed_out, ws_config};
use ksip_sip::{Message as SipMessage, ParseLimits};
use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use std::{
    io::{self, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc::{self, SyncSender, TryRecvError},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};
use tungstenite::{
    Message, accept_hdr_with_config,
    handshake::server::{ErrorResponse, Request, Response},
    http::{HeaderValue, StatusCode},
};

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

struct HandshakeIo {
    inner: Box<dyn Io>,
    deadline: Option<Instant>,
}
impl Read for HandshakeIo {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if self.deadline.is_some_and(|d| Instant::now() >= d) {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "handshake deadline",
            ));
        }
        self.inner.read(buffer)
    }
}
impl Write for HandshakeIo {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        if self.deadline.is_some_and(|d| Instant::now() >= d) {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "handshake deadline",
            ));
        }
        self.inner.write(buffer)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Bounded per-flow output. A successful enqueue does not guarantee network delivery.
#[derive(Clone)]
pub struct Output(SyncSender<Vec<u8>>);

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
            mpsc::TrySendError::Full(_) => WriteError::Full,
            mpsc::TrySendError::Disconnected(_) => WriteError::Closed,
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
        let thread = thread::Builder::new()
            .name("ksip-ws-accept".into())
            .spawn(move || accept_loop(listener, tls, ids, events, stopping, Arc::new(origins)))?;
        Ok(Self { address, thread })
    }
    pub fn local_addr(&self) -> SocketAddr {
        self.address
    }
    /// Set the shared stop flag before joining.
    pub fn join(self) {
        let _ = self.thread.join();
    }
}

fn accept_loop(
    listener: TcpListener,
    tls: Option<Arc<ServerConfig>>,
    ids: Arc<AtomicU64>,
    events: SyncSender<Event>,
    stopping: Arc<AtomicBool>,
    origins: Arc<Vec<String>>,
) {
    let mut workers: Vec<JoinHandle<()>> = Vec::new();
    while !stopping.load(Ordering::Acquire) {
        let mut i = 0;
        while i < workers.len() {
            if workers[i].is_finished() {
                let _ = workers.swap_remove(i).join();
            } else {
                i += 1;
            }
        }
        if workers.len() >= MAX_CONNECTIONS {
            thread::sleep(Duration::from_millis(10));
            continue;
        }
        match listener.accept() {
            Ok((stream, peer)) => {
                let (tls, ids, events, stopping) =
                    (tls.clone(), ids.clone(), events.clone(), stopping.clone());
                let origins = origins.clone();
                if let Ok(worker) = thread::Builder::new()
                    .name("ksip-ws-peer".into())
                    .spawn(move || serve(stream, peer, tls, ids, events, stopping, origins))
                {
                    workers.push(worker);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(10))
            }
            Err(_) => thread::sleep(Duration::from_millis(10)),
        }
    }
    for worker in workers {
        let _ = worker.join();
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

fn serve(
    stream: TcpStream,
    peer: SocketAddr,
    tls: Option<Arc<ServerConfig>>,
    ids: Arc<AtomicU64>,
    events: SyncSender<Event>,
    stopping: Arc<AtomicBool>,
    origins: Arc<Vec<String>>,
) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
    let secure = tls.is_some();
    let io: Box<dyn Io> = match tls {
        Some(tls) => match rustls::ServerConnection::new(tls) {
            Ok(conn) => Box::new(rustls::StreamOwned::new(conn, stream)),
            Err(_) => return,
        },
        None => Box::new(stream),
    };
    let bounded_io = HandshakeIo {
        inner: io,
        deadline: Some(Instant::now() + Duration::from_secs(3)),
    };
    let Ok(mut socket) = accept_hdr_with_config(
        bounded_io,
        |req: &Request, response: Response| handshake(req, response, &origins),
        Some(ws_config()),
    ) else {
        return;
    };
    socket.get_mut().deadline = None;
    if socket.get_mut().inner.poll_timeout().is_err() {
        return;
    }
    let Ok(id) = ids.try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
        if n == 0 { None } else { n.checked_add(1) }
    }) else {
        return;
    };
    let alive = Arc::new(AtomicBool::new(true));
    let (output, writes) = mpsc::sync_channel::<Vec<u8>>(WRITE_QUEUE);
    if events
        .try_send(Event::Open {
            id,
            peer,
            secure,
            output: Output(output),
            alive: alive.clone(),
        })
        .is_err()
    {
        return;
    }
    let mut window = Instant::now();
    let mut frames = 0u32;
    while !stopping.load(Ordering::Acquire) {
        match writes.try_recv() {
            Ok(bytes) => {
                if bytes.len() > MAX_MESSAGE
                    || SipMessage::parse_datagram(&bytes, &ParseLimits::default()).is_err()
                {
                    break;
                }
                let frame = match String::from_utf8(bytes) {
                    Ok(text) => Message::Text(text.into()),
                    Err(e) => Message::Binary(e.into_bytes().into()),
                };
                if socket.send(frame).is_err() {
                    break;
                }
            }
            Err(TryRecvError::Disconnected) => break,
            Err(TryRecvError::Empty) => {}
        }
        let received = socket.read();
        if received.is_ok() {
            if window.elapsed() >= Duration::from_secs(1) {
                window = Instant::now();
                frames = 0;
            }
            frames += 1;
            if frames > 100 {
                break;
            }
        }
        match received {
            Ok(Message::Text(text)) if text.as_str() == "\r\n" || text.as_str() == "\r\n\r\n" => {
                if text.as_str() == "\r\n\r\n" && socket.send(Message::Text("\r\n".into())).is_err()
                {
                    break;
                }
            }
            Ok(Message::Text(text)) => {
                let Ok(message) =
                    SipMessage::parse_datagram(text.as_bytes(), &ParseLimits::default())
                else {
                    break;
                };
                if events
                    .try_send(Event::Message {
                        id,
                        peer,
                        secure,
                        message,
                    })
                    .is_err()
                {
                    break;
                }
            }
            Ok(Message::Binary(bytes)) => {
                let Ok(message) = SipMessage::parse_datagram(&bytes, &ParseLimits::default())
                else {
                    break;
                };
                if events
                    .try_send(Event::Message {
                        id,
                        peer,
                        secure,
                        message,
                    })
                    .is_err()
                {
                    break;
                }
            }
            Ok(Message::Ping(_)) | Ok(Message::Pong(_)) => {
                if socket.flush().is_err() {
                    break;
                }
            }
            Ok(_) => break,
            Err(ref e) if timed_out(e) => {}
            Err(_) => break,
        }
    }
    alive.store(false, Ordering::Release);
    let _ = events.try_send(Event::Closed { id });
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::{net::TcpStream, sync::mpsc, time::Instant};
    use tungstenite::{client, client::IntoClientRequest, http::HeaderValue};

    const REQUEST: &str = "OPTIONS sip:test@example.invalid SIP/2.0\r\nVia: SIP/2.0/WS client.invalid;branch=z9hG4bK1\r\nFrom: <sip:a@example.invalid>;tag=1\r\nTo: <sip:b@example.invalid>\r\nCall-ID: one\r\nCSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n";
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
        stop.store(true, Ordering::Release);
        server.join();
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
