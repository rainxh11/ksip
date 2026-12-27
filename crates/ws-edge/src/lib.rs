//! Bounded SIP over WebSocket edge.
/// Native SIP WebSocket connection ownership.
pub mod native;
mod policy;

use ksip_runtime::{
    Decision, Initialization, Metadata, Request as GuestRequest, Runtime, Transport,
};
use ksip_sip::{Message as SipMessage, ParseLimits, StartLine};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use serde::Deserialize;
use std::{
    error::Error,
    fs::File,
    io::{self, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
use tungstenite::{
    Message, accept_hdr_with_config,
    client::{IntoClientRequest, client_with_config},
    handshake::server::{ErrorResponse, Request, Response},
    http::{HeaderValue, StatusCode},
    protocol::WebSocketConfig,
};

const UPSTREAM: &str = "172.29.91.11:8088";
const MAX_MESSAGE: usize = 65_535;
const MAX_FLOWS: usize = 32;
/// Receives only fixed event and method names, plus a numeric status if present.
pub type Logger = Arc<dyn Fn(&'static str, &'static str, Option<u16>) + Send + Sync>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    ws_listen: SocketAddr,
    wss_listen: SocketAddr,
    certificate: PathBuf,
    private_key: PathBuf,
    component: PathBuf,
}

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid browser edge configuration or input",
    )
}
fn bounded(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    let mut data = Vec::new();
    File::open(path)?.take(limit + 1).read_to_end(&mut data)?;
    if data.is_empty() || data.len() as u64 > limit {
        return Err(invalid());
    }
    Ok(data)
}
fn ws_config() -> WebSocketConfig {
    WebSocketConfig::default()
        .read_buffer_size(4096)
        .write_buffer_size(0)
        .max_write_buffer_size(MAX_MESSAGE * 2)
        .max_message_size(Some(MAX_MESSAGE))
        .max_frame_size(Some(MAX_MESSAGE))
}
trait Io: Read + Write + Send {
    fn poll_timeout(&self) -> io::Result<()>;
}
impl Io for TcpStream {
    fn poll_timeout(&self) -> io::Result<()> {
        self.set_read_timeout(Some(Duration::from_millis(30)))?;
        self.set_write_timeout(Some(Duration::from_secs(1)))
    }
}
impl Io for rustls::StreamOwned<rustls::ServerConnection, TcpStream> {
    fn poll_timeout(&self) -> io::Result<()> {
        self.sock.poll_timeout()
    }
}

fn handshake(req: &Request, mut response: Response) -> Result<Response, ErrorResponse> {
    let ok = req
        .uri()
        .path_and_query()
        .is_some_and(|p| p.as_str() == "/ws")
        && req.headers().get_all("origin").iter().count() == 1
        && req
            .headers()
            .get("origin")
            .is_some_and(|v| v == "http://localhost:3000")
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
    if !ok {
        return Err(tungstenite::http::Response::builder()
            .status(StatusCode::FORBIDDEN)
            .body(Some("forbidden".into()))
            .expect("static response"));
    }
    response
        .headers_mut()
        .insert("sec-websocket-protocol", HeaderValue::from_static("sip"));
    Ok(response)
}
fn initial_allowed(
    runtime: &Runtime,
    init: &Initialization,
    msg: &SipMessage,
    source: &str,
    secure: bool,
) -> bool {
    let Some(uri) = policy::initial_target(msg) else {
        return false;
    };
    let req = GuestRequest {
        metadata: Metadata {
            method: "INVITE".into(),
            request_uri: uri.into(),
            source_address: source.into(),
            listener: "browser".into(),
            protocol: if secure {
                Transport::Wss
            } else {
                Transport::Ws
            },
            transaction_id: None,
            revision: 0,
        },
        headers: vec![],
        body: vec![],
    };
    matches!(runtime.invoke_for_proxy(init, req), Ok(Ok(Decision::Relay(target))) if target.uri == uri && target.listener.is_none())
}
fn report(log: &Logger, direction: &'static str, msg: &SipMessage) {
    match msg.start_line() {
        StartLine::Request { method, .. } => {
            let method = match method.as_str() {
                "REGISTER" => "REGISTER",
                "INVITE" => "INVITE",
                "ACK" => "ACK",
                "CANCEL" => "CANCEL",
                "BYE" => "BYE",
                "REFER" => "REFER",
                "NOTIFY" => "NOTIFY",
                "OPTIONS" => "OPTIONS",
                _ => "OTHER",
            };
            log(direction, method, None);
        }
        StartLine::Response { status, .. } => log(direction, "", Some(*status)),
    }
}
fn timed_out(error: &tungstenite::Error) -> bool {
    matches!(error, tungstenite::Error::Io(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut))
}

fn read_bridge_frame<R: Read + Write, O: Read + Write>(
    receiving: &mut tungstenite::WebSocket<R>,
    other: &mut tungstenite::WebSocket<O>,
) -> tungstenite::Result<Option<Message>> {
    match receiving.read()? {
        Message::Close(_) => {
            // Reading Close queues its reply. Flush once within the socket's write
            // timeout, then close the other leg without relaying the peer's reason.
            let _ = receiving.flush();
            let _ = other.close(None);
            Err(tungstenite::Error::ConnectionClosed)
        }
        Message::Ping(_) => {
            receiving.flush()?;
            Ok(None)
        }
        Message::Pong(_) => Ok(None),
        frame => Ok(Some(frame)),
    }
}

fn flow(
    stream: TcpStream,
    tls: Option<Arc<rustls::ServerConfig>>,
    runtime: Arc<Runtime>,
    init: Arc<Initialization>,
    shutdown: Arc<AtomicBool>,
    log: Logger,
) {
    let source = match stream.peer_addr() {
        Ok(peer) => peer.ip().to_string(),
        Err(_) => return,
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
    let secure = tls.is_some();
    let client = (
        if secure {
            ksip_observe::Transport::Wss
        } else {
            ksip_observe::Transport::Ws
        },
        stream.local_addr().ok(),
        stream.peer_addr().ok(),
    );
    let io: Box<dyn Io> = match tls {
        Some(config) => match rustls::ServerConnection::new(config) {
            Ok(conn) => Box::new(rustls::StreamOwned::new(conn, stream)),
            Err(_) => return,
        },
        None => Box::new(stream),
    };
    let mut downstream = match accept_hdr_with_config(io, handshake, Some(ws_config())) {
        Ok(ws) => ws,
        Err(_) => return,
    };
    if downstream.get_mut().poll_timeout().is_err() {
        return;
    }
    let upstream_stream = match TcpStream::connect_timeout(
        &UPSTREAM.parse().expect("fixed address"),
        Duration::from_secs(2),
    ) {
        Ok(s) => s,
        Err(_) => return,
    };
    let _ = upstream_stream.set_read_timeout(Some(Duration::from_secs(3)));
    let server = (
        ksip_observe::Transport::Ws,
        upstream_stream.local_addr().ok(),
        upstream_stream.peer_addr().ok(),
    );
    let _ = upstream_stream.set_write_timeout(Some(Duration::from_secs(3)));
    let mut req = match "ws://172.29.91.11:8088/ws".into_client_request() {
        Ok(req) => req,
        Err(_) => return,
    };
    req.headers_mut()
        .insert("sec-websocket-protocol", HeaderValue::from_static("sip"));
    let (mut upstream, response) = match client_with_config(req, upstream_stream, Some(ws_config()))
    {
        Ok(pair) => pair,
        Err(_) => return,
    };
    if response
        .headers()
        .get("sec-websocket-protocol")
        .is_none_or(|v| v != "sip")
        || upstream.get_mut().poll_timeout().is_err()
    {
        return;
    }
    let started = Instant::now();
    let mut last = started;
    let mut window = started;
    let mut count = 0u32;
    let mut flow = policy::Flow::default();
    loop {
        if shutdown.load(Ordering::Relaxed)
            || started.elapsed() > Duration::from_secs(3600)
            || last.elapsed() > Duration::from_secs(120)
        {
            break;
        }
        for client_side in [true, false] {
            let incoming = if client_side {
                read_bridge_frame(&mut downstream, &mut upstream)
            } else {
                read_bridge_frame(&mut upstream, &mut downstream)
            };
            let frame = match incoming {
                Ok(Some(frame)) => frame,
                Ok(None) => continue,
                Err(ref e) if timed_out(e) => continue,
                Err(_) => return,
            };
            let bytes = match &frame {
                Message::Text(v) => v.as_bytes(),
                Message::Binary(v) => v.as_ref(),
                _ => return,
            };
            if window.elapsed() >= Duration::from_secs(1) {
                window = Instant::now();
                count = 0;
            }
            count += 1;
            if count > 100 {
                return;
            }
            last = Instant::now();
            let sip = match SipMessage::parse_datagram(bytes, &ParseLimits::default()) {
                Ok(sip) => sip,
                Err(_) => return,
            };
            let (origin, destination) = if client_side {
                (client, server)
            } else {
                (server, client)
            };
            ksip_observe::received(origin.0, origin.1, origin.2, &sip);
            if client_side && flow.consume_rejected_ack(&sip) {
                continue;
            }
            let allowed = if client_side {
                let eligible = flow.authenticated() && policy::initial_target(&sip).is_some();
                let guest_ok = eligible && initial_allowed(&runtime, &init, &sip, &source, secure);
                if eligible {
                    log(
                        if guest_ok {
                            "guest-approved"
                        } else {
                            "guest-refused"
                        },
                        "INVITE",
                        None,
                    );
                }
                flow.client(&sip, guest_ok)
            } else {
                flow.upstream(&sip)
            };
            if !allowed {
                if !client_side {
                    report(&log, "upstream-denied", &sip);
                } else {
                    report(&log, "client-denied", &sip);
                }
                if client_side
                    && matches!(sip.start_line(), StartLine::Request { method, .. } if method != "ACK")
                {
                    if matches!(sip.start_line(), StartLine::Request { method, .. } if method == "INVITE")
                    {
                        log("denied", "INVITE", None);
                        if !flow.rejected_invite(&sip) {
                            return;
                        }
                    }
                    if let Ok(response) = sip.local_response(403, "Forbidden")
                        && let Ok(text) = String::from_utf8(response)
                    {
                        let reply = Message::Text(text.into());
                        let observation = ksip_observe::enabled().then(|| reply.clone());
                        if downstream.send(reply).is_err() {
                            ksip_observe::send_failed();
                            return;
                        }
                        if let Some(sent) = observation {
                            ksip_observe::wire(
                                false,
                                client.0,
                                client.1,
                                client.2,
                                &sent.into_data(),
                            )
                        }
                        continue;
                    }
                }
                return;
            }
            let observation = ksip_observe::enabled().then(|| frame.clone());
            if (if client_side {
                upstream.send(frame)
            } else {
                downstream.send(frame)
            })
            .is_err()
            {
                ksip_observe::send_failed();
                return;
            }
            if let Some(sent) = observation {
                ksip_observe::wire(
                    false,
                    destination.0,
                    destination.1,
                    destination.2,
                    &sent.into_data(),
                )
            }
            report(
                &log,
                if client_side {
                    "upstream-send"
                } else {
                    "client-send"
                },
                &sip,
            );
        }
    }
}

/// Run the isolated browser edge until SIGTERM or SIGINT.
#[allow(deprecated)] // The workspace currently pins the ring provider.
pub fn run(config_path: &Path, log: Logger) -> Result<(), Box<dyn Error>> {
    let config: Config = toml::from_str(std::str::from_utf8(&bounded(config_path, 16 * 1024)?)?)?;
    let cert_bytes = bounded(&config.certificate, 64 * 1024)?;
    let certs = CertificateDer::pem_slice_iter(&cert_bytes).collect::<Result<Vec<_>, _>>()?;
    let key_bytes = bounded(&config.private_key, 64 * 1024)?;
    let mut keys = PrivateKeyDer::pem_slice_iter(&key_bytes);
    let key = keys.next().ok_or_else(invalid)??;
    if certs.is_empty() || keys.next().is_some() {
        return Err(invalid().into());
    }
    let tls = Arc::new(
        rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(certs, key)?,
    );
    let runtime = Arc::new(
        Runtime::compile(&bounded(&config.component, 8 * 1024 * 1024)?).map_err(|_| invalid())?,
    );
    let init = Arc::new(Initialization {
        generation: 1,
        config_json: b"{}".to_vec(),
        config_digest: "browser".into(),
        state_schema: 1,
    });
    if !matches!(runtime.validate(&init), Ok(Ok(()))) {
        return Err(invalid().into());
    }
    let ws = TcpListener::bind(config.ws_listen)?;
    let wss = TcpListener::bind(config.wss_listen)?;
    ws.set_nonblocking(true)?;
    wss.set_nonblocking(true)?;
    let shutdown = Arc::new(AtomicBool::new(false));
    signal_hook::flag::register(signal_hook::consts::SIGTERM, shutdown.clone())?;
    signal_hook::flag::register(signal_hook::consts::SIGINT, shutdown.clone())?;
    let active = Arc::new(AtomicUsize::new(0));
    let mut threads = Vec::new();
    while !shutdown.load(Ordering::Relaxed) {
        for (listener, secure) in [(&ws, false), (&wss, true)] {
            match listener.accept() {
                Ok((stream, _)) if active.load(Ordering::Relaxed) < MAX_FLOWS => {
                    active.fetch_add(1, Ordering::Relaxed);
                    let (runtime, init, shutdown, active) = (
                        runtime.clone(),
                        init.clone(),
                        shutdown.clone(),
                        active.clone(),
                    );
                    let tls = secure.then(|| tls.clone());
                    let log = log.clone();
                    threads.push(thread::spawn(move || {
                        flow(stream, tls, runtime, init, shutdown, log);
                        active.fetch_sub(1, Ordering::Relaxed);
                    }));
                }
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(e.into()),
            }
        }
        let mut n = 0;
        while n < threads.len() {
            if threads[n].is_finished() {
                let _ = threads.swap_remove(n).join();
            } else {
                n += 1;
            }
        }
        thread::sleep(Duration::from_millis(10));
    }
    for thread in threads {
        let _ = thread.join();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn loopback_websockets() -> (
        tungstenite::WebSocket<TcpStream>,
        tungstenite::WebSocket<TcpStream>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let client = TcpStream::connect_timeout(&address, Duration::from_secs(1)).unwrap();
        let (server, _) = listener.accept().unwrap();
        for stream in [&client, &server] {
            stream
                .set_read_timeout(Some(Duration::from_secs(1)))
                .unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(1)))
                .unwrap();
        }
        let accept = thread::spawn(move || {
            tungstenite::accept_with_config(server, Some(ws_config())).unwrap()
        });
        let (client, _) =
            client_with_config(format!("ws://{address}/ws"), client, Some(ws_config())).unwrap();
        (client, accept.join().unwrap())
    }

    #[test]
    fn bridge_replies_to_close_and_closes_other_leg_without_relaying_reason() {
        for client_closes in [true, false] {
            let (mut client, mut downstream) = loopback_websockets();
            let (mut upstream, mut server) = loopback_websockets();
            let (initiator, receiving, other, opposite) = if client_closes {
                (&mut client, &mut downstream, &mut upstream, &mut server)
            } else {
                (&mut server, &mut upstream, &mut downstream, &mut client)
            };
            let close = tungstenite::protocol::CloseFrame {
                code: tungstenite::protocol::frame::coding::CloseCode::Normal,
                reason: "private peer reason".into(),
            };
            initiator.close(Some(close.clone())).unwrap();
            // A misbehaving peer pipelines SIP after Close. The bridge must
            // terminate on the control frame without returning this text.
            let sip = b"OPTIONS sip:sip.lab.invalid SIP/2.0\r\nContent-Length: 0\r\n\r\n";
            let mut late_frame = vec![0x81, sip.len() as u8];
            if client_closes {
                let mask = [1, 2, 3, 4];
                late_frame[1] |= 0x80;
                late_frame.extend_from_slice(&mask);
                late_frame.extend(sip.iter().enumerate().map(|(i, byte)| byte ^ mask[i % 4]));
            } else {
                late_frame.extend_from_slice(sip);
            }
            initiator.get_mut().write_all(&late_frame).unwrap();
            assert!(matches!(
                read_bridge_frame(receiving, other),
                Err(tungstenite::Error::ConnectionClosed)
            ));
            assert_eq!(initiator.read().unwrap(), Message::Close(Some(close)));
            assert_eq!(opposite.read().unwrap(), Message::Close(None));
            assert!(!receiving.can_read());
            assert!(!receiving.can_write());
            assert!(!other.can_write());
        }
    }

    #[test]
    fn bridge_flushes_ping_reply_without_reading_or_forwarding_sip() {
        for client_pings in [true, false] {
            let (mut client, mut downstream) = loopback_websockets();
            let (mut upstream, mut server) = loopback_websockets();
            let (initiator, receiving, other, opposite) = if client_pings {
                (&mut client, &mut downstream, &mut upstream, &mut server)
            } else {
                (&mut server, &mut upstream, &mut downstream, &mut client)
            };
            let payload = b"ping".to_vec().into();
            initiator.send(Message::Ping(payload)).unwrap();
            assert!(read_bridge_frame(receiving, other).unwrap().is_none());
            assert_eq!(
                initiator.read().unwrap(),
                Message::Pong(b"ping".to_vec().into())
            );
            assert!(matches!(opposite.read(), Err(ref error) if timed_out(error)));
        }
    }

    #[test]
    fn handshake_requires_exact_path_origin_and_sip_protocol() {
        fn request(path: &str, origin: &str, protocol: &str) -> Request {
            Request::builder()
                .uri(path)
                .header("origin", origin)
                .header("sec-websocket-protocol", protocol)
                .body(())
                .unwrap()
        }
        let response = || Response::builder().status(101).body(()).unwrap();
        let accepted =
            handshake(&request("/ws", "http://localhost:3000", "sip"), response()).unwrap();
        assert_eq!(accepted.headers()["sec-websocket-protocol"], "sip");
        for (path, origin, protocol) in [
            ("/ws?x=1", "http://localhost:3000", "sip"),
            ("/ws", "http://evil.invalid", "sip"),
            ("/ws", "http://localhost:3000", "chat"),
        ] {
            assert!(handshake(&request(path, origin, protocol), response()).is_err());
        }
    }

    #[test]
    fn ws_and_wss_vias_accept_browser_invalid_contact_without_exposing_credentials() {
        for transport in ["WS", "WSS"] {
            let wire = format!(
                "REGISTER sip:sip.lab.invalid SIP/2.0\r\nVia: SIP/2.0/{transport} random.invalid;branch=z9hG4bKone\r\nFrom: <sip:1001@sip.lab.invalid>;tag=a\r\nTo: <sip:1001@sip.lab.invalid>\r\nCall-ID: one\r\nCSeq: 1 REGISTER\r\nContact: <sip:random@random.invalid;transport=ws>;expires=600\r\nAuthorization: Digest opaque-secret\r\nContent-Length: 0\r\n\r\n"
            );
            let sip = SipMessage::parse_datagram(wire.as_bytes(), &ParseLimits::default()).unwrap();
            assert_eq!(sip.transaction_fields().unwrap().via.transport, transport);
            let mut flow = policy::Flow::default();
            assert!(flow.client(&sip, false));
        }
    }

    #[test]
    #[ignore = "requires built SDK guest artifacts"]
    fn ws_component_proposes_only_exact_known_invites() {
        let root = std::env::var_os("KSIP_ARTIFACTS").expect("KSIP_ARTIFACTS");
        let component = bounded(&PathBuf::from(root).join("ws.wasm"), 8 * 1024 * 1024).unwrap();
        let runtime = Runtime::compile(&component).unwrap();
        let init = Initialization {
            generation: 1,
            config_json: b"{}".to_vec(),
            config_digest: "test".into(),
            state_schema: 1,
        };
        for (uri, expected) in [
            ("sip:1001@sip.lab.invalid", true),
            ("sip:9999@sip.lab.invalid", false),
        ] {
            let wire = format!(
                "INVITE {uri} SIP/2.0\r\nVia: SIP/2.0/WS client.invalid;branch=z9hG4bKone\r\nFrom: <sip:1001@sip.lab.invalid>;tag=a\r\nTo: <{uri}>\r\nCall-ID: one\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n"
            );
            let sip = SipMessage::parse_datagram(wire.as_bytes(), &ParseLimits::default()).unwrap();
            assert_eq!(
                initial_allowed(&runtime, &init, &sip, "127.0.0.1", false),
                expected
            );
        }
    }
}
