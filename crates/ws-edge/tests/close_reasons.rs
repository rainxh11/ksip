//! Public native WS/WSS loopback coverage for exclusive post-Open close reasons.
//! Run with the pinned Linux Docker toolchain and Forge, never a public listener.

use ksip_sip::{Message as SipMessage, ParseLimits};
use ksip_ws_edge::native::{
    CloseSnapshot, Event, HandshakeSnapshot, Output, Server, WriteError, server_tls_pem,
};
use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
use std::{
    io::{Read, Write},
    net::{Shutdown, SocketAddr, TcpStream},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc::{self, Receiver, TryRecvError},
    },
    thread,
    time::{Duration, Instant},
};
use tungstenite::{
    Message, WebSocket, client, client::IntoClientRequest, http::HeaderValue, protocol::CloseFrame,
};

const TIMEOUT: Duration = Duration::from_secs(3);
const CLOSE_REASON: &str = "ksip-loopback-finished";
const SIP: &str = "OPTIONS sip:test@lab.invalid SIP/2.0\r\nVia: SIP/2.0/WS client.invalid;branch=z9hG4bKclose\r\nFrom: <sip:a@lab.invalid>;tag=1\r\nTo: <sip:b@lab.invalid>\r\nCall-ID: close@lab.invalid\r\nCSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n";

struct Listener {
    server: Option<Server>,
    stopping: Arc<AtomicBool>,
    events: Receiver<Event>,
}

impl Listener {
    fn start(tls: Option<Arc<rustls::ServerConfig>>, capacity: usize) -> Self {
        let stopping = Arc::new(AtomicBool::new(false));
        let (events, receiver) = mpsc::sync_channel(capacity);
        let server = Server::start(
            "127.0.0.1:0".parse().unwrap(),
            tls,
            Arc::new(AtomicU64::new(1)),
            events,
            stopping.clone(),
        )
        .unwrap();
        Self {
            server: Some(server),
            stopping,
            events: receiver,
        }
    }

    fn address(&self) -> SocketAddr {
        self.server.as_ref().unwrap().local_addr()
    }

    fn snapshot(&self) -> HandshakeSnapshot {
        self.server.as_ref().unwrap().handshake_snapshot()
    }

    fn finish(&mut self) -> HandshakeSnapshot {
        self.stopping.store(true, Ordering::Release);
        self.server
            .take()
            .unwrap()
            .join_with_snapshot()
            .expect("listener and workers must join without panic")
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        self.stopping.store(true, Ordering::Release);
        if let Some(server) = self.server.take() {
            server.join();
        }
    }
}

trait Wire: Read + Write {}
impl<T: Read + Write> Wire for T {}

struct Peer {
    socket: WebSocket<Box<dyn Wire>>,
    address: SocketAddr,
    tcp: TcpStream,
}

impl Peer {
    fn connect(listener: &Listener, tls: Option<Arc<rustls::ClientConfig>>) -> Self {
        let tcp = TcpStream::connect_timeout(&listener.address(), TIMEOUT).unwrap();
        tcp.set_read_timeout(Some(TIMEOUT)).unwrap();
        tcp.set_write_timeout(Some(TIMEOUT)).unwrap();
        tcp.set_nodelay(true).unwrap();
        let address = tcp.local_addr().unwrap();
        let control = tcp.try_clone().unwrap();
        let secure = tls.is_some();
        let wire: Box<dyn Wire> = match tls {
            Some(config) => Box::new(rustls::StreamOwned::new(
                rustls::ClientConnection::new(
                    config,
                    ServerName::try_from("localhost").unwrap().to_owned(),
                )
                .unwrap(),
                tcp,
            )),
            None => Box::new(tcp),
        };
        let scheme = if secure { "wss" } else { "ws" };
        let mut request = format!("{scheme}://localhost:{}/ws", listener.address().port())
            .into_client_request()
            .unwrap();
        request
            .headers_mut()
            .insert("sec-websocket-protocol", HeaderValue::from_static("sip"));
        let (socket, response) = client(request, wire).unwrap();
        assert_eq!(response.status(), 101);
        assert_eq!(response.headers()["sec-websocket-protocol"], "sip");
        Self {
            socket,
            address,
            tcp: control,
        }
    }

    fn close(&mut self, code: Option<u16>) {
        self.socket
            .close(code.map(|code| CloseFrame {
                code: code.into(),
                reason: CLOSE_REASON.into(),
            }))
            .unwrap();
        match (self.socket.read().unwrap(), code) {
            (Message::Close(Some(reply)), Some(code)) => {
                assert_eq!(u16::from(reply.code), code);
                assert_eq!(reply.reason.as_str(), CLOSE_REASON);
            }
            (Message::Close(None), None) => {}
            _ => panic!("server must flush the peer Close reply before teardown"),
        }
    }

    fn sip(&mut self) {
        self.socket.send(Message::Text(SIP.into())).unwrap();
    }
}

struct Flow {
    id: u64,
    output: Output,
    alive: Arc<AtomicBool>,
    peer: SocketAddr,
    secure: bool,
}

fn opened(listener: &Listener, peer: &Peer, secure: bool) -> Flow {
    match listener.events.recv_timeout(TIMEOUT).unwrap() {
        Event::Open {
            id,
            peer: address,
            secure: encrypted,
            output,
            alive,
        } => {
            assert_eq!(address, peer.address);
            assert_eq!(encrypted, secure);
            assert!(alive.load(Ordering::Acquire));
            assert_eq!(listener.snapshot().closed, CloseSnapshot::default());
            Flow {
                id,
                output,
                alive,
                peer: address,
                secure,
            }
        }
        _ => panic!("Open must precede Message and Closed"),
    }
}

fn message(listener: &Listener, flow: &Flow) {
    match listener.events.recv_timeout(TIMEOUT).unwrap() {
        Event::Message {
            id,
            peer,
            secure,
            message,
        } => {
            assert_eq!((id, peer, secure), (flow.id, flow.peer, flow.secure));
            assert_eq!(
                message,
                SipMessage::parse_datagram(SIP.as_bytes(), &ParseLimits::default()).unwrap()
            );
        }
        _ => panic!("SIP Message must precede Closed on the same flow"),
    }
}

fn closed(listener: &Listener, flow: &Flow) {
    match listener.events.recv_timeout(TIMEOUT).unwrap() {
        Event::Closed { id } => assert_eq!(id, flow.id),
        _ => panic!("expected one terminal Closed event"),
    }
    assert!(!flow.alive.load(Ordering::Acquire));
    assert!(matches!(
        listener.events.try_recv(),
        Err(TryRecvError::Empty)
    ));
}

fn final_snapshot(listener: &mut Listener, flow: &Flow, expected: CloseSnapshot) {
    let snapshot = listener.finish();
    assert_eq!(snapshot.accepted, 1);
    assert_eq!(snapshot.upgraded, 1);
    assert_eq!(snapshot.post_upgrade_failure, 0);
    assert_eq!(snapshot.invalid, 0, "close errors are not handshake errors");
    assert_eq!(snapshot.closed, expected, "exactly one terminal reason");
    assert!(!flow.alive.load(Ordering::Acquire));
    assert_eq!(
        flow.output.try_send(SIP.as_bytes().to_vec()),
        Err(WriteError::Closed)
    );
}

#[test]
fn peer_close_codes_are_exclusive_and_not_local_protocol_errors() {
    for (code, expected) in [
        (
            Some(1000),
            CloseSnapshot {
                peer_normal: 1,
                ..Default::default()
            },
        ),
        (
            None,
            CloseSnapshot {
                peer_normal: 1,
                ..Default::default()
            },
        ),
        (
            Some(1002),
            CloseSnapshot {
                peer_protocol: 1,
                ..Default::default()
            },
        ),
        (
            Some(1008),
            CloseSnapshot {
                peer_other: 1,
                ..Default::default()
            },
        ),
    ] {
        let mut listener = Listener::start(None, 8);
        let mut peer = Peer::connect(&listener, None);
        let flow = opened(&listener, &peer, false);
        peer.sip();
        message(&listener, &flow);
        assert!(flow.alive.load(Ordering::Acquire));
        peer.close(code);
        closed(&listener, &flow);
        final_snapshot(&mut listener, &flow, expected);
    }
}

#[test]
fn bad_frame_bad_sip_and_eof_have_distinct_terminal_reasons() {
    for case in 0..3 {
        let mut listener = Listener::start(None, 8);
        let mut peer = Peer::connect(&listener, None);
        let flow = opened(&listener, &peer, false);
        peer.sip();
        message(&listener, &flow);
        let expected = match case {
            0 => {
                // A real unmasked client frame violates RFC 6455. It is not a
                // well-formed peer Close carrying status 1002.
                peer.socket.get_mut().write_all(&[0x81, 0x00]).unwrap();
                peer.socket.get_mut().flush().unwrap();
                CloseSnapshot {
                    protocol: 1,
                    ..Default::default()
                }
            }
            1 => {
                peer.socket.send(Message::Text("not SIP".into())).unwrap();
                CloseSnapshot {
                    invalid_sip: 1,
                    ..Default::default()
                }
            }
            _ => {
                peer.tcp.shutdown(Shutdown::Write).unwrap();
                CloseSnapshot {
                    abrupt: 1,
                    ..Default::default()
                }
            }
        };
        closed(&listener, &flow);
        final_snapshot(&mut listener, &flow, expected);
    }
}

#[test]
fn saturated_events_count_the_close_even_when_closed_notification_is_dropped() {
    let mut listener = Listener::start(None, 1);
    let mut peer = Peer::connect(&listener, None);
    let flow = opened(&listener, &peer, false);
    // Keep the receiver untouched: first Message fills the sole slot, second
    // Message fails admission, and Closed has no available slot either.
    peer.sip();
    peer.sip();
    let deadline = Instant::now() + TIMEOUT;
    while flow.alive.load(Ordering::Acquire) && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(1));
    }
    assert!(
        !flow.alive.load(Ordering::Acquire),
        "queue overload must terminate"
    );
    final_snapshot(
        &mut listener,
        &flow,
        CloseSnapshot {
            event_queue: 1,
            ..Default::default()
        },
    );
    message(&listener, &flow);
    assert!(matches!(
        listener.events.try_recv(),
        Err(TryRecvError::Disconnected)
    ));
}

#[test]
fn shutdown_after_open_counts_once_and_clears_liveness_before_closed() {
    let mut listener = Listener::start(None, 8);
    let mut peer = Peer::connect(&listener, None);
    let flow = opened(&listener, &peer, false);
    peer.sip();
    message(&listener, &flow);
    assert!(flow.alive.load(Ordering::Acquire));
    final_snapshot(
        &mut listener,
        &flow,
        CloseSnapshot {
            shutdown: 1,
            ..Default::default()
        },
    );
    assert!(matches!(
        listener.events.recv_timeout(TIMEOUT).unwrap(),
        Event::Closed { id } if id == flow.id
    ));
    assert!(!flow.alive.load(Ordering::Acquire));
    assert!(matches!(
        listener.events.try_recv(),
        Err(TryRecvError::Disconnected)
    ));
}

#[allow(deprecated)] // The workspace pins the ring provider.
fn tls_configs() -> (Arc<rustls::ServerConfig>, Arc<rustls::ClientConfig>) {
    // Reuse the existing synthetic identity; no generated certificates or keys
    // are written into the checkout. Trust and hostname verification stay on.
    let certificate = include_bytes!("../../../lab/ws-native/test-cert.pem");
    let key = include_bytes!("../../../lab/ws-native/test-key.pem");
    let server = server_tls_pem(certificate, key).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(certificate).unwrap())
        .unwrap();
    let client = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    (server, Arc::new(client))
}

#[test]
fn verified_wss_close_counters_are_isolated_from_a_live_ws_listener() {
    let (server_tls, client_tls) = tls_configs();
    let mut ws = Listener::start(None, 8);
    let mut wss = Listener::start(Some(server_tls), 8);
    let mut ws_peer = Peer::connect(&ws, None);
    let ws_flow = opened(&ws, &ws_peer, false);
    let mut wss_peer = Peer::connect(&wss, Some(client_tls));
    let wss_flow = opened(&wss, &wss_peer, true);
    wss_peer.sip();
    message(&wss, &wss_flow);
    wss_peer.close(Some(1000));
    closed(&wss, &wss_flow);
    final_snapshot(
        &mut wss,
        &wss_flow,
        CloseSnapshot {
            peer_normal: 1,
            ..Default::default()
        },
    );
    assert_eq!(ws.snapshot().closed, CloseSnapshot::default());
    assert!(ws_flow.alive.load(Ordering::Acquire));
    ws_peer.sip();
    message(&ws, &ws_flow);
    ws_peer.close(Some(1002));
    closed(&ws, &ws_flow);
    final_snapshot(
        &mut ws,
        &ws_flow,
        CloseSnapshot {
            peer_protocol: 1,
            ..Default::default()
        },
    );
}
