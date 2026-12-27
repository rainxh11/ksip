//! Adapter between configured native WS listeners and the transaction owner.
use ksip_config::WebSocketConfig;
use ksip_ws_edge::native::{self, Event};
use std::{
    collections::HashMap,
    io,
    net::SocketAddr,
    num::NonZeroU64,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc::{self, Receiver},
    },
};

const MAX_FLOWS: usize = 128;

struct Flow {
    peer: SocketAddr,
    secure: bool,
    output: native::Output,
    alive: Arc<AtomicBool>,
}

/// Events admitted to the native owner. No REGISTER is authorized by this registry.
pub enum Incoming {
    Register {
        id: NonZeroU64,
        peer: SocketAddr,
        secure: bool,
        alive: Arc<AtomicBool>,
        message: ksip_sip::Message,
    },
    LocalOptions {
        id: NonZeroU64,
        message: ksip_sip::Message,
    },
    Disconnected {
        id: NonZeroU64,
    },
}

/// Opt-in access events; admission does not authorize routing or correlate responses.
pub enum AccessIncoming {
    Registration(Incoming),
    Call {
        id: NonZeroU64,
        peer: SocketAddr,
        secure: bool,
        alive: Arc<AtomicBool>,
        message: ksip_sip::Message,
    },
}

fn bounded_message(message: &ksip_sip::Message) -> bool {
    let limits = ksip_sip::ParseLimits::default();
    if message.body().len() > limits.max_body_bytes {
        return false;
    }
    let start_len = match message.start_line() {
        ksip_sip::StartLine::Request { method, uri } => {
            if uri.len() > limits.max_uri_bytes {
                return false;
            }
            method.len().saturating_add(uri.len()).saturating_add(11)
        }
        ksip_sip::StartLine::Response { reason, .. } => reason.len().saturating_add(15),
    };
    let mut headers_len = 0usize;
    let mut count = 0usize;
    for (name, value) in message.headers() {
        count = count.saturating_add(1);
        headers_len = headers_len
            .saturating_add(name.len())
            .saturating_add(value.len())
            .saturating_add(4);
        if count > limits.max_headers || headers_len > limits.max_header_bytes {
            return false;
        }
    }
    if start_len
        .saturating_add(headers_len)
        .saturating_add(message.body().len())
        .saturating_add(2)
        > limits.max_message_bytes
    {
        return false;
    }
    ksip_sip::Message::parse_datagram(&message.serialize(), &limits).is_ok()
}

fn call_method(method: &str) -> bool {
    matches!(
        method,
        "INVITE"
            | "UPDATE"
            | "PRACK"
            | "ACK"
            | "CANCEL"
            | "BYE"
            | "INFO"
            | "REFER"
            | "NOTIFY"
            | "SUBSCRIBE"
            | "OPTIONS"
    )
}

/// One owner stores flows by opaque identity, not by a browser's transient source port.
#[derive(Default)]
pub struct Registry {
    flows: HashMap<NonZeroU64, Flow>,
}
impl Registry {
    /// Clone the bounded writer only for the exact live socket incarnation.
    pub fn writer(&self, id: NonZeroU64) -> Option<native::Output> {
        let flow = self.flows.get(&id)?;
        flow.alive
            .load(Ordering::Acquire)
            .then(|| flow.output.clone())
    }
    /// Reconstruct an endpoint only from an open native flow. The caller must
    /// still check the registration and recheck liveness before each send.
    pub fn flow(&self, id: NonZeroU64) -> Option<crate::access::calls::Flow> {
        let flow = self.flows.get(&id)?;
        flow.alive
            .load(Ordering::Acquire)
            .then(|| crate::access::calls::Flow {
                id,
                peer: flow.peer,
                secure: flow.secure,
                alive: flow.alive.clone(),
            })
    }

    pub fn ingest(&mut self, event: Event) -> Option<Incoming> {
        match event {
            Event::Open {
                id,
                peer,
                secure,
                output,
                alive,
            } => {
                let id = NonZeroU64::new(id)?;
                if !alive.load(Ordering::Acquire)
                    || self.flows.len() >= MAX_FLOWS
                    || self.flows.contains_key(&id)
                {
                    return None;
                }
                self.flows.insert(
                    id,
                    Flow {
                        peer,
                        secure,
                        output,
                        alive,
                    },
                );
                None
            }
            Event::Message {
                id,
                peer,
                secure,
                message,
            } => {
                let id = NonZeroU64::new(id)?;
                let flow = self.flows.get(&id)?;
                if flow.peer != peer || flow.secure != secure || !flow.alive.load(Ordering::Acquire)
                {
                    return None;
                }
                let fields = message.transaction_fields().ok()?;
                if !(fields.via.transport.eq_ignore_ascii_case("WS")
                    || (secure && fields.via.transport.eq_ignore_ascii_case("WSS")))
                {
                    return None;
                }
                match message.start_line() {
                    ksip_sip::StartLine::Request { method, .. } if method == "REGISTER" => {
                        Some(Incoming::Register {
                            id,
                            peer,
                            secure,
                            alive: flow.alive.clone(),
                            message,
                        })
                    }
                    ksip_sip::StartLine::Request { method, uri }
                        if method == "OPTIONS" && uri == "sip:health@localhost" =>
                    {
                        Some(Incoming::LocalOptions { id, message })
                    }
                    _ => None,
                }
            }
            Event::Closed { id } => {
                let id = NonZeroU64::new(id)?;
                self.flows
                    .remove(&id)
                    .map(|_| Incoming::Disconnected { id })
            }
        }
    }

    /// Opt in to bounded call traffic. The caller must still authorize requests
    /// and match responses to a live native transaction before acting on either.
    pub fn ingest_access(&mut self, event: Event) -> Option<AccessIncoming> {
        let Event::Message {
            id,
            peer,
            secure,
            message,
        } = event
        else {
            return self.ingest(event).map(AccessIncoming::Registration);
        };
        let is_local = matches!(message.start_line(), ksip_sip::StartLine::Request { method, uri }
            if method == "REGISTER" || (method == "OPTIONS" && uri == "sip:health@localhost"));
        if is_local {
            return self
                .ingest(Event::Message {
                    id,
                    peer,
                    secure,
                    message,
                })
                .map(AccessIncoming::Registration);
        }
        let id = NonZeroU64::new(id)?;
        let flow = self.flows.get(&id)?;
        if flow.peer != peer || flow.secure != secure || !flow.alive.load(Ordering::Acquire) {
            return None;
        }
        if !bounded_message(&message) {
            return None;
        }
        let fields = message.transaction_fields().ok()?;
        // Some clients use WS in Via even on TLS. Trust native flow metadata
        // for security and never upgrade a plaintext flow from a header.
        if !(fields.via.transport.eq_ignore_ascii_case("WS")
            || (secure && fields.via.transport.eq_ignore_ascii_case("WSS")))
            || fields.from_tag.is_none()
            || !call_method(fields.cseq_method)
        {
            return None;
        }
        Some(AccessIncoming::Call {
            id,
            peer,
            secure,
            alive: flow.alive.clone(),
            message,
        })
    }

    /// Check current liveness, including a close whose event has not yet arrived.
    pub fn is_live(&self, id: NonZeroU64) -> bool {
        self.flows
            .get(&id)
            .is_some_and(|flow| flow.alive.load(Ordering::Acquire))
    }

    /// Returns every newly dead flow even when a bounded close notification was dropped.
    pub fn reap(&mut self) -> Vec<NonZeroU64> {
        let dead: Vec<_> = self
            .flows
            .iter()
            .filter_map(|(id, flow)| (!flow.alive.load(Ordering::Acquire)).then_some(*id))
            .collect();
        for id in &dead {
            self.flows.remove(id);
        }
        dead
    }

    /// Successful enqueue does not assert network delivery.
    pub fn send(&self, id: NonZeroU64, bytes: Vec<u8>) -> Result<(), native::WriteError> {
        let flow = self.flows.get(&id).ok_or(native::WriteError::Closed)?;
        if !flow.alive.load(Ordering::Acquire) {
            return Err(native::WriteError::Closed);
        }
        flow.output.try_send(bytes)
    }
}

/// Listener handles and a bounded event queue; messages are consumed by one owner.
pub struct WebSocketServers {
    servers: Vec<(ListenerKind, native::Server)>,
    receiver: Receiver<Event>,
}

/// Fixed transport labels independent of which listeners are enabled.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ListenerKind {
    Ws,
    Wss,
}

impl WebSocketServers {
    /// The allocator is shared with all other reliable transports for this process.
    pub fn start(
        settings: &WebSocketConfig,
        stopping: Arc<AtomicBool>,
        ids: Arc<AtomicU64>,
    ) -> io::Result<Self> {
        let tls = settings
            .wss
            .as_ref()
            .map(|wss| native::server_tls_pem(&wss.certificate, &wss.private_key))
            .transpose()?;
        let (sender, receiver) = mpsc::sync_channel(256);
        let mut servers: Vec<(ListenerKind, native::Server)> = Vec::new();
        let listeners = [
            settings
                .ws_listen
                .map(|address| (ListenerKind::Ws, address, None)),
            settings
                .wss
                .as_ref()
                .zip(tls)
                .map(|(wss, tls)| (ListenerKind::Wss, wss.listen, Some(tls))),
        ];
        for (kind, address, tls) in listeners.into_iter().flatten() {
            match native::Server::start_with_proxy(
                address,
                tls,
                ids.clone(),
                sender.clone(),
                stopping.clone(),
                settings.allowed_origins.clone(),
                settings.trusted_wss_proxy,
            ) {
                Ok(server) => servers.push((kind, server)),
                Err(error) => {
                    stopping.store(true, Ordering::Release);
                    for (_, server) in servers {
                        server.join();
                    }
                    return Err(error);
                }
            }
        }
        if servers.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "no websocket listeners",
            ));
        }
        Ok(Self { servers, receiver })
    }

    pub fn addresses(&self) -> Vec<SocketAddr> {
        self.servers
            .iter()
            .map(|(_, server)| server.local_addr())
            .collect()
    }
    pub fn handshake_snapshots(
        &self,
    ) -> impl Iterator<Item = (ListenerKind, native::HandshakeSnapshot)> + '_ {
        self.servers
            .iter()
            .map(|(kind, server)| (*kind, server.handshake_snapshot()))
    }
    pub fn try_recv(&self) -> Option<Event> {
        self.receiver.try_recv().ok()
    }

    /// Wake the SIP owner on the next event or its next non-WS service deadline.
    pub fn recv_timeout(&self, timeout: std::time::Duration) -> Option<Event> {
        self.receiver.recv_timeout(timeout).ok()
    }
    /// The shared stop flag must be set before joining.
    pub fn join(self) {
        for (_, server) in self.servers {
            server.join();
        }
    }
    /// Joins each listener before capturing its final aggregate counters.
    pub fn join_with_snapshots(self) -> Vec<(ListenerKind, Option<native::HandshakeSnapshot>)> {
        self.servers
            .into_iter()
            .map(|(kind, server)| (kind, server.join_with_snapshot().ok()))
            .collect()
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{Read, Write},
        net::TcpStream,
        time::{Duration, Instant},
    };

    #[test]
    fn wss_only_snapshot_is_labeled_and_finalized_after_worker_exit() {
        let stopping = Arc::new(AtomicBool::new(false));
        let settings = WebSocketConfig {
            registrar_calls: false,
            trusted_wss_proxy: None,
            ws_listen: None,
            wss: Some(ksip_config::WebSocketTls {
                listen: "127.0.0.1:0".parse().unwrap(),
                certificate: include_bytes!("../../../lab/ws-native/test-cert.pem").to_vec(),
                private_key: include_bytes!("../../../lab/ws-native/test-key.pem")
                    .to_vec()
                    .into(),
            }),
            allowed_origins: Vec::new(),
        };
        let servers =
            WebSocketServers::start(&settings, stopping.clone(), Arc::new(AtomicU64::new(1)))
                .unwrap();
        let initial: Vec<_> = servers.handshake_snapshots().collect();
        assert_eq!(initial.len(), 1);
        assert_eq!(initial[0].0, ListenerKind::Wss);
        let socket = TcpStream::connect(servers.addresses()[0]).unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        while servers.handshake_snapshots().next().unwrap().1.accepted == 0
            && Instant::now() < deadline
        {
            std::thread::yield_now();
        }
        assert_eq!(servers.handshake_snapshots().next().unwrap().1.accepted, 1);
        stopping.store(true, Ordering::Release);
        drop(socket);
        let final_snapshots = servers.join_with_snapshots();
        assert_eq!(final_snapshots.len(), 1);
        assert_eq!(final_snapshots[0].0, ListenerKind::Wss);
        let final_snapshot = final_snapshots[0].1.unwrap();
        assert_eq!(final_snapshot.accepted, 1);
        assert_eq!(final_snapshot.upgraded, 0);
        assert_eq!(
            final_snapshot.io_failure
                + final_snapshot.invalid
                + final_snapshot.other_failure
                + final_snapshot.timeout_or_interrupted,
            1
        );
    }

    #[test]
    fn ws_and_wss_snapshots_keep_distinct_fixed_labels() {
        let stopping = Arc::new(AtomicBool::new(false));
        let settings = WebSocketConfig {
            registrar_calls: false,
            trusted_wss_proxy: None,
            ws_listen: Some("127.0.0.1:0".parse().unwrap()),
            wss: Some(ksip_config::WebSocketTls {
                listen: "127.0.0.1:0".parse().unwrap(),
                certificate: include_bytes!("../../../lab/ws-native/test-cert.pem").to_vec(),
                private_key: include_bytes!("../../../lab/ws-native/test-key.pem")
                    .to_vec()
                    .into(),
            }),
            allowed_origins: Vec::new(),
        };
        let servers =
            WebSocketServers::start(&settings, stopping.clone(), Arc::new(AtomicU64::new(1)))
                .unwrap();
        let socket = TcpStream::connect(servers.addresses()[0]).unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let snapshots: Vec<_> = servers.handshake_snapshots().collect();
            if snapshots[0].1.accepted == 1 {
                break;
            }
            assert!(Instant::now() < deadline);
            std::thread::yield_now();
        }
        let snapshots: Vec<_> = servers.handshake_snapshots().collect();
        assert_eq!(
            (snapshots[0].0, snapshots[0].1.accepted),
            (ListenerKind::Ws, 1)
        );
        assert_eq!(
            (snapshots[1].0, snapshots[1].1.accepted),
            (ListenerKind::Wss, 0)
        );
        stopping.store(true, Ordering::Release);
        drop(socket);
        servers.join();
    }

    fn frame(socket: &mut TcpStream, payload: &[u8]) {
        assert!(payload.len() < 126);
        let mask = [1, 2, 3, 4];
        let mut bytes = vec![0x81, 0x80 | payload.len() as u8];
        bytes.extend_from_slice(&mask);
        bytes.extend(payload.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
        socket.write_all(&bytes).unwrap();
    }
    fn next(servers: &WebSocketServers) -> Event {
        servers
            .recv_timeout(Duration::from_secs(2))
            .expect("expected the next ordered WS event")
    }
    #[test]
    fn loopback_registry_limits_methods_and_reaps_disconnected_id() {
        let stop = Arc::new(AtomicBool::new(false));
        let config = WebSocketConfig {
            registrar_calls: false,
            trusted_wss_proxy: None,
            ws_listen: Some("127.0.0.1:0".parse().unwrap()),
            wss: None,
            allowed_origins: vec![],
        };
        let servers =
            WebSocketServers::start(&config, stop.clone(), Arc::new(AtomicU64::new(7))).unwrap();
        assert_eq!(
            servers
                .handshake_snapshots()
                .map(|(kind, _)| kind)
                .collect::<Vec<_>>(),
            vec![ListenerKind::Ws]
        );
        let mut socket = TcpStream::connect(servers.addresses()[0]).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        socket.write_all(b"GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Protocol: sip\r\n\r\n").unwrap();
        let mut response = [0; 1024];
        let n = socket.read(&mut response).unwrap();
        assert!(response[..n].starts_with(b"HTTP/1.1 101"));
        let mut registry = Registry::default();
        assert!(registry.ingest(next(&servers)).is_none());
        // Compact headers keep this below the short-frame limit.
        let options = b"OPTIONS sip:health@localhost SIP/2.0\r\nv:SIP/2.0/WS x;branch=z9hG4bK1\r\nf:<sip:a@x>;tag=a\r\nt:<sip:b@x>\r\ni:x\r\nCSeq:1 OPTIONS\r\nl:0\r\n\r\n";
        // Use a standard extended frame when the SIP message exceeds 125 bytes.
        fn send(socket: &mut TcpStream, payload: &[u8]) {
            if payload.len() < 126 {
                return frame(socket, payload);
            }
            let mask = [1, 2, 3, 4];
            let mut bytes = vec![0x81, 0xfe];
            bytes.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            bytes.extend_from_slice(&mask);
            bytes.extend(payload.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
            socket.write_all(&bytes).unwrap();
        }
        send(&mut socket, options);
        let id = match registry.ingest(next(&servers)).unwrap() {
            Incoming::LocalOptions { id, .. } => id,
            _ => panic!("wrong event"),
        };
        assert_eq!(id.get(), 7);
        let register = String::from_utf8(options.to_vec())
            .unwrap()
            .replace("OPTIONS", "REGISTER");
        send(&mut socket, register.as_bytes());
        assert!(
            matches!(registry.ingest(next(&servers)), Some(Incoming::Register { id: received, .. }) if received == id)
        );
        let invite = String::from_utf8(options.to_vec())
            .unwrap()
            .replace("OPTIONS", "INVITE");
        send(&mut socket, invite.as_bytes());
        assert!(registry.ingest(next(&servers)).is_none());
        assert!(registry.is_live(id));
        let peer = registry.flows.get(&id).unwrap().peer;
        for method in [
            "INVITE",
            "UPDATE",
            "PRACK",
            "ACK",
            "CANCEL",
            "BYE",
            "INFO",
            "REFER",
            "NOTIFY",
            "OPTIONS",
            "SUBSCRIBE",
        ] {
            let call = String::from_utf8(options.to_vec())
                .unwrap()
                .replace("OPTIONS", method)
                .replace("sip:health@localhost", "sip:other@localhost");
            send(&mut socket, call.as_bytes());
            assert!(
                matches!(registry.ingest_access(next(&servers)), Some(AccessIncoming::Call { id: received, peer: received_peer, secure: false, .. }) if received == id && received_peer == peer)
            );
        }
        send(&mut socket, options);
        assert!(
            matches!(registry.ingest_access(next(&servers)), Some(AccessIncoming::Registration(Incoming::LocalOptions { id: received, .. })) if received == id)
        );
        send(&mut socket, register.as_bytes());
        assert!(
            matches!(registry.ingest_access(next(&servers)), Some(AccessIncoming::Registration(Incoming::Register { id: received, .. })) if received == id)
        );
        let response = b"SIP/2.0 200 OK\r\nv:SIP/2.0/WS x;branch=z9hG4bK1\r\nf:<sip:a@x>;tag=a\r\nt:<sip:b@x>;tag=b\r\ni:x\r\nCSeq:1 INVITE\r\nl:0\r\n\r\n";
        send(&mut socket, response);
        assert!(
            matches!(registry.ingest_access(next(&servers)), Some(AccessIncoming::Call { id: received, .. }) if received == id)
        );
        let bad_cseq = invite.replace("CSeq:1 INVITE", "CSeq:1 BYE");
        send(&mut socket, bad_cseq.as_bytes());
        assert!(registry.ingest_access(next(&servers)).is_none());
        let no_from_tag = invite.replace(";tag=a", "");
        send(&mut socket, no_from_tag.as_bytes());
        assert!(registry.ingest_access(next(&servers)).is_none());
        let unsupported = invite.replace("INVITE", "MESSAGE");
        send(&mut socket, unsupported.as_bytes());
        assert!(registry.ingest_access(next(&servers)).is_none());
        let message =
            ksip_sip::Message::parse_datagram(response, &ksip_sip::ParseLimits::default()).unwrap();
        assert!(
            registry
                .ingest_access(Event::Message {
                    id: id.get(),
                    peer: "127.0.0.1:1".parse().unwrap(),
                    secure: false,
                    message: message.clone()
                })
                .is_none()
        );
        assert!(
            registry
                .ingest_access(Event::Message {
                    id: id.get(),
                    peer,
                    secure: true,
                    message
                })
                .is_none()
        );
        let body = "x".repeat(49_153);
        let oversized = format!(
            "INVITE sip:b@x SIP/2.0\r\nv:SIP/2.0/WS x;branch=z9hG4bK1\r\nf:<sip:a@x>;tag=a\r\nt:<sip:b@x>\r\ni:x\r\nCSeq:1 INVITE\r\nl:{}\r\n\r\n{body}",
            body.len()
        );
        let permissive = ksip_sip::ParseLimits {
            max_body_bytes: 50_000,
            ..ksip_sip::ParseLimits::default()
        };
        let message = ksip_sip::Message::parse_datagram(oversized.as_bytes(), &permissive).unwrap();
        assert!(
            registry
                .ingest_access(Event::Message {
                    id: id.get(),
                    peer,
                    secure: false,
                    message
                })
                .is_none()
        );
        // Exercise secure-flow matching without claiming a TLS handshake.
        registry.flows.get_mut(&id).unwrap().secure = true;
        let secure_response = String::from_utf8(response.to_vec())
            .unwrap()
            .replace("SIP/2.0/WS ", "SIP/2.0/WSS ");
        let message = ksip_sip::Message::parse_datagram(
            secure_response.as_bytes(),
            &ksip_sip::ParseLimits::default(),
        )
        .unwrap();
        assert!(matches!(
            registry.ingest_access(Event::Message {
                id: id.get(),
                peer,
                secure: true,
                message
            }),
            Some(AccessIncoming::Call { secure: true, .. })
        ));
        let message =
            ksip_sip::Message::parse_datagram(response, &ksip_sip::ParseLimits::default()).unwrap();
        assert!(
            registry
                .ingest_access(Event::Message {
                    id: id.get(),
                    peer,
                    secure: true,
                    message
                })
                .is_some()
        );
        registry.flows.get_mut(&id).unwrap().secure = false;
        drop(socket);
        let deadline = Instant::now() + Duration::from_secs(2);
        while registry.is_live(id) {
            assert!(Instant::now() < deadline);
            std::thread::yield_now();
        }
        assert!(registry.reap().contains(&id));
        assert!(!registry.is_live(id));
        assert_eq!(
            registry.send(id, options.to_vec()),
            Err(native::WriteError::Closed)
        );
        stop.store(true, Ordering::Release);
        servers.join();
    }
}
