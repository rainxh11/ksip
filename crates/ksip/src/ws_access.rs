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

/// One owner stores flows by opaque identity, not by a browser's transient source port.
#[derive(Default)]
pub struct Registry {
    flows: HashMap<NonZeroU64, Flow>,
}
impl Registry {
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
                if !fields
                    .via
                    .transport
                    .eq_ignore_ascii_case(if secure { "WSS" } else { "WS" })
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
    servers: Vec<native::Server>,
    receiver: Receiver<Event>,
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
        let mut servers: Vec<native::Server> = Vec::new();
        let listeners = [
            settings.ws_listen.map(|address| (address, None)),
            settings
                .wss
                .as_ref()
                .zip(tls)
                .map(|(wss, tls)| (wss.listen, Some(tls))),
        ];
        for (address, tls) in listeners.into_iter().flatten() {
            match native::Server::start_with_origins(
                address,
                tls,
                ids.clone(),
                sender.clone(),
                stopping.clone(),
                settings.allowed_origins.clone(),
            ) {
                Ok(server) => servers.push(server),
                Err(error) => {
                    stopping.store(true, Ordering::Release);
                    for server in servers {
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
            .map(native::Server::local_addr)
            .collect()
    }
    pub fn try_recv(&self) -> Option<Event> {
        self.receiver.try_recv().ok()
    }
    /// The shared stop flag must be set before joining.
    pub fn join(self) {
        for server in self.servers {
            server.join();
        }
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

    fn frame(socket: &mut TcpStream, payload: &[u8]) {
        assert!(payload.len() < 126);
        let mask = [1, 2, 3, 4];
        let mut bytes = vec![0x81, 0x80 | payload.len() as u8];
        bytes.extend_from_slice(&mask);
        bytes.extend(payload.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
        socket.write_all(&bytes).unwrap();
    }
    fn next(servers: &WebSocketServers) -> Event {
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            if let Some(event) = servers.try_recv() {
                return event;
            }
            assert!(Instant::now() < deadline);
            std::thread::yield_now();
        }
    }
    #[test]
    fn loopback_registry_limits_methods_and_reaps_disconnected_id() {
        let stop = Arc::new(AtomicBool::new(false));
        let config = WebSocketConfig {
            ws_listen: Some("127.0.0.1:0".parse().unwrap()),
            wss: None,
            allowed_origins: vec![],
        };
        let servers =
            WebSocketServers::start(&config, stop.clone(), Arc::new(AtomicU64::new(7))).unwrap();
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
        drop(socket);
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let closed = registry.reap().contains(&id);
            if closed {
                break;
            }
            assert!(Instant::now() < deadline);
            std::thread::yield_now();
        }
        assert_eq!(
            registry.send(id, options.to_vec()),
            Err(native::WriteError::Closed)
        );
        stop.store(true, Ordering::Release);
        servers.join();
    }
}
