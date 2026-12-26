//! Restricted native TCP/TLS listener: local health only, no guest or relay.
use ksip_config::StreamConfig;
use ksip_sip::StartLine;
use ksip_transport::connection::{
    Connection, Limits, Listener, PollEvent, VerifiedServerConfig, server_config_pem,
};
use ksip_transport::framing::StreamEvent;
use std::io;
use std::net::SocketAddr;
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicU64, Ordering},
    mpsc::{self, Receiver, SyncSender, TryRecvError},
};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const MAX_CONNECTIONS_PER_LISTENER: usize = 64;
const MAX_MESSAGES_PER_CONNECTION: usize = 256;
const PROXY_IDLE_TIMEOUT: Duration = Duration::from_secs(300);

/// Events are serialized on the native transaction owner, not on peer workers.
pub enum ProxyEvent {
    Open {
        id: u64,
        peer: SocketAddr,
        tls: bool,
        output: SyncSender<Vec<u8>>,
        alive: Arc<AtomicBool>,
    },
    Message {
        id: u64,
        peer: SocketAddr,
        tls: bool,
        message: ksip_sip::Message,
    },
}

pub struct ProxyInput {
    receiver: Receiver<ProxyEvent>,
}
impl ProxyInput {
    pub fn try_recv(&self) -> Option<ProxyEvent> {
        self.receiver.try_recv().ok()
    }
}

#[derive(Clone)]
struct ProxySender {
    sender: SyncSender<ProxyEvent>,
    next_id: Arc<AtomicU64>,
}

/// Owns acceptor threads; caller sets the shared stop flag before joining.
pub struct StreamServers {
    threads: Vec<JoinHandle<()>>,
    addresses: Vec<SocketAddr>,
}
impl StreamServers {
    pub fn start(config: &StreamConfig, stopping: Arc<AtomicBool>) -> io::Result<Self> {
        Self::start_inner(config, stopping, None)
    }
    pub fn start_proxy(
        config: &StreamConfig,
        stopping: Arc<AtomicBool>,
    ) -> io::Result<(Self, ProxyInput)> {
        Self::start_proxy_with_ids(config, stopping, Arc::new(AtomicU64::new(1)))
    }
    /// Share a nonzero, monotonically allocated flow-ID namespace with other listeners.
    pub fn start_proxy_with_ids(
        config: &StreamConfig,
        stopping: Arc<AtomicBool>,
        ids: Arc<AtomicU64>,
    ) -> io::Result<(Self, ProxyInput)> {
        if ids.load(Ordering::Acquire) == 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "zero flow ID"));
        }
        let (sender, receiver) = mpsc::sync_channel(256);
        let proxy = ProxySender {
            sender,
            next_id: ids,
        };
        Ok((
            Self::start_inner(config, stopping, Some(proxy))?,
            ProxyInput { receiver },
        ))
    }
    fn start_inner(
        config: &StreamConfig,
        stopping: Arc<AtomicBool>,
        proxy: Option<ProxySender>,
    ) -> io::Result<Self> {
        let limits = Limits {
            max_connections: MAX_CONNECTIONS_PER_LISTENER,
            ..Limits::default()
        };
        let tls = config
            .tls
            .as_ref()
            .map(|t| server_config_pem(&t.certificate, &t.private_key, &t.client_ca))
            .transpose()?;
        // Bind every requested listener before starting threads, so startup is atomic.
        let mut listeners = Vec::new();
        if let Some(address) = config.tcp_listen {
            listeners.push((Listener::bind(address, limits)?, None));
        }
        if let (Some(settings), Some(tls)) = (&config.tls, tls) {
            listeners.push((Listener::bind(settings.listen, limits)?, Some(tls)));
        }
        if listeners.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "no stream listeners",
            ));
        }
        let addresses = listeners
            .iter()
            .map(|(listener, _)| listener.local_addr())
            .collect::<io::Result<Vec<_>>>()?;
        let mut threads = Vec::new();
        for (listener, tls) in listeners {
            let worker_stop = Arc::clone(&stopping);
            let proxy = proxy.clone();
            match thread::Builder::new()
                .name("ksip-stream-accept".into())
                .spawn(move || accept_loop(listener, tls, worker_stop, proxy))
            {
                Ok(handle) => threads.push(handle),
                Err(error) => {
                    stopping.store(true, Ordering::Release);
                    for handle in threads {
                        let _ = handle.join();
                    }
                    return Err(error);
                }
            }
        }
        Ok(Self { threads, addresses })
    }
    pub fn addresses(&self) -> &[SocketAddr] {
        &self.addresses
    }
    pub fn join(self) {
        for thread in self.threads {
            let _ = thread.join();
        }
    }
}

fn accept_loop(
    listener: Listener,
    tls: Option<VerifiedServerConfig>,
    stopping: Arc<AtomicBool>,
    proxy: Option<ProxySender>,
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
        // A permit can be released just before its thread is observable as
        // finished. Bound retained join handles independently of permits so
        // rapid connection churn cannot accumulate worker handles.
        if workers.len() >= MAX_CONNECTIONS_PER_LISTENER {
            thread::sleep(Duration::from_millis(10));
            continue;
        }
        match listener.accept() {
            Ok(Some(connection)) => {
                let tls = tls.clone();
                let stopping = Arc::clone(&stopping);
                let proxy = proxy.clone();
                if let Ok(handle) = thread::Builder::new()
                    .name("ksip-stream-peer".into())
                    .spawn(move || serve(connection, tls, stopping, proxy))
                {
                    workers.push(handle);
                }
            }
            Ok(None) => thread::sleep(Duration::from_millis(10)),
            Err(_) => thread::sleep(Duration::from_millis(10)),
        }
    }
    for worker in workers {
        let _ = worker.join();
    }
}

fn serve(
    mut connection: Connection,
    tls: Option<VerifiedServerConfig>,
    stopping: Arc<AtomicBool>,
    proxy: Option<ProxySender>,
) {
    let is_tls = tls.is_some();
    let expected_transport = if let Some(config) = tls {
        match connection.into_tls_server(config) {
            Ok(secured) => connection = secured,
            Err(_) => return,
        }
        "TLS"
    } else {
        "TCP"
    };
    if let Some(proxy) = proxy {
        serve_proxy(connection, expected_transport, is_tls, stopping, proxy);
        return;
    }
    for _ in 0..MAX_MESSAGES_PER_CONNECTION {
        if stopping.load(Ordering::Acquire) {
            break;
        }
        match connection.read_event() {
            Ok(Some(StreamEvent::KeepAlive)) => continue,
            Ok(Some(StreamEvent::Message(message))) => {
                // Do not reflect a request claiming a different transport or an invalid transaction.
                if !matches!(message.start_line(), StartLine::Request { .. }) {
                    break;
                }
                let Ok(fields) = message.transaction_fields() else {
                    break;
                };
                if !fields
                    .via
                    .transport
                    .eq_ignore_ascii_case(expected_transport)
                {
                    break;
                }
                let decision = crate::process_message(&message);
                if let Some(response) = decision.response
                    && connection.write_frame(&response).is_err()
                {
                    break;
                }
            }
            Ok(None) | Err(_) => break,
        }
    }
}

fn serve_proxy(
    mut connection: Connection,
    expected: &str,
    tls: bool,
    stopping: Arc<AtomicBool>,
    proxy: ProxySender,
) {
    let Ok(peer) = connection.peer_addr() else {
        return;
    };
    let Ok(id) = proxy
        .next_id
        .try_update(Ordering::AcqRel, Ordering::Acquire, |id| {
            if id == 0 { None } else { id.checked_add(1) }
        })
    else {
        return;
    };
    let alive = Arc::new(AtomicBool::new(true));
    let (output, writes) = mpsc::sync_channel::<Vec<u8>>(16);
    if proxy
        .sender
        .try_send(ProxyEvent::Open {
            id,
            peer,
            tls,
            output,
            alive: Arc::clone(&alive),
        })
        .is_err()
    {
        return;
    }
    let mut messages = 0;
    let admission_deadline = Instant::now() + Limits::default().read_timeout;
    let mut admitted = false;
    while !stopping.load(Ordering::Acquire) && messages < MAX_MESSAGES_PER_CONNECTION {
        // CRLF keepalives must not renew the initial SIP admission budget.
        if !admitted && Instant::now() >= admission_deadline {
            break;
        }
        match writes.try_recv() {
            Ok(bytes) => {
                if connection.write_frame(&bytes).is_err() {
                    break;
                }
            }
            Err(TryRecvError::Disconnected) => break,
            Err(TryRecvError::Empty) => {}
        }
        match connection.poll_event(Duration::from_millis(20)) {
            Ok(PollEvent::Event(StreamEvent::KeepAlive)) | Ok(PollEvent::Pending) => {}
            Ok(PollEvent::Event(StreamEvent::Message(message))) => {
                if !admitted && Instant::now() >= admission_deadline {
                    break;
                }
                messages += 1;
                let Ok(fields) = message.transaction_fields() else {
                    break;
                };
                if !fields.via.transport.eq_ignore_ascii_case(expected) {
                    break;
                }
                let decision = crate::process_message(&message);
                let accepted = if let Some(response) = decision.response {
                    if connection.write_frame(&response).is_err() {
                        break;
                    }
                    true
                } else if !matches!(message.start_line(), StartLine::Request { uri, .. } if uri == "sip:health@localhost")
                {
                    if proxy
                        .sender
                        .try_send(ProxyEvent::Message {
                            id,
                            peer,
                            tls,
                            message,
                        })
                        .is_err()
                    {
                        break;
                    }
                    true
                } else {
                    false
                };
                if !admitted && accepted {
                    if Instant::now() >= admission_deadline
                        || connection.enable_idle_timeout(PROXY_IDLE_TIMEOUT).is_err()
                    {
                        break;
                    }
                    admitted = true;
                }
            }
            Ok(PollEvent::Closed) | Err(_) => break,
        }
    }
    alive.store(false, Ordering::Release);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpStream;

    #[test]
    fn proxy_listeners_share_nonzero_flow_ids() {
        let config = StreamConfig {
            tcp_listen: Some("127.0.0.1:0".parse().unwrap()),
            tls: None,
        };
        let stop = Arc::new(AtomicBool::new(false));
        assert!(
            StreamServers::start_proxy_with_ids(
                &config,
                Arc::clone(&stop),
                Arc::new(AtomicU64::new(0))
            )
            .is_err()
        );
        let ids = Arc::new(AtomicU64::new(1));
        let (first, a) =
            StreamServers::start_proxy_with_ids(&config, Arc::clone(&stop), Arc::clone(&ids))
                .unwrap();
        let (second, b) =
            StreamServers::start_proxy_with_ids(&config, Arc::clone(&stop), Arc::clone(&ids))
                .unwrap();
        let _first_peer = TcpStream::connect(first.addresses()[0]).unwrap();
        let _second_peer = TcpStream::connect(second.addresses()[0]).unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        let (mut first_id, mut second_id) = (None, None);
        while first_id.is_none() || second_id.is_none() {
            if let Some(ProxyEvent::Open { id, .. }) = a.try_recv() {
                first_id = Some(id);
            }
            if let Some(ProxyEvent::Open { id, .. }) = b.try_recv() {
                second_id = Some(id);
            }
            assert!(std::time::Instant::now() < deadline);
            thread::sleep(Duration::from_millis(5));
        }
        assert_ne!(first_id, second_id);
        assert!(first_id.unwrap() > 0 && second_id.unwrap() > 0);
        stop.store(true, Ordering::Release);
        first.join();
        second.join();
    }

    fn request(method: &str, uri: &str, via: &str) -> Vec<u8> {
        format!("{method} {uri} SIP/2.0\r\nVia: SIP/2.0/{via} 127.0.0.1:5061;branch=z9hG4bK-test\r\nFrom: <sip:a@localhost>;tag=1\r\nTo: <sip:b@localhost>\r\nCall-ID: lab\r\nCSeq: 1 {method}\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n").into_bytes()
    }
    #[test]
    fn tcp_local_only_ack_silence_and_transport_validation() {
        let config = StreamConfig {
            tcp_listen: Some("127.0.0.1:0".parse().unwrap()),
            tls: None,
        };
        let stop = Arc::new(AtomicBool::new(false));
        let servers = StreamServers::start(&config, Arc::clone(&stop)).unwrap();
        let mut socket = TcpStream::connect(servers.addresses()[0]).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();
        let mut input = request("ACK", "sip:health@localhost", "TCP");
        input.extend_from_slice(&request("OPTIONS", "sip:outside@example.org", "TCP"));
        input.extend_from_slice(&request("OPTIONS", "sip:health@localhost", "TCP"));
        socket.write_all(&input).unwrap();
        let mut response = [0_u8; 2048];
        let mut bytes = Vec::new();
        while !bytes.windows(4).any(|x| x == b"\r\n\r\n") {
            let n = socket.read(&mut response).unwrap();
            assert_ne!(n, 0);
            bytes.extend_from_slice(&response[..n]);
            assert!(bytes.len() < 2048);
        }
        let parsed =
            ksip_sip::Message::parse_datagram(&bytes, &ksip_sip::ParseLimits::default()).unwrap();
        assert!(matches!(
            parsed.start_line(),
            StartLine::Response { status: 200, .. }
        ));
        assert!(
            matches!(socket.read(&mut response), Err(ref e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut))
        );
        drop(socket);
        let mut wrong = TcpStream::connect(servers.addresses()[0]).unwrap();
        wrong
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        wrong
            .write_all(&request("OPTIONS", "sip:health@localhost", "UDP"))
            .unwrap();
        assert_eq!(wrong.read(&mut response).unwrap(), 0);
        drop(wrong);
        stop.store(true, Ordering::Release);
        let started = std::time::Instant::now();
        servers.join();
        assert!(started.elapsed() < Duration::from_secs(2));
    }
}
