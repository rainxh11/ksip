use crate::config::{Carrier, Hep, Trust};
use rustls::{ClientConnection, StreamOwned};
use std::{
    io::{self, Read, Write},
    net::{TcpStream, UdpSocket},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering::Acquire},
    },
    time::{Duration, Instant},
};

// A peer that continuously trickles handshake bytes must not reset our budget.
pub(crate) struct Timed {
    socket: TcpStream,
    deadline: Instant,
}
impl Timed {
    pub(crate) fn connect(address: &std::net::SocketAddr, timeout: Duration) -> io::Result<Self> {
        let deadline = Instant::now() + timeout;
        let socket = TcpStream::connect_timeout(address, timeout)?;
        socket.set_nodelay(true)?;
        Ok(Self { socket, deadline })
    }
    fn remaining(&self) -> io::Result<Duration> {
        self.deadline
            .checked_duration_since(Instant::now())
            .filter(|t| !t.is_zero())
            .ok_or_else(|| io::ErrorKind::TimedOut.into())
    }
}
impl Read for Timed {
    fn read(&mut self, data: &mut [u8]) -> io::Result<usize> {
        self.socket.set_read_timeout(Some(self.remaining()?))?;
        self.socket.read(data)
    }
}
impl Write for Timed {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.socket.set_write_timeout(Some(self.remaining()?))?;
        self.socket.write(data)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.socket.flush()
    }
}
enum Link {
    Datagram(UdpSocket),
    Plain(Timed),
    Secure(Box<StreamOwned<ClientConnection, Timed>>),
}
pub enum Outcome {
    Sent,
    Unavailable,
    Uncertain,
    Expired,
    Revoked,
}
pub struct Sink {
    link: Option<Link>,
    trust: Option<Trust>,
    retry: Instant,
    failures: u32,
}
impl Sink {
    pub fn new(trust: Option<Trust>) -> Self {
        Self {
            link: None,
            trust,
            retry: Instant::now(),
            failures: 0,
        }
    }
    fn open(&self, h: &Hep) -> io::Result<Link> {
        let timeout = Duration::from_millis(h.timeout_ms);
        if h.transport == Carrier::Udp {
            let sock = UdpSocket::bind(if h.destination.is_ipv4() {
                "0.0.0.0:0"
            } else {
                "[::]:0"
            })?;
            sock.set_write_timeout(Some(timeout))?;
            sock.connect(h.destination)?;
            return Ok(Link::Datagram(sock));
        }
        let sock = Timed::connect(&h.destination, timeout)?;
        if let Some((cfg, name)) = &self.trust {
            let mut conn =
                ClientConnection::new(Arc::clone(cfg), name.clone()).map_err(io::Error::other)?;
            let mut sock = sock;
            conn.complete_io(&mut sock)?;
            return Ok(Link::Secure(Box::new(StreamOwned::new(conn, sock))));
        }
        Ok(Link::Plain(sock))
    }
    fn backoff(&mut self) {
        self.link = None;
        self.failures = (self.failures + 1).min(8);
        let millis = 20u64 << self.failures;
        let jitter = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .subsec_micros() as u64
            % (millis / 3);
        self.retry = Instant::now() + Duration::from_millis(millis + jitter);
    }
    pub fn send(
        &mut self,
        h: &Hep,
        bytes: &[u8],
        valid: &AtomicBool,
        deadline: Instant,
    ) -> Outcome {
        if self.link.is_none() {
            if Instant::now() < self.retry {
                return Outcome::Unavailable;
            }
            let opened = self.open(h);
            crate::service::connection_attempt(opened.is_ok());
            match opened {
                Ok(link) => self.link = Some(link),
                Err(_) => {
                    self.backoff();
                    return Outcome::Unavailable;
                }
            }
        }
        if !valid.load(Acquire) {
            return Outcome::Revoked;
        }
        if Instant::now() >= deadline {
            return Outcome::Expired;
        }
        let budget = (Instant::now() + Duration::from_millis(h.timeout_ms)).min(deadline);
        let result = match self.link.as_mut().unwrap() {
            Link::Datagram(s) => s.send(bytes).is_ok_and(|n| n == bytes.len()),
            Link::Plain(s) => {
                s.deadline = budget;
                s.write_all(bytes).is_ok()
            }
            Link::Secure(s) => {
                s.sock.deadline = budget;
                s.write_all(bytes).and_then(|_| s.flush()).is_ok()
            }
        };
        if result {
            self.failures = 0;
            Outcome::Sent
        } else {
            self.backoff();
            Outcome::Uncertain
        }
    }
}
