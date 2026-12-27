use crate::config::{Carrier, Hep, Trust};
use rustls::{ClientConnection, StreamOwned};
use std::{
    io::{self, Write},
    net::{TcpStream, UdpSocket},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering::Acquire},
    },
    time::{Duration, Instant},
};

enum Link {
    Datagram(UdpSocket),
    Plain(TcpStream),
    Secure(Box<StreamOwned<ClientConnection, TcpStream>>),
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
        let sock = TcpStream::connect_timeout(&h.destination, timeout)?;
        sock.set_write_timeout(Some(timeout))?;
        sock.set_read_timeout(Some(timeout))?;
        sock.set_nodelay(true)?;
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
            match self.open(h) {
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
        let result = match self.link.as_mut().unwrap() {
            Link::Datagram(s) => s.send(bytes).is_ok_and(|n| n == bytes.len()),
            Link::Plain(s) => s.write_all(bytes).is_ok(),
            Link::Secure(s) => s.write_all(bytes).and_then(|_| s.flush()).is_ok(),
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
