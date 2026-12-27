use crate::{
    config::{self, Hep, Settings, Trust},
    export::{Outcome, Sink},
    hep::{Record, Transport},
    privacy,
};
use ksip_sip::{Message, ParseLimits};
use ring::{
    hmac,
    rand::{SecureRandom, SystemRandom},
};
use std::{
    io::{self, Read, Write},
    net::{SocketAddr, TcpListener, UdpSocket},
    sync::{
        Arc, RwLock,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::*},
        mpsc::{self, SyncSender},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant, SystemTime},
};

static ACTIVE: RwLock<Option<Arc<Publisher>>> = RwLock::new(None);
static ENABLED: AtomicBool = AtomicBool::new(false);
const SLOT: usize = 2048;

macro_rules! metrics {
    ($($name:ident),*) => {
        struct Metrics { $($name: AtomicU64,)* }
        static M: Metrics = Metrics { $($name: AtomicU64::new(0),)* };
        impl Metrics {
            fn render(&self) -> String {
                let mut text = String::new();
                $(text.push_str(&format!("ksip_hep_{} {}\n", stringify!($name), self.$name.load(Relaxed)));)*
                text
            }
        }
    }
}
metrics!(
    attempted,
    filtered,
    invalid,
    oversize,
    quota,
    busy,
    admitted,
    sent,
    expired,
    unavailable,
    uncertain,
    revoked,
    retained,
    bytes,
    send_errors,
    capacity_bytes,
    wire_bytes,
    hook_ns,
    export_ns,
    queue_delay_ns,
    dequeued,
    connections,
    connect_errors,
    reloads,
    rejected,
    worker_errors
);
fn inc(counter: &AtomicU64) {
    counter.fetch_add(1, Relaxed);
}
pub fn metrics() -> String {
    M.render() + &crate::trace::metrics() + &crate::external::metrics()
}
struct Permit(Arc<AtomicUsize>);
impl Drop for Permit {
    fn drop(&mut self) {
        M.retained.fetch_sub(1, Relaxed);
        M.bytes.fetch_sub(SLOT as u64, Relaxed);
        self.0.fetch_sub(1, Release);
    }
}
struct Packet {
    _permit: Permit,
    frame: Vec<u8>,
    started: Instant,
    deadline: Instant,
}
struct Publisher {
    cfg: Arc<Hep>,
    key: Arc<hmac::Key>,
    valid: Arc<AtomicBool>,
    used: Arc<AtomicUsize>,
    tx: SyncSender<Packet>,
}
impl Publisher {
    fn reserve(&self) -> Option<Permit> {
        let limit = self.cfg.queue_capacity.min(self.cfg.queue_max_bytes / SLOT);
        self.used
            .try_update(AcqRel, Acquire, |n| (n < limit).then_some(n + 1))
            .ok()?;
        inc(&M.retained);
        M.bytes.fetch_add(SLOT as u64, Relaxed);
        Some(Permit(self.used.clone()))
    }
    fn observe(&self, obs: Observation<'_>) {
        let h = &self.cfg;
        if !self.valid.load(Acquire) || if obs.incoming { !h.ingress } else { !h.egress } {
            return inc(&M.filtered);
        }
        let Some(permit) = self.reserve() else {
            return inc(&M.quota);
        };
        let parsed;
        let msg = match obs.data {
            Payload::Parsed(m) => m,
            Payload::Wire(bytes) => {
                let Ok(m) = Message::parse_datagram(bytes, &ParseLimits::default()) else {
                    return inc(&M.invalid);
                };
                parsed = m;
                &parsed
            }
        };
        let Some(clean) = privacy::sanitize(msg, &self.key) else {
            return inc(&M.invalid);
        };
        if !privacy::sample(&self.key, clean.call_id, h.sample_basis_points)
            || h.exclude_methods.iter().any(|m| m == clean.method)
        {
            return inc(&M.filtered);
        }
        let (Some(src), Some(dst)) = (obs.src, obs.dst) else {
            return inc(&M.invalid);
        };
        let record = Record {
            src,
            dst,
            at: obs.at,
            transport: obs.transport,
            capture_id: h.capture_id,
            sip: &clean.bytes,
        };
        let limit = if h.transport == config::Carrier::Udp {
            h.udp_max_datagram_bytes.min(SLOT - 256)
        } else {
            SLOT - 256
        };
        let frame = match record.encode(limit, None, None) {
            Ok(b) => b,
            Err(crate::hep::Error::Size) => return inc(&M.oversize),
            Err(_) => return inc(&M.invalid),
        };
        let packet = Packet {
            _permit: permit,
            frame,
            started: obs.started,
            deadline: obs.started + Duration::from_millis(h.max_queue_age_ms),
        };
        if self.tx.try_send(packet).is_ok() {
            inc(&M.admitted)
        } else {
            inc(&M.busy)
        }
    }
}
struct Worker {
    valid: Arc<AtomicBool>,
    join: JoinHandle<()>,
}
impl Worker {
    fn stage(
        h: Hep,
        trust: Option<Trust>,
        key: Arc<hmac::Key>,
    ) -> io::Result<(Arc<Publisher>, Self)> {
        let (tx, rx) = mpsc::sync_channel::<Packet>(h.queue_capacity.min(h.queue_max_bytes / SLOT));
        let valid = Arc::new(AtomicBool::new(true));
        let h = Arc::new(h);
        let publisher = Arc::new(Publisher {
            cfg: h.clone(),
            key,
            valid: valid.clone(),
            used: Arc::default(),
            tx,
        });
        let alive = valid.clone();
        let join = thread::Builder::new()
            .name("ksip-hep".into())
            .spawn(move || {
                let mut sink = Sink::new(trust);
                while let Ok(p) = rx.recv() {
                    inc(&M.dequeued);
                    M.queue_delay_ns
                        .fetch_add(p.started.elapsed().as_nanos() as u64, Relaxed);
                    let start = Instant::now();
                    let result = if !alive.load(Acquire) {
                        Outcome::Revoked
                    } else if Instant::now() >= p.deadline {
                        Outcome::Expired
                    } else {
                        sink.send(&h, &p.frame, &alive, p.deadline)
                    };
                    M.export_ns
                        .fetch_add(start.elapsed().as_nanos() as u64, Relaxed);
                    inc(match result {
                        Outcome::Sent => {
                            M.wire_bytes.fetch_add(p.frame.len() as u64, Relaxed);
                            &M.sent
                        }
                        Outcome::Expired => &M.expired,
                        Outcome::Revoked => &M.revoked,
                        Outcome::Unavailable => &M.unavailable,
                        Outcome::Uncertain => &M.uncertain,
                    });
                }
            })?;
        Ok((publisher, Worker { valid, join }))
    }
    fn stop(self) {
        self.valid.store(false, Release);
        if self.join.join().is_err() {
            inc(&M.worker_errors)
        }
    }
}

enum Payload<'a> {
    Wire(&'a [u8]),
    Parsed(&'a Message),
}
struct Observation<'a> {
    incoming: bool,
    transport: Transport,
    src: Option<SocketAddr>,
    dst: Option<SocketAddr>,
    data: Payload<'a>,
    at: SystemTime,
    started: Instant,
}
pub fn enabled() -> bool {
    ENABLED.load(Acquire) || crate::trace::enabled()
}
pub(crate) fn connection_attempt(success: bool) {
    inc(if success {
        &M.connections
    } else {
        &M.connect_errors
    });
}
fn capture(
    incoming: bool,
    transport: Transport,
    local: Option<SocketAddr>,
    peer: Option<SocketAddr>,
    data: Payload<'_>,
) {
    if crate::trace::enabled() {
        match data {
            Payload::Parsed(m) => crate::trace::observe(incoming, transport, m),
            Payload::Wire(bytes) => {
                if let Ok(m) = Message::parse_datagram(bytes, &ParseLimits::default()) {
                    crate::trace::observe(incoming, transport, &m)
                }
            }
        }
    }
    if !ENABLED.load(Acquire) {
        return;
    }
    let (src, dst) = if incoming {
        (peer, local)
    } else {
        (local, peer)
    };
    inc(&M.attempted);
    let Some(publisher) = ACTIVE.try_read().ok().and_then(|p| p.clone()) else {
        return inc(&M.busy);
    };
    let started = Instant::now();
    publisher.observe(Observation {
        incoming,
        transport,
        src,
        dst,
        data,
        at: SystemTime::now(),
        started,
    });
    M.hook_ns
        .fetch_add(started.elapsed().as_nanos() as u64, Relaxed);
}
pub fn wire(
    incoming: bool,
    transport: Transport,
    local: Option<SocketAddr>,
    peer: Option<SocketAddr>,
    bytes: &[u8],
) {
    capture(incoming, transport, local, peer, Payload::Wire(bytes))
}
pub fn received(
    transport: Transport,
    local: Option<SocketAddr>,
    peer: Option<SocketAddr>,
    message: &Message,
) {
    capture(true, transport, local, peer, Payload::Parsed(message))
}
pub fn send_failed() {
    if enabled() {
        inc(&M.send_errors)
    }
}

pub trait ObserveUdp {
    fn sip_send_to(&self, bytes: &[u8], peer: SocketAddr) -> io::Result<usize>;
    fn sip_recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)>;
}
impl ObserveUdp for UdpSocket {
    fn sip_send_to(&self, bytes: &[u8], peer: SocketAddr) -> io::Result<usize> {
        let result = self.send_to(bytes, peer);
        if enabled() {
            if result.as_ref().is_ok_and(|n| *n == bytes.len()) {
                wire(
                    false,
                    Transport::Udp,
                    self.local_addr().ok(),
                    Some(peer),
                    bytes,
                )
            } else {
                send_failed()
            }
        }
        result
    }
    fn sip_recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let (n, peer) = self.recv_from(buf)?;
        if enabled() {
            wire(
                true,
                Transport::Udp,
                self.local_addr().ok(),
                Some(peer),
                &buf[..n],
            )
        }
        Ok((n, peer))
    }
}

fn publish(candidate: Option<(Arc<Publisher>, Worker)>, current: &mut Option<Worker>) {
    let (publisher, worker) = candidate.unzip();
    let mut active = ACTIVE.write().unwrap_or_else(|e| e.into_inner());
    if let Some(old) = current.as_ref() {
        old.valid.store(false, Release)
    }
    *active = publisher;
    let limit = active.as_ref().map_or(0, |p| {
        p.cfg.queue_capacity.min(p.cfg.queue_max_bytes / SLOT) * SLOT
    });
    M.capacity_bytes.store(limit as u64, Relaxed);
    ENABLED.store(active.is_some(), Release);
    drop(active);
    if let Some(old) = std::mem::replace(current, worker) {
        old.stop()
    }
}
fn scrape(listener: &TcpListener) {
    let Ok((mut stream, _)) = listener.accept() else {
        return;
    };
    let timeout = Some(Duration::from_millis(50));
    if stream.set_read_timeout(timeout).is_err() || stream.set_write_timeout(timeout).is_err() {
        return;
    }
    let mut buf = [0; 2048];
    if let Ok(n) = stream.read(&mut buf)
        && buf[..n].starts_with(b"GET /metrics HTTP/1.")
    {
        let body = metrics();
        let _ = write!(
            stream,
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain; version=0.0.4\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
    }
}
pub struct Service {
    stop: Arc<AtomicBool>,
    join: JoinHandle<()>,
}
impl Service {
    pub fn from_env() -> Result<Option<Self>, Box<dyn std::error::Error>> {
        let Some(path) = std::env::var_os("KSIP_OBSERVABILITY") else {
            return Ok(None);
        };
        let path = std::path::PathBuf::from(path);
        let (settings, trust) = Settings::parse(&config::read(&path)?)?;
        let mut secret = [0; 32];
        if let Some(path) = &settings.correlation_key_file {
            secret = config::correlation_key(path)?;
        } else {
            SystemRandom::new()
                .fill(&mut secret)
                .map_err(|_| "observation key unavailable")?;
        }
        let key = Arc::new(hmac::Key::new(hmac::HMAC_SHA256, &secret));
        let listener = settings.metrics.map(TcpListener::bind).transpose()?;
        let operator = settings
            .operator_dir
            .as_deref()
            .map(crate::operator::Operator::open)
            .transpose()?;
        if let Some(l) = &listener {
            l.set_nonblocking(true)?
        }
        let stop = Arc::new(AtomicBool::new(false));
        let done = stop.clone();
        let reload = Arc::new(AtomicBool::new(false));
        signal_hook::flag::register(signal_hook::consts::SIGUSR2, reload.clone())?;
        let initial_trace = settings
            .otel
            .clone()
            .map(|o| crate::trace::Worker::stage(o, key.clone()))
            .transpose()?;
        let initial = settings
            .hep
            .map(|h| Worker::stage(h, trust, key.clone()))
            .transpose()?;
        let (ready, started) = mpsc::sync_channel(1);
        let join = thread::Builder::new()
            .name("ksip-observe".into())
            .spawn(move || {
                let mut worker = None;
                let mut traces = None;
                let mut otel = settings.otel;
                crate::trace::publish(initial_trace, &mut traces);
                publish(initial, &mut worker);
                let _ = ready.send(());
                while !done.load(Acquire) {
                    if reload.swap(false, AcqRel) {
                        let result = config::read(&path)
                            .and_then(|s| Settings::parse(&s))
                            .and_then(|(cfg, t)| {
                                if cfg.metrics != settings.metrics
                                    || cfg.operator_dir != settings.operator_dir
                                    || cfg.correlation_key_file != settings.correlation_key_file
                                {
                                    return Err("management endpoints require restart");
                                }
                                let trace = if cfg.otel != otel {
                                    Some(
                                        cfg.otel
                                            .clone()
                                            .map(|o| crate::trace::Worker::stage(o, key.clone()))
                                            .transpose()
                                            .map_err(|_| "trace worker unavailable")?,
                                    )
                                } else {
                                    None
                                };
                                let hep = cfg
                                    .hep
                                    .map(|h| Worker::stage(h, t, key.clone()))
                                    .transpose()
                                    .map_err(|_| "export worker unavailable")?;
                                Ok((hep, trace, cfg.otel))
                            });
                        match result {
                            Ok((next, trace, new_otel)) => {
                                if let Some(candidate) = trace {
                                    crate::trace::publish(candidate, &mut traces);
                                    otel = new_otel;
                                }
                                publish(next, &mut worker);
                                inc(&M.reloads);
                                eprintln!("KSIP observation policy published")
                            }
                            Err(_) => {
                                inc(&M.rejected);
                                eprintln!("KSIP observation policy rejected")
                            }
                        }
                    }
                    if let Some(l) = &listener {
                        scrape(l)
                    }
                    if let Some(op) = &operator {
                        op.poll(&key, otel.as_ref().map(|o| o.node_id.as_str()))
                    }
                    thread::park_timeout(Duration::from_millis(10));
                }
                publish(None, &mut worker);
                crate::trace::publish(None, &mut traces);
                let settled = [
                    &M.sent,
                    &M.unavailable,
                    &M.expired,
                    &M.uncertain,
                    &M.revoked,
                ]
                .into_iter()
                .map(|n| n.load(Relaxed))
                .sum::<u64>();
                eprintln!(
                    "KSIP observation stopped admitted={} settled={} retained={} revoked={}",
                    M.admitted.load(Relaxed),
                    settled,
                    M.retained.load(Relaxed),
                    M.revoked.load(Relaxed)
                );
            })?;
        started.recv()?;
        Ok(Some(Self { stop, join }))
    }
}
impl Drop for Service {
    fn drop(&mut self) {
        self.stop.store(true, Release);
        self.join.thread().unpark();
        let deadline = Instant::now() + Duration::from_millis(1100);
        while !self.join.is_finished() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(2))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Barrier;

    #[test]
    fn rejected_send_has_no_egress_observation() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let before = M.attempted.load(Relaxed);
        ENABLED.store(true, Release);
        let result = server.sip_send_to(b"not sent", "127.0.0.1:0".parse().unwrap());
        ENABLED.store(false, Release);
        assert!(result.is_err());
        assert_eq!(M.send_errors.load(Relaxed), 1);
        assert_eq!(M.attempted.load(Relaxed), before);
    }

    #[test]
    fn count_and_byte_permits_cover_inflight_packets() {
        for (count, bytes, expected) in [(2, 32768, 2), (16, 6144, 3)] {
            let (config, _) = Settings::parse(&format!(
                "[hep]\ndestination='127.0.0.1:9000'\ncapture_id=1\ntransport='tcp'\nqueue_capacity={count}\nqueue_max_bytes={bytes}"
            )).ok().unwrap();
            let (tx, _rx) = mpsc::sync_channel(16);
            let publisher = Publisher {
                cfg: Arc::new(config.hep.unwrap()),
                key: Arc::new(hmac::Key::new(hmac::HMAC_SHA256, b"fixture")),
                used: Arc::default(),
                valid: Arc::new(AtomicBool::new(true)),
                tx,
            };
            let barrier = Barrier::new(17);
            thread::scope(|scope| {
                for _ in 0..16 {
                    scope.spawn(|| {
                        let permit = publisher.reserve();
                        barrier.wait();
                        barrier.wait();
                        drop(permit);
                    });
                }
                barrier.wait();
                assert_eq!(publisher.used.load(Acquire), expected);
                assert!(publisher.reserve().is_none());
                barrier.wait();
            });
            assert_eq!(publisher.used.load(Acquire), 0);
            assert!(publisher.reserve().is_some());
        }
    }
}
