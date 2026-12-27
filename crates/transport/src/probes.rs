//! One bounded UDP OPTIONS probe against an already authorized private DNS pin.
use crate::dns_pin::StartupPin;
use ksip_sip::{Message, ParseLimits, StartLine};
use std::{
    fs::File,
    io::Read,
    net::UdpSocket,
    time::{Duration, Instant},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Expired,
    Invalid,
    Io,
    Timeout,
    InvalidResponse,
}
/// The caller schedules probes and limits concurrency. Only a correlated final 2xx is healthy.
pub fn options(pin: &StartupPin, now: u64, timeout: Duration) -> Result<Duration, Error> {
    if timeout.is_zero() || timeout > Duration::from_secs(5) {
        return Err(Error::Invalid);
    }
    let target = pin.current(now).map_err(|_| Error::Expired)?;
    let mut random = [0u8; 16];
    File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut random))
        .map_err(|_| Error::Io)?;
    let nonce: String = random.iter().map(|b| format!("{b:02x}")).collect();
    let socket = UdpSocket::bind("0.0.0.0:0").map_err(|_| Error::Io)?;
    socket.connect(target).map_err(|_| Error::Io)?;
    socket
        .set_read_timeout(Some(timeout))
        .map_err(|_| Error::Io)?;
    socket
        .set_write_timeout(Some(timeout))
        .map_err(|_| Error::Io)?;
    let local = socket.local_addr().map_err(|_| Error::Io)?;
    let branch = format!("z9hG4bK{nonce}");
    let call_id = format!("{nonce}@{local}");
    let request = format!(
        "OPTIONS sip:{target} SIP/2.0\r\nVia: SIP/2.0/UDP {local};branch={branch}\r\nFrom: <sip:probe@{local}>;tag={nonce}\r\nTo: <sip:{target}>\r\nCall-ID: {call_id}\r\nCSeq: 1 OPTIONS\r\nMax-Forwards: 1\r\nContent-Length: 0\r\n\r\n"
    );
    let start = Instant::now();
    socket.send(request.as_bytes()).map_err(|_| Error::Io)?;
    ksip_observe::wire(
        false,
        ksip_observe::Transport::Udp,
        Some(local),
        Some(target),
        request.as_bytes(),
    );
    let mut buf = [0u8; 8193];
    let n = socket.recv(&mut buf).map_err(|e| {
        if matches!(
            e.kind(),
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
        ) {
            Error::Timeout
        } else {
            Error::Io
        }
    })?;
    ksip_observe::wire(
        true,
        ksip_observe::Transport::Udp,
        Some(local),
        Some(target),
        &buf[..n],
    );
    if n > 8192 || start.elapsed() > timeout {
        return Err(Error::InvalidResponse);
    }
    let message = Message::parse_datagram(
        &buf[..n],
        &ParseLimits {
            max_message_bytes: 8192,
            max_header_bytes: 8192,
            max_headers: 64,
            max_uri_bytes: 1024,
            max_body_bytes: 0,
        },
    )
    .map_err(|_| Error::InvalidResponse)?;
    if !matches!(
        message.start_line(),
        StartLine::Response {
            status: 200..=299,
            ..
        }
    ) {
        return Err(Error::InvalidResponse);
    }
    let one = |name: &str, expected: &str| {
        let mut values = message.header_values(name);
        values.next() == Some(expected) && values.next().is_none()
    };
    if !one("Call-ID", &call_id) || !one("CSeq", "1 OPTIONS") {
        return Err(Error::InvalidResponse);
    }
    let vias = message.via_chain().map_err(|_| Error::InvalidResponse)?;
    if vias.len() != 1
        || !vias[0].transport.eq_ignore_ascii_case("udp")
        || !vias[0].sent_by.eq_ignore_ascii_case(&local.to_string())
        || vias[0].branch != branch
    {
        return Err(Error::InvalidResponse);
    }
    Ok(start.elapsed())
}

/// Caller-driven probe admission; an owner must complete every admitted probe.
/// Times and intervals use monotonic milliseconds supplied by the caller.
pub struct Scheduler {
    entries: std::collections::BTreeMap<String, (u64, bool)>,
    interval_ms: u64,
    max_in_flight: usize,
    in_flight: usize,
}
impl Scheduler {
    pub fn new(ids: &[String], interval_ms: u64, max_in_flight: usize) -> Result<Self, Error> {
        if ids.is_empty()
            || ids.len() > 128
            || interval_ms == 0
            || max_in_flight == 0
            || max_in_flight > ids.len()
        {
            return Err(Error::Invalid);
        }
        let mut entries = std::collections::BTreeMap::new();
        for id in ids {
            if id.is_empty()
                || id.len() > 64
                || !id
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"-_".contains(&c))
                || entries.insert(id.clone(), (0, false)).is_some()
            {
                return Err(Error::Invalid);
            }
        }
        Ok(Self {
            entries,
            interval_ms,
            max_in_flight,
            in_flight: 0,
        })
    }
    pub fn start_due(&mut self, now_ms: u64) -> Option<String> {
        if self.in_flight >= self.max_in_flight {
            return None;
        }
        let (id, entry) = self
            .entries
            .iter_mut()
            .find(|(_, (due, active))| !*active && *due <= now_ms)?;
        entry.1 = true;
        self.in_flight += 1;
        Some(id.clone())
    }
    /// Jitter is supplied by the caller and must be strictly less than the interval.
    pub fn complete(&mut self, id: &str, now_ms: u64, jitter_ms: u64) -> Result<(), Error> {
        if jitter_ms >= self.interval_ms {
            return Err(Error::Invalid);
        }
        let due = now_ms
            .checked_add(self.interval_ms)
            .and_then(|v| v.checked_add(jitter_ms))
            .ok_or(Error::Invalid)?;
        let entry = self.entries.get_mut(id).ok_or(Error::Invalid)?;
        if !entry.1 {
            return Err(Error::Invalid);
        }
        *entry = (due, false);
        self.in_flight -= 1;
        Ok(())
    }
}
