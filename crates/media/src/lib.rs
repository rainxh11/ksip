//! Bounded RTPengine NG JSON client and listener-owned session sequencing.
//! `Client::execute` performs blocking UDP I/O and belongs on a bounded worker,
//! never the SIP ingress thread. SDP and peer identifiers are deliberately not
//! exposed through Debug implementations or error messages.
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket},
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

const MAX_SDP: usize = 4096;
const MAX_PACKET: usize = 16384;
const MAX_SESSIONS: usize = 256;
static NEXT_COOKIE: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Config {
    pub endpoint: SocketAddr,
    pub relay_ip: IpAddr,
    pub port_min: u16,
    pub port_max: u16,
    pub timeout_ms: u64,
    pub max_sessions: usize,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Invalid,
    Capacity,
    Conflict,
    Pending,
    Indeterminate,
    Unavailable,
    RemoteError,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Action {
    Offer,
    Answer,
    Delete,
}
#[derive(Clone, PartialEq, Eq)]
pub struct Request {
    pub id: u64,
    pub revision: u64,
    pub generation: u64,
    pub call_id: String,
    pub from_tag: String,
    pub to_tag: Option<String>,
    pub action: Action,
    pub sdp: Vec<u8>,
    pub source_ip: IpAddr,
}
#[derive(Clone)]
pub struct Completion {
    pub id: u64,
    pub revision: u64,
    pub generation: u64,
    pub action: Action,
    pub result: Result<Option<Vec<u8>>, Error>,
    token: u64,
    unsent: bool,
}
/// Opaque one-shot worker item; it is deliberately not Clone.
pub struct Job {
    request: Request,
    token: u64,
    cookie: String,
    config: Config,
}
pub enum Begin {
    Dispatch(Job),
    Pending,
    Cached(Completion),
    Deferred,
}
pub struct Finished {
    pub completion: Completion,
    pub next: Option<Job>,
}
#[derive(Clone, PartialEq, Eq, Hash)]
struct SessionKey {
    call_id: String,
    from_tag: String,
}
struct Record {
    request: Request,
    token: u64,
    result: Option<Completion>,
    deferred: bool,
}
struct Session {
    records: Vec<Record>,
    to_tag: Option<String>,
}
pub struct Sessions {
    config: Config,
    sessions: HashMap<SessionKey, Session>,
    nonce: u64,
}
#[derive(Clone, Copy)]
pub struct Client {
    config: Config,
}

fn private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => ip.is_private() && !ip.is_unspecified() && !ip.is_multicast(),
        IpAddr::V6(_) => false,
    }
}
fn valid_config(c: Config) -> bool {
    private(c.endpoint.ip())
        && private(c.relay_ip)
        && c.endpoint.port() != 0
        && c.port_min >= 1024
        && c.port_min <= c.port_max
        && u32::from(c.port_max) - u32::from(c.port_min) <= 2048
        && (1..=2000).contains(&c.timeout_ms)
        && (1..=MAX_SESSIONS).contains(&c.max_sessions)
}
fn safe_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value.bytes().all(|b| (33..=126).contains(&b) && b != b' ')
}
fn key(request: &Request) -> SessionKey {
    SessionKey {
        call_id: request.call_id.clone(),
        from_tag: request.from_tag.clone(),
    }
}
fn same_identity(a: &Request, b: &Request) -> bool {
    a.id == b.id && a.revision == b.revision && a.generation == b.generation && a.action == b.action
}
impl Sessions {
    pub fn new(config: Config) -> Result<Self, Error> {
        if !valid_config(config) {
            return Err(Error::Invalid);
        }
        use std::hash::{BuildHasher, Hasher};
        let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
        hasher.write_u64(u64::from(std::process::id()));
        Ok(Self {
            config,
            sessions: HashMap::new(),
            nonce: hasher.finish(),
        })
    }
    /// Reserve a unique operation before external I/O. Caller handles queue limits.
    pub fn begin(&mut self, request: Request) -> Result<Begin, Error> {
        if !safe_id(&request.call_id)
            || !safe_id(&request.from_tag)
            || request.to_tag.as_deref().is_some_and(|t| !safe_id(t))
        {
            return Err(Error::Invalid);
        }
        match request.action {
            Action::Offer if request.to_tag.is_some() => return Err(Error::Invalid),
            Action::Answer if request.to_tag.is_none() => return Err(Error::Invalid),
            Action::Delete if !request.sdp.is_empty() => return Err(Error::Invalid),
            Action::Offer | Action::Answer => {
                validate_sdp(&request.sdp, request.source_ip, None, None)?;
            }
            _ => {}
        }
        let k = key(&request);
        if let Some(session) = self.sessions.get(&k) {
            if let Some(record) = session
                .records
                .iter()
                .find(|r| same_identity(&r.request, &request))
            {
                if record.request != request {
                    return Err(Error::Conflict);
                }
                return Ok(match &record.result {
                    Some(result) => Begin::Cached(result.clone()),
                    None if record.deferred => Begin::Deferred,
                    None => Begin::Pending,
                });
            }
            if session
                .records
                .iter()
                .any(|r| r.request.action == request.action)
            {
                return Err(Error::Conflict);
            }
            if request.action == Action::Offer {
                return Err(Error::Conflict);
            }
            if request.action == Action::Answer {
                if session
                    .records
                    .iter()
                    .any(|r| r.request.action == Action::Delete)
                {
                    return Err(Error::Conflict);
                }
                let offered = session
                    .records
                    .iter()
                    .find(|r| r.request.action == Action::Offer)
                    .and_then(|r| r.result.as_ref());
                if !offered.is_some_and(|r| r.result.is_ok()) {
                    return Err(Error::Pending);
                }
            }
            if request.action == Action::Delete
                && request
                    .to_tag
                    .as_ref()
                    .is_some_and(|tag| session.to_tag.as_ref().is_some_and(|known| known != tag))
            {
                return Err(Error::Conflict);
            }
        } else {
            if request.action != Action::Offer {
                return Err(Error::Invalid);
            }
            if self.sessions.len() >= self.config.max_sessions {
                return Err(Error::Capacity);
            }
        }
        let token = NEXT_COOKIE
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
            .map_err(|_| Error::Capacity)?;
        let session = self.sessions.entry(k).or_insert_with(|| Session {
            records: Vec::new(),
            to_tag: None,
        });
        let deferred = request.action == Action::Delete
            && session
                .records
                .iter()
                .any(|r| r.result.is_none() && !r.deferred);
        session.records.push(Record {
            request: request.clone(),
            token,
            result: None,
            deferred,
        });
        if deferred {
            Ok(Begin::Deferred)
        } else {
            Ok(Begin::Dispatch(Job {
                request,
                token,
                cookie: format!("k{:016x}{token:016x}", self.nonce),
                config: self.config,
            }))
        }
    }
    /// Record every worker result even if the SIP revision went stale. A deferred
    /// delete is emitted only after all earlier operations have finished.
    pub fn finish(&mut self, completion: Completion) -> Option<Finished> {
        let session = self
            .sessions
            .values_mut()
            .find(|s| s.records.iter().any(|r| r.token == completion.token))?;
        let index = session
            .records
            .iter()
            .position(|r| r.token == completion.token)?;
        let record = &mut session.records[index];
        if record.result.is_some()
            || record.deferred
            || record.request.id != completion.id
            || record.request.revision != completion.revision
            || record.request.generation != completion.generation
            || record.request.action != completion.action
        {
            return None;
        }
        if record.request.action == Action::Answer && completion.result.is_ok() {
            session.to_tag = record.request.to_tag.clone();
        }
        record.result = Some(completion.clone());
        let mut next = None;
        if !session
            .records
            .iter()
            .any(|r| r.result.is_none() && !r.deferred)
            && let Some(record) = session
                .records
                .iter_mut()
                .find(|r| r.deferred && r.result.is_none())
        {
            record.deferred = false;
            next = Some(Job {
                request: record.request.clone(),
                token: record.token,
                cookie: format!("k{:016x}{:016x}", self.nonce, record.token),
                config: self.config,
            });
        }
        Some(Finished { completion, next })
    }
    /// Free state only after a confirmed delete; indeterminate effects remain pinned.
    pub fn forget_deleted(&mut self, call_id: &str, from_tag: &str) -> bool {
        let k = SessionKey {
            call_id: call_id.into(),
            from_tag: from_tag.into(),
        };
        if self.sessions.get(&k).is_some_and(|s| {
            s.records.iter().any(|r| {
                r.request.action == Action::Delete
                    && r.result.as_ref().is_some_and(|c| c.result.is_ok())
            })
        }) {
            self.sessions.remove(&k);
            true
        } else {
            false
        }
    }
    /// Reclaim only an offer rejected by the worker queue before any send and
    /// only when no other operation or deferred cleanup references the session.
    pub fn forget_unsent(&mut self, call_id: &str, from_tag: &str) -> bool {
        let key = SessionKey {
            call_id: call_id.into(),
            from_tag: from_tag.into(),
        };
        if self.sessions.get(&key).is_some_and(|s| {
            s.records.len() == 1
                && s.records[0].request.action == Action::Offer
                && s.records[0].result.as_ref().is_some_and(|c| c.unsent)
        }) {
            self.sessions.remove(&key);
            true
        } else {
            false
        }
    }
    pub fn len(&self) -> usize {
        self.sessions.len()
    }
    pub fn is_empty(&self) -> bool {
        self.sessions.is_empty()
    }
}
#[derive(Serialize)]
struct NgRequest<'a> {
    command: &'a str,
    #[serde(rename = "call-id")]
    call_id: &'a str,
    #[serde(rename = "from-tag")]
    from_tag: &'a str,
    #[serde(rename = "to-tag", skip_serializing_if = "Option::is_none")]
    to_tag: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sdp: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    flags: Option<[&'a str; 1]>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NgReply {
    result: String,
    sdp: Option<String>,
    #[serde(rename = "error-reason")]
    error_reason: Option<String>,
    warning: Option<String>,
}
impl Client {
    pub fn new(config: Config) -> Result<Self, Error> {
        if !valid_config(config) {
            return Err(Error::Invalid);
        }
        Ok(Self { config })
    }
    /// Exactly one UDP send; any failure after send is indeterminate and never retried.
    pub fn execute(&self, job: Job) -> Completion {
        let result = self.execute_inner(&job);
        Completion {
            id: job.request.id,
            revision: job.request.revision,
            generation: job.request.generation,
            action: job.request.action,
            result,
            token: job.token,
            unsent: false,
        }
    }
    /// Turn a worker-queue rejection into a definite unsent result. Do not call
    /// this after the job has been handed to a worker.
    pub fn fail_unsent(job: Job) -> Completion {
        Completion {
            id: job.request.id,
            revision: job.request.revision,
            generation: job.request.generation,
            action: job.request.action,
            result: Err(Error::Unavailable),
            token: job.token,
            unsent: true,
        }
    }
    fn execute_inner(&self, job: &Job) -> Result<Option<Vec<u8>>, Error> {
        if self.config != job.config {
            return Err(Error::Invalid);
        }
        let command = match job.request.action {
            Action::Offer => "offer",
            Action::Answer => "answer",
            Action::Delete => "delete",
        };
        let sdp = if job.request.action == Action::Delete {
            None
        } else {
            Some(std::str::from_utf8(&job.request.sdp).map_err(|_| Error::Invalid)?)
        };
        let body = serde_json::to_vec(&NgRequest {
            command,
            call_id: &job.request.call_id,
            from_tag: &job.request.from_tag,
            to_tag: job.request.to_tag.as_deref(),
            sdp,
            flags: (job.request.action == Action::Delete).then_some(["fast"]),
        })
        .map_err(|_| Error::Invalid)?;
        let mut packet = job.cookie.as_bytes().to_vec();
        packet.push(b' ');
        packet.extend(body);
        if packet.len() > MAX_PACKET {
            return Err(Error::Invalid);
        }
        let socket = UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0))
            .map_err(|_| Error::Unavailable)?;
        socket
            .connect(self.config.endpoint)
            .map_err(|_| Error::Unavailable)?;
        socket
            .set_read_timeout(Some(Duration::from_millis(self.config.timeout_ms)))
            .map_err(|_| Error::Unavailable)?;
        let n = socket.send(&packet).map_err(|_| Error::Unavailable)?;
        if n != packet.len() {
            return Err(Error::Indeterminate);
        }
        let mut response = vec![0u8; MAX_PACKET + 1];
        let n = socket
            .recv(&mut response)
            .map_err(|_| Error::Indeterminate)?;
        if n > MAX_PACKET {
            return Err(Error::Indeterminate);
        }
        let prefix = format!("{} ", job.cookie);
        let body = response[..n]
            .strip_prefix(prefix.as_bytes())
            .ok_or(Error::Indeterminate)?;
        let reply: NgReply = serde_json::from_slice(body).map_err(|_| Error::Indeterminate)?;
        if reply.warning.as_ref().is_some_and(|s| s.len() > 256) {
            return Err(Error::Indeterminate);
        }
        if reply.result != "ok" {
            return if reply.result == "error"
                && reply.sdp.is_none()
                && reply
                    .error_reason
                    .as_ref()
                    .is_some_and(|s| !s.is_empty() && s.len() <= 256)
            {
                Err(Error::RemoteError)
            } else {
                Err(Error::Indeterminate)
            };
        }
        if reply.error_reason.is_some() {
            return Err(Error::Indeterminate);
        }
        if job.request.action == Action::Delete {
            if reply.sdp.is_some() {
                return Err(Error::Indeterminate);
            }
            return Ok(None);
        }
        let rewritten = reply.sdp.ok_or(Error::Indeterminate)?.into_bytes();
        validate_sdp(
            &rewritten,
            self.config.relay_ip,
            Some((self.config.port_min, self.config.port_max)),
            Some(job.request.source_ip),
        )
        .map_err(|_| Error::Indeterminate)?;
        Ok(Some(rewritten))
    }
}

/// Strict synthetic single-audio PCMU SDP. All connection addresses are bound
/// to the authenticated SIP peer (input) or configured relay (output).
pub fn validate_sdp(
    bytes: &[u8],
    expected_ip: IpAddr,
    ports: Option<(u16, u16)>,
    original_ip: Option<IpAddr>,
) -> Result<(), Error> {
    if bytes.is_empty()
        || bytes.len() > MAX_SDP
        || !private(expected_ip)
        || !bytes.ends_with(b"\r\n")
        || bytes.iter().any(|b| *b == 0 || *b >= 127)
    {
        return Err(Error::Invalid);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| Error::Invalid)?;
    let mut seen_v = false;
    let mut seen_o = false;
    let mut seen_s = false;
    let mut seen_t = false;
    let mut seen_c = false;
    let mut seen_m = false;
    for line in text.split_terminator("\r\n") {
        if line.len() > 512 || line.bytes().any(|b| b < 32 || b == 127) {
            return Err(Error::Invalid);
        }
        if line == "v=0" {
            if seen_v {
                return Err(Error::Invalid);
            }
            seen_v = true;
        } else if let Some(value) = line.strip_prefix("o=") {
            if seen_o {
                return Err(Error::Invalid);
            }
            seen_o = true;
            let p: Vec<_> = value.split_ascii_whitespace().collect();
            if p.len() != 6 || p[3] != "IN" || p[4] != "IP4" {
                return Err(Error::Invalid);
            }
            let ip = p[5].parse::<IpAddr>().map_err(|_| Error::Invalid)?;
            if ip != expected_ip && Some(ip) != original_ip {
                return Err(Error::Invalid);
            }
        } else if let Some(value) = line.strip_prefix("s=") {
            if seen_s || value.len() > 128 {
                return Err(Error::Invalid);
            }
            seen_s = true;
        } else if line == "t=0 0" {
            if seen_t {
                return Err(Error::Invalid);
            }
            seen_t = true;
        } else if let Some(value) = line.strip_prefix("c=IN IP4 ") {
            if seen_c || value.parse::<IpAddr>().ok() != Some(expected_ip) {
                return Err(Error::Invalid);
            }
            seen_c = true;
        } else if let Some(value) = line.strip_prefix("m=") {
            if seen_m {
                return Err(Error::Invalid);
            }
            seen_m = true;
            let parts: Vec<_> = value.split_ascii_whitespace().collect();
            if parts.len() != 4 || parts[0] != "audio" || parts[2] != "RTP/AVP" || parts[3] != "0" {
                return Err(Error::Invalid);
            }
            let port = parts[1].parse::<u16>().map_err(|_| Error::Invalid)?;
            if port < 1024 || ports.is_some_and(|(min, max)| port < min || port > max) {
                return Err(Error::Invalid);
            }
        } else if let Some(value) = line.strip_prefix("a=") {
            if !seen_m {
                return Err(Error::Invalid);
            }
            if value.eq_ignore_ascii_case("rtpmap:0 PCMU/8000") || value == "sendrecv" {
                continue;
            }
            if let Some(number) = value
                .strip_prefix("ptime:")
                .or_else(|| value.strip_prefix("maxptime:"))
            {
                if number
                    .parse::<u16>()
                    .ok()
                    .is_none_or(|n| n == 0 || n > 1000)
                {
                    return Err(Error::Invalid);
                }
                continue;
            }
            if let Some(value) = value.strip_prefix("rtcp:") {
                let p: Vec<_> = value.split_ascii_whitespace().collect();
                let port = p
                    .first()
                    .and_then(|p| p.parse::<u16>().ok())
                    .ok_or(Error::Invalid)?;
                if port < 1024 || ports.is_some_and(|(min, max)| port < min || port > max) {
                    return Err(Error::Invalid);
                }
                if p.len() != 1
                    && !(p.len() == 4
                        && p[1] == "IN"
                        && p[2] == "IP4"
                        && p[3].parse::<IpAddr>().ok() == Some(expected_ip))
                {
                    return Err(Error::Invalid);
                }
                continue;
            }
            return Err(Error::Invalid);
        } else {
            return Err(Error::Invalid);
        }
    }
    if !(seen_v && seen_o && seen_s && seen_t && seen_c && seen_m) {
        return Err(Error::Invalid);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{net::UdpSocket, thread, time::Duration};
    fn local_private_ip() -> IpAddr {
        let probe = UdpSocket::bind("0.0.0.0:0").unwrap();
        probe.connect("10.255.255.1:9").unwrap();
        let ip = probe.local_addr().unwrap().ip();
        assert!(private(ip));
        ip
    }
    fn config() -> (Config, UdpSocket) {
        let ip = local_private_ip();
        let daemon = UdpSocket::bind(SocketAddr::new(ip, 0)).unwrap();
        daemon
            .set_read_timeout(Some(Duration::from_millis(400)))
            .unwrap();
        (
            Config {
                endpoint: daemon.local_addr().unwrap(),
                relay_ip: ip,
                port_min: 30000,
                port_max: 30100,
                timeout_ms: 120,
                max_sessions: 2,
            },
            daemon,
        )
    }
    fn sdp(ip: IpAddr, port: u16) -> Vec<u8> {
        format!("v=0\r\no=- 1 1 IN IP4 {ip}\r\ns=KSIP\r\nc=IN IP4 {ip}\r\nt=0 0\r\nm=audio {port} RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=sendrecv\r\n").into_bytes()
    }
    fn request(action: Action, id: u64, ip: IpAddr) -> Request {
        Request {
            id,
            revision: 1,
            generation: 1,
            call_id: "call-1".into(),
            from_tag: "caller".into(),
            to_tag: (action == Action::Answer).then(|| "callee".into()),
            action,
            sdp: if action == Action::Delete {
                vec![]
            } else {
                sdp(ip, 12000)
            },
            source_ip: ip,
        }
    }
    fn worker(daemon: UdpSocket, relay: IpAddr, valid_cookie: bool) -> thread::JoinHandle<()> {
        thread::spawn(move || {
            let mut buffer = [0u8; 16384];
            let (n, peer) = daemon.recv_from(&mut buffer).unwrap();
            let request = std::str::from_utf8(&buffer[..n]).unwrap();
            let (cookie, body) = request.split_once(' ').unwrap();
            let value: serde_json::Value = serde_json::from_str(body).unwrap();
            let reply = if value["command"] == "delete" {
                serde_json::json!({"result":"ok"})
            } else {
                serde_json::json!({"result":"ok","sdp":String::from_utf8(sdp(relay,30000)).unwrap()})
            };
            let cookie = if valid_cookie { cookie } else { "wrong" };
            daemon
                .send_to(format!("{cookie} {reply}").as_bytes(), peer)
                .unwrap();
            assert!(daemon.recv_from(&mut buffer).is_err(), "unexpected retry");
        })
    }
    #[test]
    fn strict_sdp_bounds_addresses_and_media() {
        let source: IpAddr = "10.2.0.4".parse().unwrap();
        let valid = sdp(source, 12000);
        assert!(validate_sdp(&valid, source, None, None).is_ok());
        let text = String::from_utf8(valid).unwrap();
        for bad in [
            text.replace("c=IN IP4 10.2.0.4", "c=IN IP4 10.2.0.5"),
            text.replace("RTP/AVP 0", "RTP/SAVP 0"),
            text.replace("RTP/AVP 0", "RTP/AVP 0 8"),
            format!("{text}a=candidate:1 1 UDP 1 10.2.0.5 12000 typ host\r\n"),
            format!("{text}m=video 12002 RTP/AVP 0\r\n"),
        ] {
            assert!(validate_sdp(bad.as_bytes(), source, None, None).is_err());
        }
    }
    #[test]
    fn offer_is_correlated_cached_and_never_retried() {
        let (c, daemon) = config();
        let server = worker(daemon, c.relay_ip, true);
        let mut sessions = Sessions::new(c).unwrap();
        let request = request(Action::Offer, 1, "10.2.0.4".parse().unwrap());
        let Begin::Dispatch(job) = sessions.begin(request.clone()).unwrap() else {
            panic!("missing job")
        };
        assert!(matches!(
            sessions.begin(request.clone()),
            Ok(Begin::Pending)
        ));
        let completion = Client::new(c).unwrap().execute(job);
        assert!(completion.result.is_ok());
        assert!(sessions.finish(completion).unwrap().next.is_none());
        assert!(matches!(sessions.begin(request), Ok(Begin::Cached(_))));
        server.join().unwrap();
    }
    #[test]
    fn bad_cookie_is_indeterminate_and_cached_without_retry() {
        let (c, daemon) = config();
        let server = worker(daemon, c.relay_ip, false);
        let mut sessions = Sessions::new(c).unwrap();
        let request = request(Action::Offer, 1, "10.2.0.4".parse().unwrap());
        let Begin::Dispatch(job) = sessions.begin(request.clone()).unwrap() else {
            panic!("missing job")
        };
        let completion = Client::new(c).unwrap().execute(job);
        assert!(matches!(completion.result, Err(Error::Indeterminate)));
        sessions.finish(completion).unwrap();
        assert!(matches!(sessions.begin(request), Ok(Begin::Cached(_))));
        server.join().unwrap();
    }
    #[test]
    fn delete_waits_for_inflight_offer_and_is_sent_once_afterward() {
        let (c, daemon) = config();
        let relay = c.relay_ip;
        let server = thread::spawn(move || {
            let mut buf = [0u8; 16384];
            for expected in ["offer", "delete"] {
                let (n, peer) = daemon.recv_from(&mut buf).unwrap();
                let text = std::str::from_utf8(&buf[..n]).unwrap();
                let (cookie, body) = text.split_once(' ').unwrap();
                let value: serde_json::Value = serde_json::from_str(body).unwrap();
                assert_eq!(value["command"], expected);
                let reply = if expected == "offer" {
                    serde_json::json!({"result":"ok","sdp":String::from_utf8(sdp(relay,30000)).unwrap()})
                } else {
                    serde_json::json!({"result":"ok"})
                };
                daemon
                    .send_to(format!("{cookie} {reply}").as_bytes(), peer)
                    .unwrap();
            }
            assert!(daemon.recv_from(&mut buf).is_err());
        });
        let mut sessions = Sessions::new(c).unwrap();
        let client = Client::new(c).unwrap();
        let ip = "10.2.0.4".parse().unwrap();
        let Begin::Dispatch(offer) = sessions.begin(request(Action::Offer, 1, ip)).unwrap() else {
            panic!("missing offer")
        };
        assert!(matches!(
            sessions.begin(request(Action::Delete, 2, ip)),
            Ok(Begin::Deferred)
        ));
        let finished = sessions.finish(client.execute(offer)).unwrap();
        let delete = finished.next.unwrap();
        let finished = sessions.finish(client.execute(delete)).unwrap();
        assert!(finished.completion.result.is_ok());
        assert!(sessions.forget_deleted("call-1", "caller"));
        assert!(sessions.is_empty());
        server.join().unwrap();
    }
    #[test]
    fn untrusted_configuration_and_duplicate_conflicts_fail_closed() {
        let (c, _) = config();
        assert!(
            Sessions::new(Config {
                endpoint: "8.8.8.8:2223".parse().unwrap(),
                ..c
            })
            .is_err()
        );
        let mut sessions = Sessions::new(c).unwrap();
        let mut req = request(Action::Offer, 1, "10.2.0.4".parse().unwrap());
        let Begin::Dispatch(job) = sessions.begin(req.clone()).unwrap() else {
            panic!("missing")
        };
        req.sdp = sdp("10.2.0.4".parse().unwrap(), 12002);
        assert!(matches!(sessions.begin(req), Err(Error::Conflict)));
        let c = Client::fail_unsent(job);
        assert!(matches!(c.result, Err(Error::Unavailable)));
        sessions.finish(c).unwrap();
        assert!(!sessions.forget_deleted("call-1", "caller"));
        assert!(sessions.forget_unsent("call-1", "caller"));
    }
}
