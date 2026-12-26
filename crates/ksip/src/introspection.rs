//! Host-only bounded OAuth introspection for isolated, explicitly trusted HTTP networks.
//! The caller must recheck transaction revision and authorization before committing effects.
use serde::Deserialize;
use std::{
    io::{Read, Write},
    net::{IpAddr, SocketAddr, TcpStream},
    sync::{
        Arc, Mutex,
        mpsc::{self, Receiver, SyncSender},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const WORKERS: usize = 2;
const CAPACITY: usize = 16;
const LIMIT: usize = 16 * 1024;
const POLL: Duration = Duration::from_millis(100);

/// Opaque credential source; secrets never enter guest-visible configuration.
pub trait Secrets {
    fn resolve(&self, reference: &str) -> Option<String>;
}
/// Fixed, pre-authorized numeric endpoint. Plain HTTP is suitable only on an isolated trusted network.
pub struct Config {
    pub endpoint: SocketAddr,
    pub allowed_endpoints: Vec<SocketAddr>,
    pub path: String,
    pub tenant_header: String,
    pub basic_secret_ref: String,
    pub issuer: String,
    pub audience: String,
    pub timeout: Duration,
    /// Select only when this endpoint validates the exact submitted JWT and its signature.
    pub claims_source: ClaimsSource,
}
/// Trusted identity provider contract. The attested-token profile is appropriate only
/// when the fixed endpoint verifies the exact submitted token before returning active.
#[derive(Clone, Copy)]
pub enum ClaimsSource {
    Response,
    AttestedToken,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Invalid,
    Denied,
    Unavailable,
    Timeout,
    Busy,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    pub subject: String,
    pub tenant: String,
    pub user: String,
    pub expires_at: u64,
}
/// A submitted operation is correlated by the host, which must reject stale results.
pub struct Output {
    pub id: u64,
    pub result: Result<Identity, Error>,
}
struct Shared {
    config: Config,
    basic: String,
}
struct Job {
    id: u64,
    token: String,
    tenant: String,
    user: String,
    deadline: Instant,
}
pub struct Adapter {
    sender: Option<SyncSender<Job>>,
    receiver: Receiver<Output>,
    workers: Vec<JoinHandle<()>>,
    pending: Arc<Mutex<usize>>,
}

fn valid_atom(s: &str, max: usize) -> bool {
    !s.is_empty()
        && s.len() <= max
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'@'))
}
fn private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => v.is_private() || v.is_loopback(),
        IpAddr::V6(v) => {
            v.is_loopback()
                || v.is_unique_local()
                || v.to_ipv4_mapped()
                    .is_some_and(|v| v.is_private() || v.is_loopback())
        }
    }
}
impl Adapter {
    pub fn new(config: Config, secrets: &impl Secrets) -> Result<Self, Error> {
        if !private(config.endpoint.ip())
            || config.endpoint.port() == 0
            || !config.allowed_endpoints.contains(&config.endpoint)
            || config.allowed_endpoints.len() > 64
            || !config.path.starts_with('/')
            || config.path.len() > 256
            || !config
                .path
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"/-_.".contains(&b))
            || !valid_atom(&config.tenant_header, 128)
            || config.basic_secret_ref.is_empty()
            || config.basic_secret_ref.len() > 132
            || !config
                .basic_secret_ref
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.@:".contains(&b))
            || config.issuer.is_empty()
            || config.issuer.len() > 512
            || !valid_atom(&config.audience, 128)
            || config.timeout.is_zero()
            || config.timeout > Duration::from_secs(10)
        {
            return Err(Error::Invalid);
        }
        let basic = secrets
            .resolve(&config.basic_secret_ref)
            .ok_or(Error::Invalid)?;
        if basic.is_empty()
            || basic.len() > 1024
            || !basic
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b))
        {
            return Err(Error::Invalid);
        }
        let shared = Arc::new(Shared { config, basic });
        let (tx, rx) = mpsc::sync_channel::<Job>(CAPACITY);
        let rx = Arc::new(Mutex::new(rx));
        let (out_tx, out_rx) = mpsc::sync_channel(CAPACITY);
        let pending = Arc::new(Mutex::new(0));
        let mut workers = Vec::new();
        for _ in 0..WORKERS {
            let (rx, out, shared) = (Arc::clone(&rx), out_tx.clone(), Arc::clone(&shared));
            match thread::Builder::new()
                .name("ksip-introspection".into())
                .spawn(move || {
                    loop {
                        let job = match rx.lock() {
                            Ok(rx) => rx.recv(),
                            Err(_) => return,
                        };
                        let Ok(job) = job else { return };
                        let result = run(&shared, &job);
                        if out.try_send(Output { id: job.id, result }).is_err() {
                            return;
                        }
                    }
                }) {
                Ok(handle) => workers.push(handle),
                Err(_) => {
                    drop(tx);
                    for w in workers {
                        let _ = w.join();
                    }
                    return Err(Error::Unavailable);
                }
            }
        }
        Ok(Self {
            sender: Some(tx),
            receiver: out_rx,
            workers,
            pending,
        })
    }
    /// Nonblocking submission; `tenant` and `user` are host-authorized expected values.
    pub fn submit(
        &self,
        id: u64,
        token: String,
        tenant: String,
        user: String,
        timeout: Duration,
    ) -> Result<(), Error> {
        if token.is_empty()
            || token.len() > 8192
            || !token.bytes().all(|b| b.is_ascii_graphic())
            || !valid_atom(&tenant, 128)
            || !valid_atom(&user, 128)
            || timeout.is_zero()
            || timeout > Duration::from_secs(10)
        {
            return Err(Error::Invalid);
        }
        let mut pending = self.pending.try_lock().map_err(|_| Error::Busy)?;
        if *pending >= CAPACITY {
            return Err(Error::Busy);
        }
        let job = Job {
            id,
            token,
            tenant,
            user,
            deadline: Instant::now() + timeout,
        };
        self.sender
            .as_ref()
            .ok_or(Error::Unavailable)?
            .try_send(job)
            .map_err(|_| Error::Busy)?;
        *pending += 1;
        Ok(())
    }
    pub fn try_recv(&self) -> Option<Output> {
        let out = self.receiver.try_recv().ok()?;
        if let Ok(mut p) = self.pending.lock() {
            *p = p.saturating_sub(1);
        }
        Some(out)
    }
}
impl Drop for Adapter {
    fn drop(&mut self) {
        self.sender.take();
        for worker in self.workers.drain(..) {
            let _ = worker.join();
        }
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Audience {
    One(String),
    Many(Vec<String>),
}
#[derive(Deserialize)]
struct Claims {
    active: Option<bool>,
    sub: Option<String>,
    name: Option<String>,
    tenant_code: Option<String>,
    exp: Option<u64>,
    iss: Option<String>,
    aud: Option<Audience>,
}
fn validate(body: &[u8], job: &Job, cfg: &Config) -> Result<Identity, Error> {
    #[derive(Deserialize)]
    struct Active {
        active: bool,
    }
    let attestation: Active = serde_json::from_slice(body).map_err(|_| Error::Invalid)?;
    if !attestation.active {
        return Err(Error::Denied);
    }
    let c: Claims = match cfg.claims_source {
        ClaimsSource::Response => serde_json::from_slice(body).map_err(|_| Error::Invalid)?,
        ClaimsSource::AttestedToken => token_claims(&job.token)?,
    };
    if matches!(cfg.claims_source, ClaimsSource::Response) && c.active != Some(true) {
        return Err(Error::Denied);
    }
    let (sub, name, tenant, exp, iss, aud) = (
        c.sub.ok_or(Error::Invalid)?,
        c.name.ok_or(Error::Invalid)?,
        c.tenant_code.ok_or(Error::Invalid)?,
        c.exp.ok_or(Error::Invalid)?,
        c.iss.ok_or(Error::Invalid)?,
        c.aud.ok_or(Error::Invalid)?,
    );
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Unavailable)?
        .as_secs();
    let audience_ok = match aud {
        Audience::One(a) => a == cfg.audience,
        Audience::Many(a) => a.len() <= 32 && a.iter().any(|a| a == &cfg.audience),
    };
    if !valid_atom(&sub, 128)
        || !valid_atom(&name, 128)
        || !valid_atom(&tenant, 128)
        || iss != cfg.issuer
        || !audience_ok
        || exp <= now
        || tenant != job.tenant
        || !(name.eq_ignore_ascii_case(&job.user)
            || job
                .user
                .strip_prefix("m-")
                .is_some_and(|u| name.eq_ignore_ascii_case(u)))
    {
        return Err(Error::Denied);
    }
    Ok(Identity {
        subject: sub,
        tenant,
        user: name,
        expires_at: exp,
    })
}
fn decode_url(s: &str) -> Result<Vec<u8>, Error> {
    if s.is_empty() || s.len() > 8192 || s.len() % 4 == 1 {
        return Err(Error::Invalid);
    }
    let mut bits = 0u32;
    let mut count = 0u32;
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    for b in s.bytes() {
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return Err(Error::Invalid),
        };
        bits = (bits << 6) | u32::from(v);
        count += 6;
        if count >= 8 {
            count -= 8;
            out.push((bits >> count) as u8);
            bits &= (1 << count) - 1;
        }
    }
    if bits != 0 {
        return Err(Error::Invalid);
    }
    Ok(out)
}
fn token_claims(token: &str) -> Result<Claims, Error> {
    #[derive(Deserialize)]
    struct Header {
        alg: String,
    }
    let mut parts = token.split('.');
    let (Some(header), Some(payload), Some(signature), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(Error::Invalid);
    };
    let header: Header =
        serde_json::from_slice(&decode_url(header)?).map_err(|_| Error::Invalid)?;
    if header.alg.is_empty()
        || header.alg.eq_ignore_ascii_case("none")
        || decode_url(signature)?.is_empty()
    {
        return Err(Error::Invalid);
    }
    serde_json::from_slice(&decode_url(payload)?).map_err(|_| Error::Invalid)
}
fn remaining(deadline: Instant) -> Result<Duration, Error> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or(Error::Timeout)
}
fn form(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(char::from(b));
        } else {
            use std::fmt::Write;
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}
fn run(shared: &Shared, job: &Job) -> Result<Identity, Error> {
    let deadline = job.deadline.min(Instant::now() + shared.config.timeout);
    let mut stream = TcpStream::connect_timeout(
        &shared.config.endpoint,
        remaining(deadline)?.min(Duration::from_millis(500)),
    )
    .map_err(|e| {
        if e.kind() == std::io::ErrorKind::TimedOut {
            Error::Timeout
        } else {
            Error::Unavailable
        }
    })?;
    let body = format!("token={}", form(&job.token));
    let request = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nContent-Type: application/x-www-form-urlencoded\r\nAuthorization: Basic {}\r\nX-Tenant-Id: {}\r\nContent-Length: {}\r\n\r\n{}",
        shared.config.path,
        shared.config.endpoint,
        shared.basic,
        shared.config.tenant_header,
        body.len(),
        body
    );
    let mut sent = 0;
    while sent < request.len() {
        stream
            .set_write_timeout(Some(remaining(deadline)?.min(POLL)))
            .map_err(|_| Error::Unavailable)?;
        match stream.write(&request.as_bytes()[sent..]) {
            Ok(0) => return Err(Error::Unavailable),
            Ok(n) => sent += n,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::Interrupted
                ) => {}
            Err(_) => return Err(Error::Unavailable),
        }
    }
    let mut bytes = Vec::new();
    let mut chunk = [0; 2048];
    loop {
        stream
            .set_read_timeout(Some(remaining(deadline)?.min(POLL)))
            .map_err(|_| Error::Unavailable)?;
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if bytes.len() + n > LIMIT {
                    return Err(Error::Invalid);
                }
                bytes.extend_from_slice(&chunk[..n]);
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::Interrupted
                ) => {}
            Err(_) => return Err(Error::Unavailable),
        }
    }
    remaining(deadline)?;
    let body = parse_http(&bytes)?;
    validate(&body, job, &shared.config)
}

fn parse_http(bytes: &[u8]) -> Result<Vec<u8>, Error> {
    if bytes.len() > LIMIT {
        return Err(Error::Invalid);
    }
    let mut headers = [httparse::EMPTY_HEADER; 32];
    let mut res = httparse::Response::new(&mut headers);
    let end = match res.parse(bytes) {
        Ok(httparse::Status::Complete(n)) if n <= 8192 => n,
        _ => return Err(Error::Invalid),
    };
    if bytes[..end].iter().enumerate().any(|(i, b)| {
        (*b == b'\n' && (i == 0 || bytes[i - 1] != b'\r'))
            || (*b == b'\r' && bytes.get(i + 1) != Some(&b'\n'))
    }) {
        return Err(Error::Invalid);
    }
    if res.version != Some(1) || res.code != Some(200) {
        return Err(Error::Unavailable);
    }
    let mut len = None;
    let mut chunked = false;
    for h in res.headers.iter() {
        if h.value
            .iter()
            .any(|b| (*b < 32 && *b != b'\t') || *b == 127)
        {
            return Err(Error::Invalid);
        }
        if h.name.eq_ignore_ascii_case("content-encoding") {
            return Err(Error::Invalid);
        }
        if h.name.eq_ignore_ascii_case("transfer-encoding") {
            if chunked || !h.value.trim_ascii().eq_ignore_ascii_case(b"chunked") {
                return Err(Error::Invalid);
            }
            chunked = true;
        }
        if h.name.eq_ignore_ascii_case("content-length") {
            if len.is_some() {
                return Err(Error::Invalid);
            }
            let s = std::str::from_utf8(h.value)
                .map_err(|_| Error::Invalid)?
                .trim();
            if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
                return Err(Error::Invalid);
            }
            len = Some(s.parse::<usize>().map_err(|_| Error::Invalid)?);
        }
    }
    if chunked {
        if len.is_some() {
            return Err(Error::Invalid);
        }
        return decode_chunks(&bytes[end..]);
    }
    if len != Some(bytes.len() - end) {
        return Err(Error::Invalid);
    }
    Ok(bytes[end..].to_vec())
}

pub(crate) fn decode_chunks(mut input: &[u8]) -> Result<Vec<u8>, Error> {
    let mut decoded = Vec::new();
    loop {
        let end = input
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or(Error::Invalid)?;
        let size = &input[..end];
        // Extensions are intentionally unsupported; they are not needed for the
        // identity endpoint and are rejected instead of interpreted loosely.
        if size.is_empty() || size.len() > 16 || !size.iter().all(u8::is_ascii_hexdigit) {
            return Err(Error::Invalid);
        }
        let size =
            usize::from_str_radix(std::str::from_utf8(size).map_err(|_| Error::Invalid)?, 16)
                .map_err(|_| Error::Invalid)?;
        input = &input[end + 2..];
        if size == 0 {
            let mut trailers = [httparse::EMPTY_HEADER; 32];
            let (used, headers) = match httparse::parse_headers(input, &mut trailers) {
                Ok(httparse::Status::Complete(v)) => v,
                _ => return Err(Error::Invalid),
            };
            if used != input.len()
                || input[..used].iter().enumerate().any(|(i, b)| {
                    (*b == b'\n' && (i == 0 || input[i - 1] != b'\r'))
                        || (*b == b'\r' && input.get(i + 1) != Some(&b'\n'))
                })
                || headers.iter().any(|h| {
                    h.name.eq_ignore_ascii_case("content-length")
                        || h.name.eq_ignore_ascii_case("transfer-encoding")
                        || h.name.eq_ignore_ascii_case("content-encoding")
                        || h.value
                            .iter()
                            .any(|b| (*b < 32 && *b != b'\t') || *b == 127)
                })
            {
                return Err(Error::Invalid);
            }
            return Ok(decoded);
        }
        if size > LIMIT.saturating_sub(decoded.len())
            || input.len() < size.saturating_add(2)
            || &input[size..size + 2] != b"\r\n"
        {
            return Err(Error::Invalid);
        }
        decoded.extend_from_slice(&input[..size]);
        input = &input[size + 2..];
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{net::TcpListener, thread};
    struct SyntheticSecrets;
    impl Secrets for SyntheticSecrets {
        fn resolve(&self, key: &str) -> Option<String> {
            (key == "auth-key").then(|| "dGVzdDpwdw==".into())
        }
    }
    fn config(address: SocketAddr) -> Config {
        Config {
            endpoint: address,
            allowed_endpoints: vec![address],
            path: "/connect/introspect".into(),
            tenant_header: "tenant-a".into(),
            basic_secret_ref: "auth-key".into(),
            issuer: "https://issuer.test".into(),
            audience: "sip-api".into(),
            timeout: Duration::from_secs(2),
            claims_source: ClaimsSource::Response,
        }
    }
    fn job() -> Job {
        Job {
            id: 1,
            token: "example".into(),
            tenant: "tenant-a".into(),
            user: "alice".into(),
            deadline: Instant::now() + Duration::from_secs(1),
        }
    }
    fn claims() -> String {
        let exp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 60;
        format!(
            r#"{{"active":true,"sub":"subject-1","name":"alice","tenant_code":"tenant-a","exp":{exp},"iss":"https://issuer.test","aud":["sip-api"]}}"#
        )
    }
    #[test]
    fn authoritative_fields_and_ambiguity_fail_closed() {
        let cfg = config("127.0.0.1:1234".parse().unwrap());
        let data = claims();
        assert_eq!(
            validate(data.as_bytes(), &job(), &cfg).unwrap().user,
            "alice"
        );
        let mut mobile = job();
        mobile.user = "m-alice".into();
        assert!(validate(data.as_bytes(), &mobile, &cfg).is_ok());
        for bad in [
            data.replace("\"active\":true", "\"active\":false"),
            data.replace("tenant-a", "tenant-b"),
            data.replace("alice", "mallory"),
            data.replace("sip-api", "other"),
            data.replace("https://issuer.test", "https://other.test"),
            data.replace("\"active\":true", "\"active\":true,\"active\":true"),
            data.replace("\"active\":true", "\"active\":\"true\""),
            data.replace("\"sub\":\"subject-1\",", ""),
            data.replace("\"exp\":", "\"ignored\":"),
            data.replace("\"active\":true", "\"active\":true,\"name\":\"alice\""),
        ] {
            assert!(validate(bad.as_bytes(), &job(), &cfg).is_err());
        }
    }
    #[test]
    fn endpoint_validation_and_secret_resolution_fail_closed() {
        let mut cfg = config("8.8.8.8:80".parse().unwrap());
        assert!(matches!(
            Adapter::new(cfg, &SyntheticSecrets),
            Err(Error::Invalid)
        ));
        cfg = config("127.0.0.1:8000".parse().unwrap());
        cfg.allowed_endpoints.clear();
        assert!(matches!(
            Adapter::new(cfg, &SyntheticSecrets),
            Err(Error::Invalid)
        ));
        cfg = config("127.0.0.1:8000".parse().unwrap());
        cfg.basic_secret_ref = "missing".into();
        assert!(matches!(
            Adapter::new(cfg, &SyntheticSecrets),
            Err(Error::Invalid)
        ));
    }
    #[test]
    fn accepts_environment_secret_reference() {
        struct EnvFixture;
        impl Secrets for EnvFixture {
            fn resolve(&self, name: &str) -> Option<String> {
                (name == "env:KSIP_BASIC").then(|| "dGVzdDpwdw==".into())
            }
        }
        let mut cfg = config("127.0.0.1:1234".parse().unwrap());
        cfg.basic_secret_ref = "env:KSIP_BASIC".into();
        assert!(Adapter::new(cfg, &EnvFixture).is_ok());
    }
    #[test]
    fn chunked_framing_rejects_ambiguous_or_malformed_responses() {
        let good = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: Chunked\r\n\r\n4\r\ntest\r\n1\r\n!\r\n0\r\nX-Trace: fine\r\n\r\n";
        assert_eq!(parse_http(good).unwrap(), b"test!");
        let invalid: &[&[u8]] = &[
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 0\r\n\r\n0\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nx\r\n0\r\nContent-Length: 0\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nx\r\n0\r\n\r\nextra",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nx\r\n0\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nx\r\n0\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n10000000000000000\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1;ext=1\r\nx\r\n0\r\n\r\n",
            b"HTTP/1.1 200 OK\nTransfer-Encoding: chunked\n\n0\r\n\r\n",
        ];
        for raw in invalid {
            assert!(parse_http(raw).is_err());
        }
    }
    #[test]
    fn split_chunked_response_processes_realistic_string_claims() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let mut buffer = [0; 4096];
            assert!(s.read(&mut buffer).unwrap() > 0);
            let body = claims().replace("subject-1", "a12b34cd-1234-5678-9abc-1234567890ab");
            let (one, two) = body.split_at(body.len() / 2);
            write!(s, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: application/json\r\n\r\n{:X}\r\n{}\r\n", one.len(), one).unwrap();
            write!(s, "{:X}\r\n{}\r\n0\r\n\r\n", two.len(), two).unwrap();
        });
        let adapter = Adapter::new(config(address), &SyntheticSecrets).unwrap();
        adapter
            .submit(
                11,
                "synthetic".into(),
                "tenant-a".into(),
                "alice".into(),
                Duration::from_secs(2),
            )
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        let output = loop {
            if let Some(out) = adapter.try_recv() {
                break out;
            }
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(5));
        };
        assert_eq!(output.id, 11);
        let identity = output.result.unwrap();
        assert_eq!(identity.tenant, "tenant-a");
        assert_eq!(identity.user, "alice");
        assert_eq!(identity.subject, "a12b34cd-1234-5678-9abc-1234567890ab");
        server.join().unwrap();
    }
    #[test]
    fn attested_jwt_never_accepts_inactive_unsigned_or_mismatched_identity() {
        fn encode(data: &[u8]) -> String {
            const TABLE: &[u8] =
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
            let mut output = String::new();
            let mut bits = 0u32;
            let mut count = 0;
            for b in data {
                bits = (bits << 8) | u32::from(*b);
                count += 8;
                while count >= 6 {
                    count -= 6;
                    output.push(TABLE[((bits >> count) & 63) as usize] as char);
                    bits &= (1 << count) - 1;
                }
            }
            if count > 0 {
                output.push(TABLE[(bits << (6 - count)) as usize] as char);
            }
            output
        }
        let mut cfg = config("127.0.0.1:1234".parse().unwrap());
        cfg.claims_source = ClaimsSource::AttestedToken;
        let mut j = job();
        j.token = format!(
            "{}.{}.{}",
            encode(br#"{"alg":"RS256"}"#),
            encode(claims().as_bytes()),
            encode(b"signature")
        );
        assert!(validate(br#"{"active":true}"#, &j, &cfg).is_ok());
        assert!(validate(br#"{"active":false}"#, &j, &cfg).is_err());
        j.user = "mallory".into();
        assert!(validate(br#"{"active":true}"#, &j, &cfg).is_err());
        j.user = "alice".into();
        j.token = format!(
            "{}.{}.{}",
            encode(br#"{"alg":"none"}"#),
            encode(claims().as_bytes()),
            encode(b"signature")
        );
        assert!(validate(br#"{"active":true}"#, &j, &cfg).is_err());
    }
    #[test]
    fn local_http_request_and_async_result() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let mut buf = Vec::new();
            let mut chunk = [0; 512];
            loop {
                let n = s.read(&mut chunk).unwrap();
                assert_ne!(n, 0);
                buf.extend_from_slice(&chunk[..n]);
                if buf.ends_with(b"token=a%2Bb%26c") {
                    break;
                }
            }
            let request = String::from_utf8(buf).unwrap();
            assert!(request.contains("Authorization: Basic dGVzdDpwdw==\r\n"));
            assert!(request.contains("X-Tenant-Id: tenant-a\r\n"));
            let body = claims();
            write!(
                s,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            )
            .unwrap();
        });
        let adapter = Adapter::new(config(address), &SyntheticSecrets).unwrap();
        adapter
            .submit(
                42,
                "a+b&c".into(),
                "tenant-a".into(),
                "alice".into(),
                Duration::from_secs(2),
            )
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        let output = loop {
            if let Some(o) = adapter.try_recv() {
                break o;
            }
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(5));
        };
        assert_eq!(output.id, 42);
        assert!(output.result.is_ok());
        server.join().unwrap();
    }
    #[test]
    fn stalled_service_expires_without_blocking_caller() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (_stream, _) = listener.accept().unwrap();
            thread::sleep(Duration::from_millis(300));
        });
        let adapter = Adapter::new(config(address), &SyntheticSecrets).unwrap();
        adapter
            .submit(
                1,
                "token".into(),
                "tenant-a".into(),
                "alice".into(),
                Duration::from_millis(80),
            )
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        let result = loop {
            if let Some(out) = adapter.try_recv() {
                break out.result;
            }
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(5));
        };
        assert_eq!(result, Err(Error::Timeout));
        server.join().unwrap();
    }
    #[test]
    fn stalled_chunk_body_obeys_deadline() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n20\r\n{")
                .unwrap();
            thread::sleep(Duration::from_millis(300));
        });
        let adapter = Adapter::new(config(address), &SyntheticSecrets).unwrap();
        adapter
            .submit(
                2,
                "token".into(),
                "tenant-a".into(),
                "alice".into(),
                Duration::from_millis(80),
            )
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        let result = loop {
            if let Some(out) = adapter.try_recv() {
                break out.result;
            }
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(5));
        };
        assert_eq!(result, Err(Error::Timeout));
        server.join().unwrap();
    }
    #[test]
    fn unread_completions_count_against_capacity() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let adapter =
            Adapter::new(config(listener.local_addr().unwrap()), &SyntheticSecrets).unwrap();
        for id in 0..CAPACITY as u64 {
            adapter
                .submit(
                    id,
                    "test".into(),
                    "tenant-a".into(),
                    "alice".into(),
                    Duration::from_millis(10),
                )
                .unwrap();
        }
        assert_eq!(
            adapter.submit(
                99,
                "test".into(),
                "tenant-a".into(),
                "alice".into(),
                Duration::from_millis(10)
            ),
            Err(Error::Busy)
        );
    }
}
