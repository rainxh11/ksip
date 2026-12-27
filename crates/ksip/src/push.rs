//! Host-side, bounded push gateway client. Run only on a service worker, after
//! the transaction owner has committed the corresponding effect. This client
//! provides process-local duplicate suppression, not durable exactly-once delivery.
pub mod contact;
pub mod headers;
pub mod journal;
pub mod publication;
pub mod worker;

use serde_json::json;
use std::{
    collections::HashSet,
    io::{Read, Write},
    net::{SocketAddr, TcpStream},
    sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const MAX_BODY: usize = 4096;
const MAX_RESPONSE: usize = 8192;
const MAX_EFFECTS: usize = 4096;
const MAX_IN_FLIGHT: usize = 4;

/// The embedding host supplies authentication headers for the exact request.
/// It must generate a fresh unpredictable nonce and use its protected secret.
/// Header names and values must be ASCII, bounded, and free of control bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthenticationError;

pub trait Authenticator: Send + Sync {
    fn sign(
        &self,
        method: &str,
        path: &str,
        body: &[u8],
    ) -> Result<Vec<(String, String)>, AuthenticationError>;
}

/// Gateway-compatible HMAC authentication. The secret is supplied by trusted host
/// configuration and is never formatted or logged.
pub struct GatewayAuth {
    key: ring::hmac::Key,
}
impl GatewayAuth {
    pub fn new(secret: &[u8]) -> Result<Self, PushError> {
        if secret.len() < 32 || secret.len() > 4096 || headers::configured().is_none() {
            return Err(PushError::Invalid);
        }
        Ok(Self {
            key: ring::hmac::Key::new(ring::hmac::HMAC_SHA256, secret),
        })
    }
}
impl Authenticator for GatewayAuth {
    fn sign(
        &self,
        method: &str,
        path: &str,
        body: &[u8],
    ) -> Result<Vec<(String, String)>, AuthenticationError> {
        use ring::rand::SecureRandom;
        let mut nonce = [0u8; 16];
        ring::rand::SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| AuthenticationError)?;
        let nonce: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| AuthenticationError)?
            .as_secs()
            .to_string();
        let mut message = format!("{timestamp}\n{nonce}\n{method}\n{path}\n").into_bytes();
        message.extend_from_slice(body);
        let signature: String = ring::hmac::sign(&self.key, &message)
            .as_ref()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let names = headers::configured().ok_or(AuthenticationError)?;
        Ok(vec![
            (names.timestamp.clone(), timestamp),
            (names.nonce.clone(), nonce),
            (names.signature.clone(), signature),
        ])
    }
}

/// A fixed endpoint; remote cleartext is supported only for isolated test labs.
pub struct PushClient<A> {
    address: SocketAddr,
    tenant: String,
    auth: A,
    attempts: Mutex<HashSet<String>>,
    in_flight: AtomicUsize,
}

/// Operations require host authorization for this tenant and identity before use.
/// Binding tokens are deliberately never exposed through Debug or diagnostics.
pub enum Operation<'a> {
    Upsert {
        aor: &'a str,
        device: &'a str,
        provider: &'a str,
        token: &'a str,
        parameter: &'a str,
        session_expiry: Option<&'a str>,
    },
    Refresh {
        aor: &'a str,
        device: &'a str,
    },
    Remove {
        aor: &'a str,
        device: &'a str,
        token: Option<&'a str>,
    },
    Wake {
        call_id: &'a str,
        callee: &'a str,
        caller: &'a str,
        display: &'a str,
    },
    Cancel {
        call_id: &'a str,
        callee: &'a str,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PushError {
    Invalid,
    Denied,
    Duplicate,
    Capacity,
    Authentication,
    UnknownOutcome,
    /// The gateway accepted the event but reported zero current targets.
    NoTargets,
}

struct Slot<'a>(&'a AtomicUsize);
impl Drop for Slot<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Release);
    }
}

fn valid(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && !s.chars().any(char::is_control)
}
impl<A: Authenticator> PushClient<A> {
    pub fn new(address: SocketAddr, tenant: &str, auth: A) -> Result<Self, PushError> {
        if !address.ip().is_loopback() {
            return Err(PushError::Invalid);
        }
        Self::isolated_lab(address, tenant, auth)
    }
    /// Explicit opt-in for an isolated lab endpoint. No TLS is provided.
    pub fn isolated_lab(address: SocketAddr, tenant: &str, auth: A) -> Result<Self, PushError> {
        if address.port() == 0
            || !valid(tenant, 128)
            || !(address.ip().is_loopback()
                || matches!(address.ip(), std::net::IpAddr::V4(ip) if ip.is_private()))
        {
            return Err(PushError::Invalid);
        }
        Ok(Self {
            address,
            tenant: tenant.into(),
            auth,
            attempts: Mutex::new(HashSet::new()),
            in_flight: AtomicUsize::new(0),
        })
    }
    /// `effect_id` must be stable and bound by the transaction owner to one committed
    /// intent. Attempts are retained until this client is destroyed; exhaustion fails
    /// closed. The caller must persist the effect journal across process restarts.
    /// Any transport or response failure after claiming is an unknown outcome.
    pub fn send(
        &self,
        authorized_tenant: &str,
        effect_id: &str,
        operation: Operation<'_>,
        timeout: Duration,
    ) -> Result<(), PushError> {
        if authorized_tenant != self.tenant {
            return Err(PushError::Denied);
        }
        if !valid(effect_id, 128) || timeout.is_zero() || timeout > Duration::from_secs(5) {
            return Err(PushError::Invalid);
        }
        let (method, path, body, expected) = self.encode(operation)?;
        let headers = self
            .auth
            .sign(method, path, &body)
            .map_err(|_| PushError::Authentication)?;
        if headers.is_empty()
            || headers.len() > 8
            || headers.iter().any(|(n, v)| {
                n.is_empty()
                    || n.len() > 64
                    || !n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    || [
                        "host",
                        "content-length",
                        "connection",
                        "content-type",
                        "transfer-encoding",
                    ]
                    .iter()
                    .any(|reserved| n.eq_ignore_ascii_case(reserved))
                    || v.is_empty()
                    || v.len() > 256
                    || !v.bytes().all(|b| (32..=126).contains(&b))
            })
        {
            return Err(PushError::Authentication);
        }
        if self
            .in_flight
            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < MAX_IN_FLIGHT).then_some(n + 1)
            })
            .is_err()
        {
            return Err(PushError::Capacity);
        }
        let _slot = Slot(&self.in_flight);
        {
            let mut attempts = self.attempts.lock().map_err(|_| PushError::Capacity)?;
            if attempts.contains(effect_id) {
                return Err(PushError::Duplicate);
            }
            if attempts.len() >= MAX_EFFECTS {
                return Err(PushError::Capacity);
            }
            attempts.insert(effect_id.to_owned());
        }
        let deadline = Instant::now() + timeout;
        let remain = || {
            deadline
                .checked_duration_since(Instant::now())
                .filter(|d| !d.is_zero())
                .ok_or(PushError::UnknownOutcome)
        };
        let mut stream = TcpStream::connect_timeout(&self.address, remain()?)
            .map_err(|_| PushError::UnknownOutcome)?;
        let mut request = format!("{method} {path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n", self.address, body.len()).into_bytes();
        for (name, value) in headers {
            request.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
        }
        request.extend_from_slice(b"\r\n");
        request.extend_from_slice(&body);
        let mut offset = 0;
        while offset < request.len() {
            stream
                .set_write_timeout(Some(remain()?))
                .map_err(|_| PushError::UnknownOutcome)?;
            let n = stream
                .write(&request[offset..])
                .map_err(|_| PushError::UnknownOutcome)?;
            if n == 0 {
                return Err(PushError::UnknownOutcome);
            }
            offset += n;
        }
        let mut response = Vec::new();
        let mut chunk = [0; 1024];
        loop {
            stream
                .set_read_timeout(Some(remain()?))
                .map_err(|_| PushError::UnknownOutcome)?;
            let n = stream
                .read(&mut chunk)
                .map_err(|_| PushError::UnknownOutcome)?;
            if n == 0 {
                break;
            }
            if response.len() + n > MAX_RESPONSE {
                return Err(PushError::UnknownOutcome);
            }
            response.extend_from_slice(&chunk[..n]);
        }
        remain()?;
        parse_response(&response, expected)
    }
    fn encode(
        &self,
        op: Operation<'_>,
    ) -> Result<(&'static str, &'static str, Vec<u8>, u16), PushError> {
        let (method, path, value, expected) = match op {
            Operation::Upsert {
                aor,
                device,
                provider,
                token,
                parameter,
                session_expiry,
            } => {
                if !valid(aor, 256)
                    || !valid(device, 128)
                    || !valid(token, 1024)
                    || !valid(parameter, 512)
                    || !matches!(provider, "fcm" | "apns")
                    || session_expiry.is_some_and(|x| !valid(x, 64))
                {
                    return Err(PushError::Invalid);
                }
                (
                    "PUT",
                    "/internal/v1/push-bindings",
                    json!({"tenant":self.tenant,"aor":aor,"device_id":device,"provider":provider,"push_resource_id":token,"push_param":parameter,"session_expires_at_utc":session_expiry}),
                    204,
                )
            }
            Operation::Refresh { aor, device }
            | Operation::Remove {
                aor,
                device,
                token: None,
            } if valid(aor, 256) && valid(device, 128) => {
                let path = if matches!(op, Operation::Refresh { .. }) {
                    "/internal/v1/push-bindings/refresh"
                } else {
                    "/internal/v1/push-bindings/remove"
                };
                (
                    "POST",
                    path,
                    json!({"tenant":self.tenant,"aor":aor,"device_id":device}),
                    204,
                )
            }
            Operation::Remove {
                aor,
                device,
                token: Some(token),
            } if valid(aor, 256) && valid(device, 128) && valid(token, 1024) => (
                "POST",
                "/internal/v1/push-bindings/remove",
                json!({"tenant":self.tenant,"aor":aor,"device_id":device,"push_resource_id":token}),
                204,
            ),
            Operation::Wake {
                call_id,
                callee,
                caller,
                display,
            } if valid(call_id, 256)
                && valid(callee, 256)
                && valid(caller, 256)
                && (display.is_empty() || valid(display, 256)) =>
            {
                (
                    "POST",
                    "/internal/v1/call-events",
                    json!({"tenant":self.tenant,"event_type":"invite","call_id":call_id,"callee_aor":callee,"caller_uri":caller,"caller_display_name":display,"media_type":"audio"}),
                    202,
                )
            }
            Operation::Cancel { call_id, callee } if valid(call_id, 256) && valid(callee, 256) => (
                "POST",
                "/internal/v1/call-events",
                json!({"tenant":self.tenant,"event_type":"cancel","call_id":call_id,"callee_aor":callee,"media_type":"audio"}),
                202,
            ),
            _ => return Err(PushError::Invalid),
        };
        let body = serde_json::to_vec(&value).map_err(|_| PushError::Invalid)?;
        if body.len() > MAX_BODY {
            return Err(PushError::Invalid);
        }
        Ok((method, path, body, expected))
    }
}
#[derive(serde::Deserialize)]
struct AcceptedEvent {
    accepted: bool,
    target_count: u64,
}

fn parse_response(bytes: &[u8], expected: u16) -> Result<(), PushError> {
    if bytes.len() > MAX_RESPONSE {
        return Err(PushError::UnknownOutcome);
    }
    let mut headers = [httparse::EMPTY_HEADER; 32];
    let mut response = httparse::Response::new(&mut headers);
    let end = match response.parse(bytes) {
        Ok(httparse::Status::Complete(n)) => n,
        _ => return Err(PushError::UnknownOutcome),
    };
    if response.version != Some(1)
        || response.code != Some(expected)
        || bytes[..end].iter().enumerate().any(|(i, b)| {
            (*b == b'\n' && (i == 0 || bytes[i - 1] != b'\r'))
                || (*b == b'\r' && bytes.get(i + 1) != Some(&b'\n'))
        })
    {
        return Err(PushError::UnknownOutcome);
    }
    let mut length = None;
    let mut chunked = false;
    for h in response.headers.iter() {
        if h.value
            .iter()
            .any(|b| (*b < 32 && *b != b'\t') || *b == 127)
            || h.name.eq_ignore_ascii_case("content-encoding")
        {
            return Err(PushError::UnknownOutcome);
        }
        if h.name.eq_ignore_ascii_case("transfer-encoding") {
            if chunked || !h.value.trim_ascii().eq_ignore_ascii_case(b"chunked") {
                return Err(PushError::UnknownOutcome);
            }
            chunked = true;
        }
        if h.name.eq_ignore_ascii_case("content-length") {
            if length.is_some() {
                return Err(PushError::UnknownOutcome);
            }
            let text = std::str::from_utf8(h.value)
                .map_err(|_| PushError::UnknownOutcome)?
                .trim();
            if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
                return Err(PushError::UnknownOutcome);
            }
            length = Some(
                text.parse::<usize>()
                    .map_err(|_| PushError::UnknownOutcome)?,
            );
        }
    }
    let decoded;
    let body = if chunked {
        // HTTP 204 has no response body and must not carry transfer coding.
        if length.is_some() || expected == 204 {
            return Err(PushError::UnknownOutcome);
        }
        decoded = crate::introspection::decode_chunks(&bytes[end..])
            .map_err(|_| PushError::UnknownOutcome)?;
        decoded.as_slice()
    } else {
        let body = &bytes[end..];
        if length.unwrap_or(if expected == 204 { 0 } else { usize::MAX }) != body.len() {
            return Err(PushError::UnknownOutcome);
        }
        body
    };
    if expected == 202 {
        let response: AcceptedEvent =
            serde_json::from_slice(body).map_err(|_| PushError::UnknownOutcome)?;
        if !response.accepted {
            return Err(PushError::UnknownOutcome);
        }
        if response.target_count == 0 {
            return Err(PushError::NoTargets);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;
    use std::{net::TcpListener, thread};
    fn wake() -> Operation<'static> {
        Operation::Wake {
            call_id: "synthetic-call",
            callee: "sip:b@example.test",
            caller: "sip:a@example.test",
            display: "Example",
        }
    }
    fn client(addr: SocketAddr) -> PushClient<GatewayAuth> {
        PushClient::new(
            addr,
            "example.test",
            GatewayAuth::new(b"01234567890123456789012345678901").unwrap(),
        )
        .unwrap()
    }
    #[test]
    fn signed_wake_roundtrip_and_duplicate_suppression() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut bytes = Vec::new();
            let mut buffer = [0u8; 512];
            loop {
                let n = socket.read(&mut buffer).unwrap();
                assert!(n > 0);
                bytes.extend_from_slice(&buffer[..n]);
                if let Some(end) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                    let headers = std::str::from_utf8(&bytes[..end]).unwrap();
                    let len: usize = headers
                        .lines()
                        .find_map(|l| l.strip_prefix("Content-Length: "))
                        .unwrap()
                        .parse()
                        .unwrap();
                    if bytes.len() >= end + 4 + len {
                        break;
                    }
                }
            }
            let end = bytes.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
            let text = std::str::from_utf8(&bytes[..end]).unwrap();
            assert!(text.starts_with("POST /internal/v1/call-events HTTP/1.1\r\n"));
            let header = |name: &str| {
                text.lines()
                    .find_map(|line| line.strip_prefix(name))
                    .unwrap()
            };
            let timestamp = header("X-Ksip-Timestamp: ");
            let nonce = header("X-Ksip-Nonce: ");
            let signature = header("X-Ksip-Signature: ");
            let mut signed =
                format!("{timestamp}\n{nonce}\nPOST\n/internal/v1/call-events\n").into_bytes();
            signed.extend_from_slice(&bytes[end + 4..]);
            let key =
                ring::hmac::Key::new(ring::hmac::HMAC_SHA256, b"01234567890123456789012345678901");
            let expected: String = ring::hmac::sign(&key, &signed)
                .as_ref()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            assert_eq!(signature, expected);
            let body: Value = serde_json::from_slice(&bytes[end + 4..]).unwrap();
            assert_eq!(body["event_type"], "invite");
            socket.write_all(b"HTTP/1.1 202 Accepted\r\nContent-Length: 34\r\n\r\n{\"accepted\":true,\"target_count\":1}").unwrap();
            drop(socket);
            listener.set_nonblocking(true).unwrap();
            thread::sleep(Duration::from_millis(100));
            assert!(listener.accept().is_err());
        });
        let c = client(addr);
        assert_eq!(
            c.send("example.test", "effect-1", wake(), Duration::from_secs(2)),
            Ok(())
        );
        assert_eq!(
            c.send("example.test", "effect-1", wake(), Duration::from_secs(2)),
            Err(PushError::Duplicate)
        );
        server.join().unwrap();
    }
    #[test]
    fn tenant_and_input_rejected_before_io() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let c = client(listener.local_addr().unwrap());
        assert_eq!(
            c.send("other.test", "id", wake(), Duration::from_secs(1)),
            Err(PushError::Denied)
        );
        assert_eq!(
            c.send(
                "example.test",
                "id",
                Operation::Cancel {
                    call_id: "",
                    callee: "sip:b@example.test"
                },
                Duration::from_secs(1)
            ),
            Err(PushError::Invalid)
        );
        listener.set_nonblocking(true).unwrap();
        assert!(listener.accept().is_err());
        assert!(
            PushClient::new(
                "203.0.113.1:80".parse().unwrap(),
                "example.test",
                GatewayAuth::new(&[1; 32]).unwrap()
            )
            .is_err()
        );
    }
    #[test]
    fn malformed_and_ambiguous_results_fail_closed() {
        for data in [
            &b"HTTP/1.1 202 Accepted\r\nContent-Length: 2\r\n\r\n{}"[..],
            &b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n"[..],
            &b"HTTP/1.1 202 Accepted\r\nTransfer-Encoding: chunked\r\n\r\n"[..],
            &b"HTTP/1.1 204 No Content\r\nContent-Length: 1\r\n\r\n"[..],
        ] {
            assert_eq!(
                parse_response(
                    data,
                    if data.starts_with(b"HTTP/1.1 204") {
                        204
                    } else {
                        202
                    }
                ),
                Err(PushError::UnknownOutcome)
            );
        }
    }
    #[test]
    fn timeout_cannot_be_replayed() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let c = client(listener.local_addr().unwrap());
        let server = thread::spawn(move || {
            let (_s, _) = listener.accept().unwrap();
            thread::sleep(Duration::from_millis(200));
        });
        assert_eq!(
            c.send("example.test", "id", wake(), Duration::from_millis(40)),
            Err(PushError::UnknownOutcome)
        );
        assert_eq!(
            c.send("example.test", "id", wake(), Duration::from_secs(1)),
            Err(PushError::Duplicate)
        );
        server.join().unwrap();
    }
    #[test]
    fn binding_and_cancel_shapes() {
        let c = client("127.0.0.1:1234".parse().unwrap());
        for (operation, method, path, status) in [
            (
                Operation::Upsert {
                    aor: "a",
                    device: "d",
                    provider: "fcm",
                    token: "synthetic",
                    parameter: "p",
                    session_expiry: None,
                },
                "PUT",
                "/internal/v1/push-bindings",
                204,
            ),
            (
                Operation::Refresh {
                    aor: "a",
                    device: "d",
                },
                "POST",
                "/internal/v1/push-bindings/refresh",
                204,
            ),
            (
                Operation::Remove {
                    aor: "a",
                    device: "d",
                    token: None,
                },
                "POST",
                "/internal/v1/push-bindings/remove",
                204,
            ),
            (
                Operation::Cancel {
                    call_id: "c",
                    callee: "a",
                },
                "POST",
                "/internal/v1/call-events",
                202,
            ),
        ] {
            let (m, p, b, s) = c.encode(operation).unwrap();
            assert_eq!((m, p, s), (method, path, status));
            assert_eq!(
                serde_json::from_slice::<Value>(&b).unwrap()["tenant"],
                "example.test"
            );
        }
    }
    #[test]
    fn concurrent_duplicate_is_rejected_while_first_attempt_is_in_flight() {
        use std::sync::{Arc, mpsc};
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = Arc::new(client(listener.local_addr().unwrap()));
        let (accepted_tx, accepted_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let server = thread::spawn(move || {
            let (_socket, _) = listener.accept().unwrap();
            accepted_tx.send(()).unwrap();
            release_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        });
        let first = Arc::clone(&client);
        let worker = thread::spawn(move || {
            first.send("example.test", "same", wake(), Duration::from_secs(1))
        });
        accepted_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        assert_eq!(
            client.send("example.test", "same", wake(), Duration::from_secs(1)),
            Err(PushError::Duplicate)
        );
        release_tx.send(()).unwrap();
        assert_eq!(worker.join().unwrap(), Err(PushError::UnknownOutcome));
        server.join().unwrap();
    }
    #[test]
    fn chunked_202_accepts_valid_framing_and_rejects_ambiguity() {
        let good = b"HTTP/1.1 202 Accepted\r\nTransfer-Encoding: Chunked\r\n\r\n11\r\n{\"accepted\":true,\r\n11\r\n\"target_count\":1}\r\n0\r\nX-Trace: okay\r\n\r\n";
        assert_eq!(parse_response(good, 202), Ok(()));
        let bad: &[&[u8]] = &[
            b"HTTP/1.1 202 Accepted\r\nTransfer-Encoding: chunked\r\nContent-Length: 0\r\n\r\n0\r\n\r\n",
            b"HTTP/1.1 202 Accepted\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
            b"HTTP/1.1 202 Accepted\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n",
            b"HTTP/1.1 202 Accepted\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nx\r\n0\r\nContent-Length: 0\r\n\r\n",
            b"HTTP/1.1 202 Accepted\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nx\r\n0\r\n\r\nextra",
            b"HTTP/1.1 202 Accepted\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nx\r\n0\r\n",
            b"HTTP/1.1 202 Accepted\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nx\r\n0\r\n\r\n",
            b"HTTP/1.1 202 Accepted\r\nTransfer-Encoding: chunked\r\n\r\n10000000000000000\r\n",
            b"HTTP/1.1 202 Accepted\r\nTransfer-Encoding: chunked\r\n\r\n1;ext=1\r\nx\r\n0\r\n\r\n",
            b"HTTP/1.1 202 Accepted\nTransfer-Encoding: chunked\n\n0\r\n\r\n",
            b"HTTP/1.1 204 No Content\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        ];
        for raw in bad {
            assert_eq!(
                parse_response(
                    raw,
                    if raw.starts_with(b"HTTP/1.1 204") {
                        204
                    } else {
                        202
                    }
                ),
                Err(PushError::UnknownOutcome)
            );
        }
        assert_eq!(
            parse_response(b"HTTP/1.1 204 No Content\r\n\r\n", 204),
            Ok(())
        );
        assert_eq!(
            parse_response(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n", 204),
            Ok(())
        );
        let oversized = vec![b'x'; MAX_RESPONSE + 1];
        assert_eq!(
            parse_response(&oversized, 202),
            Err(PushError::UnknownOutcome)
        );
    }
    #[test]
    fn zero_targets_is_explicit_and_cannot_be_replayed() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let mut input = [0; 4096];
            assert!(socket.read(&mut input).unwrap() > 0);
            socket.write_all(b"HTTP/1.1 202 Accepted\r\nTransfer-Encoding: chunked\r\n\r\n22\r\n{\"accepted\":true,\"target_count\":0}\r\n0\r\n\r\n").unwrap();
        });
        let c = client(addr);
        assert_eq!(
            c.send("example.test", "zero", wake(), Duration::from_secs(2)),
            Err(PushError::NoTargets)
        );
        assert_eq!(
            c.send("example.test", "zero", wake(), Duration::from_secs(2)),
            Err(PushError::Duplicate)
        );
        server.join().unwrap();
        let dup=b"HTTP/1.1 202 Accepted\r\nContent-Length: 51\r\n\r\n{\"accepted\":true,\"target_count\":1,\"target_count\":0}";
        assert_eq!(parse_response(dup, 202), Err(PushError::UnknownOutcome));
    }
    #[test]
    fn stalled_chunked_response_obeys_deadline_and_is_not_replayed() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let mut buf = [0; 4096];
            assert!(socket.read(&mut buf).unwrap() > 0);
            socket
                .write_all(b"HTTP/1.1 202 Accepted\r\nTransfer-Encoding: chunked\r\n\r\n22\r\n{")
                .unwrap();
            thread::sleep(Duration::from_millis(200));
        });
        let c = client(address);
        let started = Instant::now();
        assert_eq!(
            c.send("example.test", "stall", wake(), Duration::from_millis(40)),
            Err(PushError::UnknownOutcome)
        );
        assert!(started.elapsed() < Duration::from_millis(180));
        assert_eq!(
            c.send("example.test", "stall", wake(), Duration::from_secs(1)),
            Err(PushError::Duplicate)
        );
        server.join().unwrap();
    }
}
