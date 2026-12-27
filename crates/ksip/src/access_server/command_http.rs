//! Bounded loopback-only ingress for the optional notification trigger.
use serde::Deserialize;
use std::{
    io::{self, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, SyncSender},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

const HEADER_LIMIT: usize = 4096;
const BODY_LIMIT: usize = 1024;
const IO_BUDGET: Duration = Duration::from_secs(2);
const HANDOFF_BUDGET: Duration = Duration::from_secs(2);
const TICK: Duration = Duration::from_millis(20);

pub(super) struct Listener {
    requests: Receiver<Request>,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Operation {
    Notify,
    Registration,
}

pub(super) struct Request {
    pub(super) operation: Operation,
    deadline: Instant,
    response: SyncSender<bool>,
}

impl Request {
    pub(super) fn expired(&self) -> bool {
        Instant::now() >= self.deadline
    }

    pub(super) fn respond(self, queued: bool) {
        let _ = self.response.try_send(queued && !self.expired());
    }
}

impl Listener {
    pub(super) fn bind(
        addr: SocketAddr,
        token: Zeroizing<String>,
        user: String,
    ) -> io::Result<Self> {
        if !matches!(addr, SocketAddr::V4(a) if a.ip().is_loopback())
            || !(32..=128).contains(&token.len())
            || !token.bytes().all(|b| b.is_ascii_alphanumeric())
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid command listener configuration",
            ));
        }
        let listener = TcpListener::bind(addr)?;
        listener.set_nonblocking(true)?;
        let (tx, requests) = mpsc::sync_channel(1);
        let stop = Arc::new(AtomicBool::new(false));
        let worker_stop = Arc::clone(&stop);
        let worker = thread::Builder::new()
            .name("ksip-command-http".into())
            .spawn(move || {
                while !worker_stop.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((stream, peer)) if peer.ip().is_loopback() => {
                            serve(stream, &token, &user, &tx, &worker_stop);
                        }
                        Ok(_) => {}
                        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                            thread::sleep(TICK)
                        }
                        Err(_) => break,
                    }
                }
            })?;
        Ok(Self {
            requests,
            stop,
            worker: Some(worker),
        })
    }

    pub(super) fn poll(&self) -> Option<Request> {
        self.requests.try_recv().ok()
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Command {
    #[serde(rename = "Id")]
    id: String,
    #[serde(rename = "CommandText")]
    command: String,
}

// The request buffer is zeroized because it contains the bearer credential.
fn read_request(stream: &mut TcpStream, stop: &AtomicBool) -> io::Result<Zeroizing<Vec<u8>>> {
    let deadline = Instant::now() + IO_BUDGET;
    stream.set_read_timeout(Some(TICK))?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(HEADER_LIMIT + BODY_LIMIT));
    let mut expected = None;
    loop {
        if stop.load(Ordering::Acquire) || Instant::now() >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        let mut buf = Zeroizing::new([0u8; 1024]);
        match stream.read(&mut *buf) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(n) if bytes.len() + n <= HEADER_LIMIT + BODY_LIMIT => {
                bytes.extend_from_slice(&buf[..n])
            }
            Ok(_) => return Err(io::ErrorKind::InvalidData.into()),
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(e) => return Err(e),
        }
        if expected.is_none() {
            if let Some(end) = bytes
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .map(|i| i + 4)
            {
                if end > HEADER_LIMIT {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                let length = content_length(&bytes[..end]).ok_or(io::ErrorKind::InvalidData)?;
                expected = Some(end + length);
            } else if bytes.len() > HEADER_LIMIT {
                return Err(io::ErrorKind::InvalidData.into());
            }
        }
        if let Some(end) = expected {
            if bytes.len() == end {
                return Ok(bytes);
            }
            if bytes.len() > end {
                return Err(io::ErrorKind::InvalidData.into());
            }
        }
    }
}

fn content_length(head: &[u8]) -> Option<usize> {
    let mut headers = [httparse::EMPTY_HEADER; 32];
    let mut req = httparse::Request::new(&mut headers);
    if !matches!(req.parse(head).ok()?, httparse::Status::Complete(n) if n == head.len()) {
        return None;
    }
    let mut length = None;
    for header in req.headers.iter() {
        if header.name.eq_ignore_ascii_case("transfer-encoding") {
            return None;
        }
        if header.name.eq_ignore_ascii_case("content-length") {
            if length.is_some()
                || header.value.is_empty()
                || !header.value.iter().all(u8::is_ascii_digit)
            {
                return None;
            }
            let n = std::str::from_utf8(header.value)
                .ok()?
                .parse::<usize>()
                .ok()?;
            if n > BODY_LIMIT {
                return None;
            }
            length = Some(n);
        }
    }
    length
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Registration {
    #[serde(rename = "Id")]
    id: String,
}

fn operation(bytes: &[u8], token: &str, user: &str) -> Option<Operation> {
    let end = bytes
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| i + 4)?;
    if end > HEADER_LIMIT || content_length(&bytes[..end]) != Some(bytes.len() - end) {
        return None;
    }
    let mut headers = [httparse::EMPTY_HEADER; 32];
    let mut req = httparse::Request::new(&mut headers);
    if !matches!(req.parse(&bytes[..end]), Ok(httparse::Status::Complete(_)))
        || req.method != Some("POST")
        || req.version != Some(1)
    {
        return None;
    }
    let (mut authorization, mut content_type, mut host) = (None, None, None);
    for header in req.headers.iter() {
        let slot = if header.name.eq_ignore_ascii_case("authorization") {
            &mut authorization
        } else if header.name.eq_ignore_ascii_case("content-type") {
            &mut content_type
        } else if header.name.eq_ignore_ascii_case("host") {
            &mut host
        } else {
            continue;
        };
        if slot.replace(header.value).is_some() {
            return None;
        }
    }
    if host.is_none_or(|h| h.is_empty()) || content_type != Some(b"application/json".as_slice()) {
        return None;
    }
    let candidate = authorization?.strip_prefix(b"Bearer ")?;
    // HMAC verification provides a constant-time comparison of the fixed-size tags.
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, b"ksip-command-token-comparison");
    let expected = ring::hmac::sign(&key, token.as_bytes());
    if ring::hmac::verify(&key, candidate, expected.as_ref()).is_err() {
        return None;
    }
    match req.path? {
        "/v1/notify" => {
            let cmd: Command = serde_json::from_slice(&bytes[end..]).ok()?;
            (cmd.id == user && cmd.command == "check-sync").then_some(Operation::Notify)
        }
        "/v1/registration" => {
            let query: Registration = serde_json::from_slice(&bytes[end..]).ok()?;
            (query.id == user).then_some(Operation::Registration)
        }
        _ => None,
    }
}

fn serve(
    mut stream: TcpStream,
    token: &str,
    user: &str,
    tx: &SyncSender<Request>,
    stop: &AtomicBool,
) {
    let Some(operation) = read_request(&mut stream, stop)
        .ok()
        .and_then(|bytes| operation(&bytes, token, user))
    else {
        reply(&mut stream, false, true);
        return;
    };
    let deadline = Instant::now() + HANDOFF_BUDGET;
    let (response, rx) = mpsc::sync_channel(1);
    if tx
        .try_send(Request {
            operation,
            deadline,
            response,
        })
        .is_err()
    {
        reply(&mut stream, false, false);
        return;
    }
    let queued = loop {
        if stop.load(Ordering::Acquire) || Instant::now() >= deadline {
            // An effect might already have started. Never report rejection
            // when the owner has not confirmed the outcome.
            return;
        }
        match rx.recv_timeout(TICK.min(deadline.saturating_duration_since(Instant::now()))) {
            Ok(value) if Instant::now() < deadline => break value,
            Ok(_) => return,
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(mpsc::RecvTimeoutError::Disconnected) => return,
        }
    };
    reply(&mut stream, queued, false);
}

fn reply(stream: &mut TcpStream, queued: bool, invalid: bool) {
    let status = if invalid {
        "400 Bad Request"
    } else if queued {
        "200 OK"
    } else {
        "412 Precondition Failed"
    };
    let _ = stream.set_write_timeout(Some(TICK));
    let _ = write!(
        stream,
        "HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    const TOKEN: &str = "abcdefghijklmnopqrstuvwxyzABCDEF";
    fn valid_request(bytes: &[u8], token: &str, user: &str) -> bool {
        operation(bytes, token, user) == Some(Operation::Notify)
    }

    #[test]
    fn registration_query_is_authenticated_and_cannot_trigger_a_notification() {
        let query = |body| {
            String::from_utf8(request(body, ""))
                .unwrap()
                .replace("/v1/notify", "/v1/registration")
        };
        let req = query(r#"{"Id":"alice"}"#);
        assert_eq!(
            operation(req.as_bytes(), TOKEN, "alice"),
            Some(Operation::Registration)
        );
        assert_eq!(operation(req.as_bytes(), TOKEN, "bob"), None);
        assert_eq!(operation(req.as_bytes(), "wrong", "alice"), None);
        let command = query(r#"{"Id":"alice","CommandText":"check-sync"}"#);
        assert_eq!(operation(command.as_bytes(), TOKEN, "alice"), None);
        assert_eq!(
            operation(&request(r#"{"Id":"alice"}"#, ""), TOKEN, "alice"),
            None
        );
    }

    fn request(body: &str, headers: &str) -> Vec<u8> {
        format!("POST /v1/notify HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {TOKEN}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{headers}\r\n{body}", body.len()).into_bytes()
    }
    #[test]
    fn accepts_only_exact_authorized_command() {
        let body = r#"{"Id":"alice","CommandText":"check-sync"}"#;
        let req = request(body, "");
        assert!(valid_request(&req, TOKEN, "alice"));
        assert!(!valid_request(
            &req,
            "abcdefghijklmnopqrstuvwxyzABCDEG",
            "alice"
        ));
        assert!(!valid_request(&req, TOKEN, "bob"));
        assert!(!valid_request(
            &request(r#"{"Id":"alice","CommandText":"check-sync","extra":1}"#, ""),
            TOKEN,
            "alice"
        ));
        assert!(!valid_request(
            &request(
                r#"{"Id":"alice","Id":"alice","CommandText":"check-sync"}"#,
                ""
            ),
            TOKEN,
            "alice"
        ));
    }
    #[test]
    fn rejects_ambiguous_framing_and_headers() {
        let body = r#"{"Id":"alice","CommandText":"check-sync"}"#;
        for extra in [
            "Content-Length: 0\r\n",
            "Transfer-Encoding: chunked\r\n",
            "Authorization: Bearer bad\r\n",
            "Content-Type: application/json\r\n",
        ] {
            assert!(!valid_request(&request(body, extra), TOKEN, "alice"));
        }
        let mut pipelined = request(body, "");
        pipelined.extend_from_slice(b"GET / HTTP/1.1\r\n\r\n");
        assert!(!valid_request(&pipelined, TOKEN, "alice"));
        assert!(!valid_request(&request(body, "")[..20], TOKEN, "alice"));
    }
    #[test]
    fn rejects_non_loopback_and_bad_token() {
        assert!(
            Listener::bind(
                "0.0.0.0:0".parse().unwrap(),
                Zeroizing::new(TOKEN.into()),
                "alice".into()
            )
            .is_err()
        );
        assert!(
            Listener::bind(
                "127.0.0.1:0".parse().unwrap(),
                Zeroizing::new("short".into()),
                "alice".into()
            )
            .is_err()
        );
    }
    #[test]
    fn expiration_prevents_success_response() {
        let (tx, rx) = mpsc::sync_channel(1);
        let request = Request {
            operation: Operation::Notify,
            deadline: Instant::now(),
            response: tx,
        };
        assert!(request.expired());
        request.respond(true);
        assert_eq!(rx.try_recv(), Ok(false));
    }
}
