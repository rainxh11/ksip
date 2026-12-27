//! Bounded loopback-only ingress for the optional notification trigger.
use ntex::codec::Decoder;
use serde::Deserialize;
use std::{
    io,
    net::{SocketAddr, TcpListener},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc::{self, Receiver, SyncSender},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};
use zeroize::{Zeroize, Zeroizing};

const HEADER_LIMIT: usize = 4096;
const BODY_LIMIT: usize = 1024;
const IO_BUDGET: Duration = Duration::from_secs(2);
const HANDOFF_BUDGET: Duration = Duration::from_secs(2);
const TICK: Duration = Duration::from_millis(20);
const MAX_CONNECTIONS: usize = 32;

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
    response: tokio::sync::oneshot::Sender<bool>,
}

impl Request {
    pub(super) fn expired(&self) -> bool {
        Instant::now() >= self.deadline
    }

    pub(super) fn respond(self, queued: bool) {
        let queued = queued && !self.expired();
        let _ = self.response.send(queued);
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
                let system = ntex::rt::System::new("ksip-command-http", ntex::rt::DefaultRuntime);
                system.block_on(async move {
                    let Ok(listener) = tokio::net::TcpListener::from_std(listener) else {
                        return;
                    };
                    let active = Arc::new(AtomicUsize::new(0));
                    let token = Arc::new(token);
                    let user = Arc::new(user);
                    while !worker_stop.load(Ordering::Acquire) {
                        match tokio::time::timeout(TICK, listener.accept()).await {
                            Ok(Ok((stream, peer))) if peer.ip().is_loopback() => {
                                if active.load(Ordering::Relaxed) >= MAX_CONNECTIONS {
                                    continue;
                                }
                                let Ok(stream) = stream.into_std() else {
                                    continue;
                                };
                                let Ok(io) = ntex::rt::from_tcp_stream(stream, Default::default())
                                else {
                                    continue;
                                };
                                active.fetch_add(1, Ordering::Relaxed);
                                let active = Arc::clone(&active);
                                let token = Arc::clone(&token);
                                let user = Arc::clone(&user);
                                let tx = tx.clone();
                                let stop = Arc::clone(&worker_stop);
                                ntex::rt::spawn(async move {
                                    serve(io, &token, &user, &tx, &stop).await;
                                    active.fetch_sub(1, Ordering::Relaxed);
                                });
                            }
                            Ok(Ok(_)) | Err(_) => {}
                            Ok(Err(_)) => break,
                        }
                    }
                });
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

// Buffer the complete first message before HTTP decoding so duplicate framing and
// coalesced pipelined bytes cannot be hidden by the HTTP parser.
#[derive(Default)]
struct StrictRequest(std::cell::RefCell<Zeroizing<Vec<u8>>>);

impl ntex::codec::Decoder for StrictRequest {
    type Item = Zeroizing<Vec<u8>>;
    type Error = io::Error;

    fn decode(&self, src: &mut ntex::util::BytesMut) -> io::Result<Option<Self::Item>> {
        // Never leave a bearer token in the reusable receive buffer. Retain
        // partial input in a single bounded allocation until success or drop.
        let mut bytes = self.0.borrow_mut();
        let overflow = bytes.len() + src.len() > HEADER_LIMIT + BODY_LIMIT;
        if !overflow {
            if bytes.capacity() == 0 && !src.is_empty() {
                bytes.reserve_exact(HEADER_LIMIT + BODY_LIMIT);
            }
            bytes.extend_from_slice(src);
        }
        src[..].zeroize();
        src.clear();
        if overflow {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let Some(end) = bytes
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .map(|i| i + 4)
        else {
            return if bytes.len() > HEADER_LIMIT {
                Err(io::ErrorKind::InvalidData.into())
            } else {
                Ok(None)
            };
        };
        if end > HEADER_LIMIT {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let length = content_length(&bytes[..end]).ok_or(io::ErrorKind::InvalidData)?;
        match bytes.len().cmp(&(end + length)) {
            std::cmp::Ordering::Less => Ok(None),
            std::cmp::Ordering::Greater => Err(io::ErrorKind::InvalidData.into()),
            std::cmp::Ordering::Equal => Ok(Some(std::mem::take(&mut *bytes))),
        }
    }
}

fn ntex_validates(bytes: &mut [u8]) -> bool {
    // Called only after strict validation and authentication. The ntex
    // HTTP decoder needs framing, never a copy of the verified credential.
    for line in bytes.split_mut(|b| *b == b'\n') {
        if line == b"\r" {
            break;
        }
        if let Some((name, value)) = line.split_at_mut_checked(b"Authorization:".len())
            && name.eq_ignore_ascii_case(b"Authorization:")
        {
            for byte in value {
                if byte.is_ascii_alphanumeric() {
                    *byte = b'x';
                }
            }
        }
    }
    let config = ntex::http::HttpServiceConfig::new().set_max_buf_size(HEADER_LIMIT);
    let codec = ntex::http::h1::Codec::new(0, config.into());
    let mut input = ntex::util::BytesMut::from(&*bytes);
    matches!(
        codec.decode(&mut input),
        Ok(Some(ntex::http::h1::CodecMessage::Request(_, _)))
    ) && input.is_empty()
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

async fn serve(
    io: ntex::io::Io,
    token: &str,
    user: &str,
    tx: &SyncSender<Request>,
    stop: &AtomicBool,
) {
    let received = ntex::time::timeout(
        ntex::time::Millis(IO_BUDGET.as_millis() as u32),
        io.recv(&StrictRequest::default()),
    )
    .await;
    let Some(operation) = received
        .ok()
        .and_then(Result::ok)
        .flatten()
        .and_then(|mut bytes| {
            let op = operation(&bytes, token, user)?;
            ntex_validates(&mut bytes).then_some(op)
        })
    else {
        reply(&io, false, true).await;
        return;
    };
    let deadline = Instant::now() + HANDOFF_BUDGET;
    let (response, rx) = tokio::sync::oneshot::channel();
    if tx
        .try_send(Request {
            operation,
            deadline,
            response,
        })
        .is_err()
    {
        reply(&io, false, false).await;
        return;
    }
    if stop.load(Ordering::Acquire) {
        return;
    }
    if let Ok(Ok(value)) = tokio::time::timeout(HANDOFF_BUDGET, rx).await
        && !stop.load(Ordering::Acquire)
        && Instant::now() < deadline
    {
        reply(&io, value, false).await;
    }
}

async fn reply(io: &ntex::io::Io, queued: bool, invalid: bool) {
    let status = if invalid {
        "400 Bad Request"
    } else if queued {
        "200 OK"
    } else {
        "412 Precondition Failed"
    };
    let response = format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    let _ = ntex::time::timeout(
        ntex::time::Millis(20),
        io.send(ntex::util::Bytes::from(response), &ntex::codec::BytesCodec),
    )
    .await;
}

#[cfg(test)]
mod tests {
    use super::*;
    const TOKEN: &str = "abcdefghijklmnopqrstuvwxyzABCDEF";
    fn valid_request(bytes: &[u8], token: &str, user: &str) -> bool {
        operation(bytes, token, user) == Some(Operation::Notify)
    }

    #[test]
    fn partial_requests_clear_receive_buffers_and_mask_codec_input() {
        let decoder = StrictRequest::default();
        let raw = request(r#"{"Id":"alice","CommandText":"check-sync"}"#, "");
        let mut src = ntex::util::BytesMut::from(&raw[..raw.len() - 1]);
        assert!(decoder.decode(&mut src).unwrap().is_none());
        assert!(src.is_empty());
        src.extend_from_slice(&raw[raw.len() - 1..]);
        let mut frame = decoder.decode(&mut src).unwrap().unwrap();
        assert!(src.is_empty());
        assert!(valid_request(&frame, TOKEN, "alice"));
        assert!(ntex_validates(&mut frame));
        assert!(
            !frame
                .windows(TOKEN.len())
                .any(|window| window == TOKEN.as_bytes())
        );
    }

    #[test]
    fn network_handoff_and_strict_framing() {
        use std::io::{Read, Write};
        let reservation = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = reservation.local_addr().unwrap();
        drop(reservation);
        let listener = Listener::bind(addr, Zeroizing::new(TOKEN.into()), "alice".into()).unwrap();
        let client = thread::spawn(move || {
            let mut stream = std::net::TcpStream::connect(addr).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(4)))
                .unwrap();
            let query = String::from_utf8(request(r#"{"Id":"alice"}"#, ""))
                .unwrap()
                .replace("/v1/notify", "/v1/registration");
            stream.write_all(query.as_bytes()).unwrap();
            let mut response = String::new();
            stream.read_to_string(&mut response).unwrap();
            assert!(response.starts_with("HTTP/1.1 200 "), "{response:?}");
        });
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            if let Some(request) = listener.poll() {
                assert_eq!(request.operation, Operation::Registration);
                request.respond(true);
                break;
            }
            assert!(Instant::now() < deadline);
            thread::sleep(TICK);
        }
        client.join().unwrap();
        let mut stream = std::net::TcpStream::connect(addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        stream
            .write_all(&request(
                r#"{"Id":"alice","CommandText":"check-sync"}"#,
                "Content-Length: 0\r\n",
            ))
            .unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).unwrap();
        assert!(response.starts_with("HTTP/1.1 400 "), "{response:?}");
        assert!(listener.poll().is_none());
        let mut stream = std::net::TcpStream::connect(addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let mut pipelined = request(r#"{"Id":"alice","CommandText":"check-sync"}"#, "");
        pipelined.extend_from_slice(b"GET / HTTP/1.1\r\n\r\n");
        stream.write_all(&pipelined).unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).unwrap();
        assert!(response.starts_with("HTTP/1.1 400 "), "{response:?}");
        assert!(listener.poll().is_none());
    }

    #[test]
    fn slow_connection_does_not_block_another_and_shutdown_is_bounded() {
        use std::io::{Read, Write};
        let reservation = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = reservation.local_addr().unwrap();
        drop(reservation);
        let listener = Listener::bind(addr, Zeroizing::new(TOKEN.into()), "alice".into()).unwrap();
        let mut slow = std::net::TcpStream::connect(addr).unwrap();
        slow.write_all(b"POST /v1/notify HTTP/1.1\r\n").unwrap();
        let client = thread::spawn(move || {
            let mut stream = std::net::TcpStream::connect(addr).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            stream
                .write_all(&request(r#"{"Id":"alice","CommandText":"check-sync"}"#, ""))
                .unwrap();
            let mut response = String::new();
            stream.read_to_string(&mut response).unwrap();
            assert!(response.starts_with("HTTP/1.1 412 "), "{response:?}");
        });
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            if let Some(request) = listener.poll() {
                assert_eq!(request.operation, Operation::Notify);
                request.respond(false);
                break;
            }
            assert!(Instant::now() < deadline);
            thread::sleep(TICK);
        }
        client.join().unwrap();
        let start = Instant::now();
        drop(listener);
        assert!(start.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn unconfirmed_handoff_closes_without_success_or_rejection() {
        use std::io::{Read, Write};
        let reservation = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = reservation.local_addr().unwrap();
        drop(reservation);
        let listener = Listener::bind(addr, Zeroizing::new(TOKEN.into()), "alice".into()).unwrap();
        let mut stream = std::net::TcpStream::connect(addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(4)))
            .unwrap();
        stream
            .write_all(&request(r#"{"Id":"alice","CommandText":"check-sync"}"#, ""))
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        let request = loop {
            if let Some(request) = listener.poll() {
                break request;
            }
            assert!(Instant::now() < deadline);
            thread::sleep(TICK);
        };
        let mut response = Vec::new();
        stream.read_to_end(&mut response).unwrap();
        assert!(response.is_empty());
        assert!(request.expired());
        request.respond(true);
        assert!(listener.poll().is_none());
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
        let (tx, mut rx) = tokio::sync::oneshot::channel();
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
