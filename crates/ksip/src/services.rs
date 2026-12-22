//! Bounded fixed-address service broker for the phase-six lab.
//! The host must authorize the path against the original transaction before submit.
use ksip_config::Services;
use ksip_runtime::{Completion, ErrorCode, HostError, HttpOutcome, HttpResponse, Suspension};
use ksip_transaction::TransactionId;
use std::{
    collections::HashMap,
    io::{self, Read, Write},
    net::{Shutdown, SocketAddr, TcpStream},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, SyncSender, TrySendError},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

const WORKERS: usize = 4;
const QUEUE: usize = 16;
const MAX_PENDING: usize = WORKERS + QUEUE;
const MAX_HEADER: usize = 8192;
const MAX_BODY: usize = 1024;
const POLL: Duration = Duration::from_millis(100);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Key {
    id: TransactionId,
    revision: u64,
    generation: u64,
}
struct Job {
    key: Key,
    suspension: Suspension,
    address: SocketAddr,
    deadline: Instant,
    cancelled: Arc<AtomicBool>,
    revoked: Arc<AtomicBool>,
}
/// A completion is owned by the listener, which must recheck the transaction revision.
pub struct Output {
    pub id: TransactionId,
    pub revision: u64,
    pub generation: u64,
    pub completion: Completion,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubmitError {
    Invalid,
    Busy,
    Revoked,
}

/// Owns four fixed workers and one bounded queue; no network work runs on the caller.
pub struct Broker {
    sender: Option<SyncSender<Job>>,
    outputs: Receiver<Output>,
    pending: Arc<Mutex<HashMap<Key, Arc<AtomicBool>>>>,
    workers: Vec<JoinHandle<()>>,
    services: Services,
    revoked: Arc<AtomicBool>,
}
impl Broker {
    pub fn new(services: Services) -> io::Result<Self> {
        Self::with_revocation(services, Arc::new(AtomicBool::new(false)))
    }
    /// Share an irrevocable host capability flag with all queued and active jobs.
    pub fn with_revocation(services: Services, revoked: Arc<AtomicBool>) -> io::Result<Self> {
        let (sender, receiver) = mpsc::sync_channel::<Job>(QUEUE);
        let (output_tx, outputs) = mpsc::sync_channel::<Output>(MAX_PENDING);
        let receiver = Arc::new(Mutex::new(receiver));
        let pending = Arc::new(Mutex::new(HashMap::new()));
        let mut workers = Vec::with_capacity(WORKERS);
        for number in 0..WORKERS {
            let input = Arc::clone(&receiver);
            let output = output_tx.clone();
            match thread::Builder::new()
                .name(format!("ksip-service-{number}"))
                .spawn(move || {
                    loop {
                        let job = match input.lock() {
                            Ok(rx) => rx.recv(),
                            Err(_) => return,
                        };
                        let Ok(job) = job else {
                            return;
                        };
                        let outcome = execute(&job);
                        let completion = Completion {
                            operation_id: operation_id(
                                job.key.id,
                                job.key.revision,
                                job.key.generation,
                            ),
                            continuation: job.suspension.continuation,
                            outcome,
                        };
                        let result = Output {
                            id: job.key.id,
                            revision: job.key.revision,
                            generation: job.key.generation,
                            completion,
                        };
                        // At most MAX_PENDING outputs exist, so a full channel indicates an invariant failure.
                        if output.try_send(result).is_err() {
                            return;
                        }
                    }
                }) {
                Ok(worker) => workers.push(worker),
                Err(error) => {
                    drop(sender);
                    for worker in workers {
                        let _ = worker.join();
                    }
                    return Err(error);
                }
            }
        }
        Ok(Self {
            sender: Some(sender),
            outputs,
            pending,
            workers,
            services,
            revoked,
        })
    }
    /// Nonblocking submission. The host must separately bind the path to the original user.
    pub fn submit(
        &self,
        id: TransactionId,
        revision: u64,
        generation: u64,
        suspension: Suspension,
    ) -> Result<(), SubmitError> {
        if self.revoked.load(Ordering::Acquire) {
            return Err(SubmitError::Revoked);
        }
        let op = &suspension.operation;
        let user = op
            .path
            .strip_prefix("/route/")
            .ok_or(SubmitError::Invalid)?;
        if op.method != "GET"
            || user.is_empty()
            || user.len() > 16
            || !user.bytes().all(|b| b.is_ascii_digit())
            || !op.headers.is_empty()
            || !op.body.is_empty()
            || op.timeout_ms == 0
            || op.timeout_ms > 2000
            || suspension.continuation.len() > 256
        {
            return Err(SubmitError::Invalid);
        }
        let address = match op.service.as_str() {
            "route-rest" => self.services.rest,
            "route-postgres" => self.services.postgres,
            "route-mariadb" => self.services.mariadb,
            _ => return Err(SubmitError::Invalid),
        };
        if address.port() == 0 {
            return Err(SubmitError::Invalid);
        }
        let key = Key {
            id,
            revision,
            generation,
        };
        let cancelled = Arc::new(AtomicBool::new(false));
        let mut pending = self.pending.try_lock().map_err(|_| SubmitError::Busy)?;
        if self.revoked.load(Ordering::Acquire) {
            return Err(SubmitError::Revoked);
        }
        if pending.len() >= MAX_PENDING || pending.contains_key(&key) {
            return Err(SubmitError::Busy);
        }
        pending.insert(key, Arc::clone(&cancelled));
        let job = Job {
            key,
            address,
            deadline: Instant::now() + Duration::from_millis(u64::from(op.timeout_ms)),
            cancelled,
            revoked: Arc::clone(&self.revoked),
            suspension,
        };
        let result = self.sender.as_ref().ok_or(SubmitError::Busy)?.try_send(job);
        match result {
            Ok(()) => Ok(()),
            Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => {
                pending.remove(&key);
                Err(SubmitError::Busy)
            }
        }
    }
    /// Cancel only the exact operation identity. Queued and in-flight work observe this flag.
    pub fn cancel(&self, id: TransactionId, revision: u64, generation: u64) {
        if let Ok(pending) = self.pending.lock()
            && let Some(flag) = pending.get(&Key {
                id,
                revision,
                generation,
            })
        {
            flag.store(true, Ordering::Release);
        }
    }
    pub fn try_recv(&self) -> Option<Output> {
        let output = self.outputs.try_recv().ok()?;
        if let Ok(mut pending) = self.pending.lock() {
            pending.remove(&Key {
                id: output.id,
                revision: output.revision,
                generation: output.generation,
            });
        }
        Some(output)
    }
}
impl Drop for Broker {
    fn drop(&mut self) {
        if let Ok(pending) = self.pending.lock() {
            for flag in pending.values() {
                flag.store(true, Ordering::Release);
            }
        }
        self.sender.take();
        for worker in self.workers.drain(..) {
            let _ = worker.join();
        }
    }
}
pub fn operation_id(id: TransactionId, revision: u64, generation: u64) -> String {
    format!("op-{generation:x}-{:x}-{revision:x}", id.0)
}
fn failure(code: ErrorCode) -> HttpOutcome {
    HttpOutcome::Failure(HostError {
        code,
        detail: "service operation failed".into(),
    })
}
fn active(job: &Job) -> Result<Duration, ErrorCode> {
    if job.cancelled.load(Ordering::Acquire) || job.revoked.load(Ordering::Acquire) {
        return Err(ErrorCode::Cancelled);
    }
    job.deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or(ErrorCode::Timeout)
}
fn execute(job: &Job) -> HttpOutcome {
    match run(job) {
        Ok(response) => HttpOutcome::Success(response),
        Err(code) => failure(code),
    }
}
fn run(job: &Job) -> Result<HttpResponse, ErrorCode> {
    let remain = active(job)?;
    let mut stream =
        TcpStream::connect_timeout(&job.address, remain.min(Duration::from_millis(500))).map_err(
            |e| {
                if job.cancelled.load(Ordering::Acquire) || job.revoked.load(Ordering::Acquire) {
                    ErrorCode::Cancelled
                } else if e.kind() == io::ErrorKind::TimedOut {
                    ErrorCode::Timeout
                } else {
                    ErrorCode::Unavailable
                }
            },
        )?;
    let request = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nAccept: application/json\r\n\r\n",
        job.suspension.operation.path, job.address
    );
    let mut offset = 0;
    while offset < request.len() {
        let remain = active(job)?;
        stream
            .set_write_timeout(Some(remain.min(POLL)))
            .map_err(|_| ErrorCode::Unavailable)?;
        match stream.write(&request.as_bytes()[offset..]) {
            Ok(0) => return Err(ErrorCode::Unavailable),
            Ok(n) => offset += n,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::TimedOut
                        | io::ErrorKind::WouldBlock
                        | io::ErrorKind::Interrupted
                ) => {}
            Err(_) => return Err(ErrorCode::Unavailable),
        }
    }
    let mut bytes = Vec::new();
    let mut chunk = [0u8; 2048];
    loop {
        let remain = active(job)?;
        stream
            .set_read_timeout(Some(remain.min(POLL)))
            .map_err(|_| ErrorCode::Unavailable)?;
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if bytes.len().saturating_add(n) > MAX_HEADER + MAX_BODY {
                    return Err(ErrorCode::LimitExceeded);
                }
                bytes.extend_from_slice(&chunk[..n]);
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::TimedOut
                        | io::ErrorKind::WouldBlock
                        | io::ErrorKind::Interrupted
                ) => {}
            Err(_) => return Err(ErrorCode::Unavailable),
        }
    }
    let _ = stream.shutdown(Shutdown::Both);
    active(job)?;
    parse_response(&bytes)
}
fn parse_response(bytes: &[u8]) -> Result<HttpResponse, ErrorCode> {
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut response = httparse::Response::new(&mut headers);
    let end = match response.parse(bytes) {
        Ok(httparse::Status::Complete(end)) if end <= MAX_HEADER => end,
        Ok(httparse::Status::Partial) => return Err(ErrorCode::InvalidInput),
        _ => return Err(ErrorCode::InvalidInput),
    };
    if bytes[..end].iter().enumerate().any(|(i, byte)| {
        (*byte == b'\n' && (i == 0 || bytes[i - 1] != b'\r'))
            || (*byte == b'\r' && bytes.get(i + 1) != Some(&b'\n'))
    }) {
        return Err(ErrorCode::InvalidInput);
    }
    if response.version != Some(1) || response.code != Some(200) {
        return Err(ErrorCode::Unavailable);
    }
    let mut length = None;
    for h in response.headers.iter() {
        if h.value
            .iter()
            .any(|b| (*b < 32 && *b != b'\t') || *b == 127)
        {
            return Err(ErrorCode::InvalidInput);
        }
        if h.name.eq_ignore_ascii_case("transfer-encoding")
            || h.name.eq_ignore_ascii_case("content-encoding")
        {
            return Err(ErrorCode::InvalidInput);
        }
        if h.name.eq_ignore_ascii_case("content-length") {
            let value = std::str::from_utf8(h.value)
                .map_err(|_| ErrorCode::InvalidInput)?
                .trim_matches([' ', '\t']);
            if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) || length.is_some() {
                return Err(ErrorCode::InvalidInput);
            }
            length = Some(
                value
                    .parse::<usize>()
                    .map_err(|_| ErrorCode::InvalidInput)?,
            );
        }
    }
    let length = length.ok_or(ErrorCode::InvalidInput)?;
    if length > MAX_BODY {
        return Err(ErrorCode::LimitExceeded);
    }
    if bytes.len().saturating_sub(end) != length {
        return Err(ErrorCode::InvalidInput);
    }
    Ok(HttpResponse {
        status: 200,
        body: bytes[end..].to_vec(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ksip_runtime::{HttpOperation, HttpOutcome};
    use std::{net::TcpListener, sync::mpsc, thread, time::Instant};
    fn operation(service: &str, path: &str) -> Suspension {
        Suspension {
            operation: HttpOperation {
                service: service.into(),
                method: "GET".into(),
                path: path.into(),
                headers: vec![],
                body: vec![],
                timeout_ms: 1000,
            },
            continuation: vec![1, 2, 3],
        }
    }
    fn services(address: SocketAddr) -> Services {
        Services {
            rest: address,
            postgres: address,
            mariadb: address,
        }
    }
    fn receive(broker: &Broker) -> Output {
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            if let Some(output) = broker.try_recv() {
                return output;
            }
            assert!(Instant::now() < deadline, "broker completion timed out");
            thread::sleep(Duration::from_millis(5));
        }
    }
    #[test]
    fn http_parser_accepts_exact_bounded_body_and_rejects_ambiguous_framing() {
        let ok = parse_response(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{} ");
        assert!(ok.is_err());
        assert_eq!(
            parse_response(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
                .unwrap()
                .body,
            b"{}"
        );
        for raw in [
            &b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}"[..],
            &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 2\r\n\r\n{}"[..],
            &b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 2\r\n\r\n{}"[..],
            &b"HTTP/1.1 200 OK\r\n\r\n{}"[..],
            &b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n{}"[..],
            &b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\n{}"[..],
            &b"HTTP/1.1 302 Redirect\r\nContent-Length: 0\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\r\nContent-Length: 1025\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\nContent-Length: 2\n\n{}"[..],
        ] {
            assert!(parse_response(raw).is_err(), "accepted malformed response");
        }
    }
    #[test]
    fn fixed_service_get_round_trip_and_operation_id_bound() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut bytes = Vec::new();
            let mut chunk = [0u8; 128];
            while !bytes.ends_with(b"\r\n\r\n") {
                let n = stream.read(&mut chunk).unwrap();
                assert!(n > 0 && bytes.len() + n <= 512);
                bytes.extend_from_slice(&chunk[..n]);
            }
            let request = std::str::from_utf8(&bytes).unwrap();
            assert!(request.starts_with("GET /route/123 HTTP/1.1\r\n"));
            assert!(request.contains("Connection: close\r\n"));
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
                .unwrap();
        });
        let broker = Broker::new(services(address)).unwrap();
        broker
            .submit(
                TransactionId(1),
                2,
                3,
                operation("route-rest", "/route/123"),
            )
            .unwrap();
        let output = receive(&broker);
        assert_eq!(
            (output.id, output.revision, output.generation),
            (TransactionId(1), 2, 3)
        );
        assert_eq!(
            output.completion.operation_id,
            operation_id(TransactionId(1), 2, 3)
        );
        assert_eq!(output.completion.continuation, vec![1, 2, 3]);
        assert!(
            matches!(output.completion.outcome,HttpOutcome::Success(ref result) if result.status==200 && result.body==b"{}")
        );
        assert!(operation_id(TransactionId(u64::MAX), u64::MAX, u64::MAX).len() <= 64);
        server.join().unwrap();
    }
    #[test]
    fn unapproved_operation_is_rejected_before_queueing() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let broker = Broker::new(services(listener.local_addr().unwrap())).unwrap();
        for (service, path) in [
            ("other", "/route/1"),
            ("route-rest", "/route/"),
            ("route-rest", "/route/1?x=2"),
            ("route-rest", "/route/12345678901234567"),
            ("route-rest", "/route/١"),
        ] {
            assert_eq!(
                broker.submit(TransactionId(1), 1, 1, operation(service, path)),
                Err(SubmitError::Invalid)
            );
        }
        let mut bad = operation("route-rest", "/route/1");
        bad.operation.body.push(1);
        assert_eq!(
            broker.submit(TransactionId(1), 1, 1, bad),
            Err(SubmitError::Invalid)
        );
        listener.set_nonblocking(true).unwrap();
        assert!(matches!(listener.accept(),Err(e) if e.kind()==io::ErrorKind::WouldBlock));
    }
    #[test]
    fn cancellation_interrupts_a_waiting_response() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let (started_tx, started_rx) = mpsc::channel();
        let server = thread::spawn(move || {
            let (_stream, _) = listener.accept().unwrap();
            started_tx.send(()).unwrap();
            thread::sleep(Duration::from_millis(600));
        });
        let broker = Broker::new(services(address)).unwrap();
        broker
            .submit(TransactionId(5), 7, 9, operation("route-rest", "/route/1"))
            .unwrap();
        started_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        let started = Instant::now();
        broker.cancel(TransactionId(5), 7, 9);
        let out = receive(&broker);
        assert!(
            matches!(out.completion.outcome,HttpOutcome::Failure(ref e) if matches!(e.code,ErrorCode::Cancelled))
        );
        assert!(started.elapsed() < Duration::from_millis(500));
        server.join().unwrap();
    }
    #[test]
    fn revoked_flag_blocks_new_and_interrupts_inflight_work() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let (started_tx, started_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let server = thread::spawn(move || {
            let (_stream, _) = listener.accept().unwrap();
            started_tx.send(()).unwrap();
            release_rx.recv_timeout(Duration::from_secs(2)).unwrap();
            listener.set_nonblocking(true).unwrap();
            assert!(matches!(listener.accept(), Err(e) if e.kind() == io::ErrorKind::WouldBlock));
        });
        let revoked = Arc::new(AtomicBool::new(false));
        let broker = Broker::with_revocation(services(address), Arc::clone(&revoked)).unwrap();
        broker
            .submit(TransactionId(20), 1, 1, operation("route-rest", "/route/1"))
            .unwrap();
        started_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        revoked.store(true, Ordering::Release);
        assert_eq!(
            broker.submit(TransactionId(21), 1, 1, operation("route-rest", "/route/1")),
            Err(SubmitError::Revoked)
        );
        assert!(
            matches!(receive(&broker).completion.outcome, HttpOutcome::Failure(ref error) if matches!(error.code, ErrorCode::Cancelled))
        );
        release_tx.send(()).unwrap();
        server.join().unwrap();
    }
    #[test]
    fn delayed_and_extra_bytes_never_become_success() {
        for response in [
            &b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}x"[..],
            &b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{"[..],
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let address = listener.local_addr().unwrap();
            let owned = response.to_vec();
            let server = thread::spawn(move || {
                let (mut s, _) = listener.accept().unwrap();
                s.write_all(&owned).unwrap();
            });
            let broker = Broker::new(services(address)).unwrap();
            broker
                .submit(
                    TransactionId(7),
                    1,
                    1,
                    operation("route-postgres", "/route/2"),
                )
                .unwrap();
            assert!(matches!(
                receive(&broker).completion.outcome,
                HttpOutcome::Failure(_)
            ));
            server.join().unwrap();
        }
    }
    #[test]
    fn delayed_extra_byte_is_rejected_even_after_complete_body() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
                .unwrap();
            thread::sleep(Duration::from_millis(50));
            stream.write_all(b"x").unwrap();
        });
        let broker = Broker::new(services(address)).unwrap();
        broker
            .submit(
                TransactionId(10),
                1,
                1,
                operation("route-mariadb", "/route/3"),
            )
            .unwrap();
        assert!(matches!(
            receive(&broker).completion.outcome,
            HttpOutcome::Failure(_)
        ));
        server.join().unwrap();
    }
    #[test]
    fn four_active_and_sixteen_queued_jobs_bound_capacity() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let released = Arc::new(AtomicBool::new(false));
        let release = Arc::clone(&released);
        let (connected_tx, connected_rx) = mpsc::channel();
        let server = thread::spawn(move || {
            let mut threads = Vec::new();
            for _ in 0..WORKERS {
                let (stream, _) = listener.accept().unwrap();
                let done = Arc::clone(&release);
                let tx = connected_tx.clone();
                threads.push(thread::spawn(move || {
                    let _stream = stream;
                    tx.send(()).unwrap();
                    while !done.load(Ordering::Acquire) {
                        thread::sleep(Duration::from_millis(5));
                    }
                }));
            }
            for thread in threads {
                thread.join().unwrap();
            }
        });
        let broker = Broker::new(services(address)).unwrap();
        for n in 0..WORKERS {
            broker
                .submit(
                    TransactionId(n as u64),
                    1,
                    1,
                    operation("route-rest", "/route/1"),
                )
                .unwrap();
        }
        for _ in 0..WORKERS {
            connected_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        }
        for n in WORKERS..MAX_PENDING {
            broker
                .submit(
                    TransactionId(n as u64),
                    1,
                    1,
                    operation("route-rest", "/route/1"),
                )
                .unwrap();
        }
        assert_eq!(
            broker.submit(
                TransactionId(MAX_PENDING as u64),
                1,
                1,
                operation("route-rest", "/route/1")
            ),
            Err(SubmitError::Busy)
        );
        for n in 0..MAX_PENDING {
            broker.cancel(TransactionId(n as u64), 1, 1);
        }
        drop(broker);
        released.store(true, Ordering::Release);
        server.join().unwrap();
    }
    #[test]
    fn service_names_select_only_their_configured_endpoints() {
        let mut addresses = Vec::new();
        let mut servers = Vec::new();
        for body in *b"ABC" {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            addresses.push(listener.local_addr().unwrap());
            servers.push(thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                let mut request = [0u8; 512];
                let _ = stream.read(&mut request).unwrap();
                stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n")
                    .unwrap();
                stream.write_all(&[body]).unwrap();
            }));
        }
        let broker = Broker::new(Services {
            rest: addresses[0],
            postgres: addresses[1],
            mariadb: addresses[2],
        })
        .unwrap();
        for (n, name) in ["route-rest", "route-postgres", "route-mariadb"]
            .iter()
            .enumerate()
        {
            broker
                .submit(TransactionId(n as u64), 1, 1, operation(name, "/route/42"))
                .unwrap();
        }
        let mut received = Vec::new();
        for _ in 0..3 {
            let out = receive(&broker);
            let HttpOutcome::Success(response) = out.completion.outcome else {
                panic!("expected success")
            };
            received.push((out.id.0, response.body[0]));
        }
        received.sort_unstable();
        assert_eq!(received, vec![(0, b'A'), (1, b'B'), (2, b'C')]);
        for server in servers {
            server.join().unwrap();
        }
    }
    #[test]
    fn timeout_is_bounded_and_does_not_retry() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (_stream, _) = listener.accept().unwrap();
            thread::sleep(Duration::from_millis(250));
            listener.set_nonblocking(true).unwrap();
            assert!(matches!(listener.accept(),Err(e) if e.kind()==io::ErrorKind::WouldBlock));
        });
        let broker = Broker::new(services(address)).unwrap();
        let mut job = operation("route-rest", "/route/1");
        job.operation.timeout_ms = 50;
        broker.submit(TransactionId(11), 1, 1, job).unwrap();
        assert!(
            matches!(receive(&broker).completion.outcome,HttpOutcome::Failure(ref e) if matches!(e.code,ErrorCode::Timeout))
        );
        server.join().unwrap();
    }
}
