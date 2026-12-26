//! Bounded nonblocking submission for post-commit push effects.
//!
//! Accepted effect IDs are retained for this worker's lifetime, including
//! queue expiration and uncertain delivery. A host journal must prevent replay
//! across worker replacement and process restart.
use super::{Authenticator, Operation, PushClient, PushError, valid};
use crate::access::registration::Publication;
use std::{
    collections::{HashMap, HashSet},
    io,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, SyncSender, TrySendError},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

const WORKERS: usize = 1;
const QUEUE: usize = 16;
const MAX_OUTSTANDING: usize = WORKERS + QUEUE;
const MAX_EFFECTS: usize = 4096;

/// Owned data derived from a committed native call effect. No push tokens.
pub enum CallEvent {
    Wake {
        call_id: String,
        callee: String,
        caller: String,
        display: String,
    },
    Cancel {
        call_id: String,
        callee: String,
    },
}
impl CallEvent {
    fn operation(&self) -> Operation<'_> {
        match self {
            Self::Wake {
                call_id,
                callee,
                caller,
                display,
            } => Operation::Wake {
                call_id,
                callee,
                caller,
                display,
            },
            Self::Cancel { call_id, callee } => Operation::Cancel { call_id, callee },
        }
    }
}
enum Payload {
    Registration(Publication),
    Refresh { aor: String, device: String },
    Call(CallEvent),
}
impl Payload {
    fn operation(&self) -> Operation<'_> {
        match self {
            Self::Registration(publication) => publication.operation(),
            Self::Refresh { aor, device } => Operation::Refresh { aor, device },
            Self::Call(event) => event.operation(),
        }
    }
}
struct Job {
    id: String,
    deadline: Instant,
    payload: Payload,
    wake_cancelled: Option<Arc<AtomicBool>>,
}
struct State {
    attempted: HashSet<String>,
    outstanding: usize,
    pending_wakes: HashMap<String, (String, String, Arc<AtomicBool>)>,
    ended: HashSet<(String, String)>,
}
/// Admission errors mean the request was not queued; no network operation ran.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SubmitError {
    Invalid,
    Denied,
    Duplicate,
    Cancelled,
    Full,
    Unavailable,
}
/// Expired means no network attempt was made. A gateway or transport failure may
/// have happened after an effect and is reported through `PushError`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CompletionError {
    Expired,
    Suppressed,
    Push(PushError),
}
/// Contains no request body, device token or service credentials.
pub struct Completion {
    pub effect_id: String,
    pub result: Result<(), CompletionError>,
}

/// A single FIFO worker keeps call and registration effects ordered. Network
/// I/O occurs off the submitting thread. Accepted cancel suppresses matching
/// wake jobs that have not yet started; in-flight requests cannot be recalled.
pub struct Worker<A: Authenticator + 'static> {
    client: Arc<PushClient<A>>,
    sender: Option<SyncSender<Job>>,
    output: Receiver<Completion>,
    state: Arc<Mutex<State>>,
    threads: Vec<JoinHandle<()>>,
}
impl<A: Authenticator + 'static> Worker<A> {
    pub fn new(client: PushClient<A>) -> io::Result<Self> {
        let client = Arc::new(client);
        let (tx, rx) = mpsc::sync_channel::<Job>(QUEUE);
        let rx = Arc::new(Mutex::new(rx));
        let (out_tx, output) = mpsc::sync_channel(MAX_OUTSTANDING);
        let state = Arc::new(Mutex::new(State {
            attempted: HashSet::new(),
            outstanding: 0,
            pending_wakes: HashMap::new(),
            ended: HashSet::new(),
        }));
        let mut threads: Vec<JoinHandle<()>> = Vec::new();
        for index in 0..WORKERS {
            let input = Arc::clone(&rx);
            let client = Arc::clone(&client);
            let output = out_tx.clone();
            let state = Arc::clone(&state);
            let worker = thread::Builder::new()
                .name(format!("ksip-push-{index}"))
                .spawn(move || {
                    loop {
                        let job = match input.lock() {
                            Ok(input) => input.recv(),
                            Err(_) => return,
                        };
                        let Ok(job) = job else { return };
                        // Serialize the cancellation check with submission. Once this
                        // check has passed, the attempt is in flight and cannot be recalled.
                        let suppressed = match state.lock() {
                            Ok(_guard) => job
                                .wake_cancelled
                                .as_ref()
                                .is_some_and(|flag| flag.load(Ordering::Acquire)),
                            Err(_) => true,
                        };
                        let result = if suppressed {
                            Err(CompletionError::Suppressed)
                        } else {
                            match job
                                .deadline
                                .checked_duration_since(Instant::now())
                                .filter(|d| !d.is_zero())
                            {
                                None => Err(CompletionError::Expired),
                                Some(remaining) => client
                                    .send(
                                        &client.tenant,
                                        &job.id,
                                        job.payload.operation(),
                                        remaining,
                                    )
                                    .map_err(CompletionError::Push),
                            }
                        };
                        if output
                            .try_send(Completion {
                                effect_id: job.id,
                                result,
                            })
                            .is_err()
                        {
                            return;
                        }
                    }
                });
            match worker {
                Ok(handle) => threads.push(handle),
                Err(error) => {
                    drop(tx);
                    for handle in threads {
                        let _ = handle.join();
                    }
                    return Err(error);
                }
            }
        }
        Ok(Self {
            client,
            sender: Some(tx),
            output,
            state,
            threads,
        })
    }
    /// The caller authorizes the tenant/AoR and records a stable effect ID before
    /// submitting a publication returned by a committed authenticated REGISTER.
    pub fn submit_registration(
        &self,
        tenant: &str,
        effect_id: &str,
        publication: Publication,
        timeout: Duration,
    ) -> Result<(), SubmitError> {
        self.submit(
            tenant,
            effect_id,
            Payload::Registration(publication),
            timeout,
        )
    }
    /// Refresh an existing device after a committed authenticated registration.
    pub fn submit_refresh(
        &self,
        tenant: &str,
        effect_id: &str,
        aor: String,
        device: String,
        timeout: Duration,
    ) -> Result<(), SubmitError> {
        self.submit(tenant, effect_id, Payload::Refresh { aor, device }, timeout)
    }
    /// Submit a call event only after its native transaction effect is committed.
    pub fn submit_call(
        &self,
        tenant: &str,
        effect_id: &str,
        event: CallEvent,
        timeout: Duration,
    ) -> Result<(), SubmitError> {
        self.submit(tenant, effect_id, Payload::Call(event), timeout)
    }
    fn submit(
        &self,
        tenant: &str,
        id: &str,
        payload: Payload,
        timeout: Duration,
    ) -> Result<(), SubmitError> {
        if tenant != self.client.tenant {
            return Err(SubmitError::Denied);
        }
        if !valid(id, 128)
            || !id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
            || timeout.is_zero()
            || timeout > Duration::from_secs(5)
            || self.client.encode(payload.operation()).is_err()
        {
            return Err(SubmitError::Invalid);
        }
        let mut state = self.state.try_lock().map_err(|_| SubmitError::Full)?;
        if state.attempted.contains(id) {
            return Err(SubmitError::Duplicate);
        }
        if state.attempted.len() >= MAX_EFFECTS || state.outstanding >= MAX_OUTSTANDING {
            return Err(SubmitError::Full);
        }
        state.attempted.insert(id.to_owned());
        state.outstanding += 1;
        let wake_key = match &payload {
            Payload::Call(CallEvent::Wake {
                call_id, callee, ..
            }) => Some((call_id.clone(), callee.clone())),
            _ => None,
        };
        let cancel_key = match &payload {
            Payload::Call(CallEvent::Cancel { call_id, callee }) => {
                Some((call_id.clone(), callee.clone()))
            }
            _ => None,
        };
        if wake_key
            .as_ref()
            .is_some_and(|key| state.ended.contains(key))
        {
            state.outstanding -= 1;
            state.attempted.remove(id);
            return Err(SubmitError::Cancelled);
        }
        let wake_cancelled = wake_key.as_ref().map(|_| Arc::new(AtomicBool::new(false)));
        let job = Job {
            id: id.to_owned(),
            deadline: Instant::now() + timeout,
            payload,
            wake_cancelled: wake_cancelled.clone(),
        };
        match self
            .sender
            .as_ref()
            .ok_or(SubmitError::Unavailable)?
            .try_send(job)
        {
            Ok(()) => {
                if let (Some((call_id, callee)), Some(flag)) = (wake_key, wake_cancelled) {
                    state
                        .pending_wakes
                        .insert(id.to_owned(), (call_id, callee, flag));
                }
                if let Some((call_id, callee)) = cancel_key {
                    state.ended.insert((call_id.clone(), callee.clone()));
                    for (pending_call, pending_callee, flag) in state.pending_wakes.values() {
                        if *pending_call == call_id && *pending_callee == callee {
                            flag.store(true, Ordering::Release);
                        }
                    }
                }
                Ok(())
            }
            Err(error) => {
                state.outstanding -= 1;
                state.attempted.remove(id);
                Err(match error {
                    TrySendError::Full(_) => SubmitError::Full,
                    TrySendError::Disconnected(_) => SubmitError::Unavailable,
                })
            }
        }
    }
    /// Poll completions to release bounded queue capacity. Effect IDs remain
    /// claimed even after the result is collected.
    pub fn try_recv(&self) -> Option<Completion> {
        let result = self.output.try_recv().ok()?;
        if let Ok(mut state) = self.state.lock() {
            state.outstanding = state.outstanding.saturating_sub(1);
            state.pending_wakes.remove(&result.effect_id);
        }
        Some(result)
    }
}
impl<A: Authenticator + 'static> Drop for Worker<A> {
    fn drop(&mut self) {
        self.sender.take();
        for thread in self.threads.drain(..) {
            let _ = thread.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{access::registration::PushBinding, push::GatewayAuth};
    use std::{
        io::{Read, Write},
        net::{SocketAddr, TcpListener},
        thread,
    };

    const SECRET: &[u8] = b"01234567890123456789012345678901";
    fn client(addr: SocketAddr) -> PushClient<GatewayAuth> {
        PushClient::new(addr, "example.test", GatewayAuth::new(SECRET).unwrap()).unwrap()
    }
    fn publication(active: bool) -> Publication {
        Publication {
            aor: "sip:b@example.test".into(),
            active,
            binding: PushBinding {
                device: "device".into(),
                provider: "fcm".into(),
                token: "synthetic-token".into(),
                parameter: "parameter".into(),
                session_expiry: None,
            },
        }
    }
    fn wake() -> CallEvent {
        CallEvent::Wake {
            call_id: "synthetic-call".into(),
            callee: "sip:b@example.test".into(),
            caller: "sip:a@example.test".into(),
            display: "Test".into(),
        }
    }
    fn receive<A: Authenticator>(w: &Worker<A>) -> Completion {
        let until = Instant::now() + Duration::from_secs(3);
        loop {
            if let Some(c) = w.try_recv() {
                return c;
            }
            assert!(Instant::now() < until);
            thread::sleep(Duration::from_millis(5));
        }
    }
    fn request(mut s: &std::net::TcpStream) -> (String, serde_json::Value) {
        s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut buf = Vec::new();
        let mut chunk = [0; 512];
        let end = loop {
            let n = s.read(&mut chunk).unwrap();
            assert!(n > 0);
            buf.extend_from_slice(&chunk[..n]);
            if let Some(end) = buf.windows(4).position(|v| v == b"\r\n\r\n") {
                let h = std::str::from_utf8(&buf[..end]).unwrap();
                let len: usize = h
                    .lines()
                    .find_map(|line| line.strip_prefix("Content-Length: "))
                    .unwrap()
                    .parse()
                    .unwrap();
                if buf.len() >= end + 4 + len {
                    break end;
                }
            }
        };
        let head = std::str::from_utf8(&buf[..end]).unwrap();
        let field = |name: &str| {
            head.lines()
                .find_map(|line| line.strip_prefix(name))
                .unwrap()
        };
        let line = head.lines().next().unwrap();
        let mut parts = line.split_whitespace();
        let method = parts.next().unwrap();
        let path = parts.next().unwrap();
        let signed = format!(
            "{}\n{}\n{method}\n{path}\n{}",
            field("X-Saylo-Timestamp: "),
            field("X-Saylo-Nonce: "),
            std::str::from_utf8(&buf[end + 4..]).unwrap()
        );
        let tag = ring::hmac::sign(
            &ring::hmac::Key::new(ring::hmac::HMAC_SHA256, SECRET),
            signed.as_bytes(),
        );
        let expected: String = tag.as_ref().iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(field("X-Saylo-Signature: "), expected);
        (
            line.to_owned(),
            serde_json::from_slice(&buf[end + 4..]).unwrap(),
        )
    }
    #[test]
    fn committed_publication_and_call_use_signed_gateway_contract() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            for kind in ["binding", "wake", "cancel", "remove", "refresh"] {
                let (mut socket, _) = listener.accept().unwrap();
                let (line, body) = request(&socket);
                assert_eq!(body["tenant"], "example.test");
                match kind {
                    "binding" => {
                        assert!(line.starts_with("PUT /internal/v1/push-bindings "));
                        assert_eq!(body["push_resource_id"], "synthetic-token");
                    }
                    "wake" => {
                        assert!(line.starts_with("POST /internal/v1/call-events "));
                        assert_eq!(body["event_type"], "invite");
                    }
                    "cancel" => assert_eq!(body["event_type"], "cancel"),
                    "refresh" => {
                        assert!(line.starts_with("POST /internal/v1/push-bindings/refresh "));
                        assert_eq!(body["device_id"], "device");
                    }
                    _ => {
                        assert!(line.starts_with("POST /internal/v1/push-bindings/remove "));
                        assert_eq!(body["device_id"], "device");
                    }
                }
                if matches!(kind, "binding" | "remove" | "refresh") {
                    socket
                        .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                        .unwrap();
                } else {
                    socket.write_all(b"HTTP/1.1 202 Accepted\r\nContent-Length: 34\r\n\r\n{\"accepted\":true,\"target_count\":1}").unwrap();
                }
            }
        });
        let worker = Worker::new(client(address)).unwrap();
        worker
            .submit_registration(
                "example.test",
                "binding-1",
                publication(true),
                Duration::from_secs(2),
            )
            .unwrap();
        assert_eq!(receive(&worker).result, Ok(()));
        worker
            .submit_call("example.test", "wake-1", wake(), Duration::from_secs(2))
            .unwrap();
        assert_eq!(receive(&worker).result, Ok(()));
        worker
            .submit_call(
                "example.test",
                "cancel-1",
                CallEvent::Cancel {
                    call_id: "synthetic-call".into(),
                    callee: "sip:b@example.test".into(),
                },
                Duration::from_secs(2),
            )
            .unwrap();
        assert_eq!(receive(&worker).result, Ok(()));
        worker
            .submit_registration(
                "example.test",
                "remove-1",
                publication(false),
                Duration::from_secs(2),
            )
            .unwrap();
        assert_eq!(receive(&worker).result, Ok(()));
        worker
            .submit_refresh(
                "example.test",
                "refresh-1",
                "sip:b@example.test".into(),
                "device".into(),
                Duration::from_secs(2),
            )
            .unwrap();
        assert_eq!(receive(&worker).result, Ok(()));
        assert_eq!(
            worker.submit_call("example.test", "wake-1", wake(), Duration::from_secs(1)),
            Err(SubmitError::Duplicate)
        );
        server.join().unwrap();
    }
    #[test]
    fn failed_send_is_not_replayed_and_wrong_tenant_never_queued() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (_socket, _) = listener.accept().unwrap();
            thread::sleep(Duration::from_millis(150));
        });
        let worker = Worker::new(client(address)).unwrap();
        assert_eq!(
            worker.submit_call("wrong", "id", wake(), Duration::from_secs(1)),
            Err(SubmitError::Denied)
        );
        worker
            .submit_call("example.test", "id", wake(), Duration::from_millis(30))
            .unwrap();
        assert_eq!(
            receive(&worker).result,
            Err(CompletionError::Push(PushError::UnknownOutcome))
        );
        assert_eq!(
            worker.submit_call("example.test", "id", wake(), Duration::from_secs(1)),
            Err(SubmitError::Duplicate)
        );
        server.join().unwrap();
    }
    #[test]
    fn overload_is_bounded_and_rejected_id_can_be_submitted_later() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let (started_tx, started_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let server = thread::spawn(move || {
            let mut sockets = Vec::new();
            for _ in 0..WORKERS {
                let (socket, _) = listener.accept().unwrap();
                sockets.push(socket);
                started_tx.send(()).unwrap();
            }
            release_rx.recv_timeout(Duration::from_secs(3)).unwrap();
        });
        let worker = Worker::new(client(address)).unwrap();
        for i in 0..WORKERS {
            worker
                .submit_call(
                    "example.test",
                    &format!("id-{i}"),
                    wake(),
                    Duration::from_millis(400),
                )
                .unwrap();
        }
        for _ in 0..WORKERS {
            started_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        }
        for i in WORKERS..MAX_OUTSTANDING {
            worker
                .submit_call(
                    "example.test",
                    &format!("id-{i}"),
                    wake(),
                    Duration::from_millis(100),
                )
                .unwrap();
        }
        assert_eq!(
            worker.submit_call("example.test", "overflow", wake(), Duration::from_secs(1)),
            Err(SubmitError::Full)
        );
        thread::sleep(Duration::from_millis(150));
        release_tx.send(()).unwrap();
        let mut expired = 0;
        for _ in 0..MAX_OUTSTANDING {
            if receive(&worker).result == Err(CompletionError::Expired) {
                expired += 1;
            }
        }
        assert_eq!(expired, QUEUE);
        // A queue-full rejection was never claimed and can be admitted later.
        server.join().unwrap();
        worker
            .submit_call("example.test", "overflow", wake(), Duration::from_secs(1))
            .unwrap();
        assert_eq!(
            receive(&worker).result,
            Err(CompletionError::Push(PushError::UnknownOutcome))
        );
        assert_eq!(
            worker.submit_call("example.test", "overflow", wake(), Duration::from_secs(1)),
            Err(SubmitError::Duplicate)
        );
    }
    #[test]
    fn cancel_suppresses_queued_wake_and_rejects_late_wake() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let worker = Worker::new(client(listener.local_addr().unwrap())).unwrap();
        let (started_tx, started_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let server = thread::spawn(move || {
            let (mut first, _) = listener.accept().unwrap();
            let _ = request(&first);
            started_tx.send(()).unwrap();
            release_rx.recv_timeout(Duration::from_secs(2)).unwrap();
            first
                .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                .unwrap();
            drop(first);
            let (mut cancel, _) = listener.accept().unwrap();
            let (_, body) = request(&cancel);
            assert_eq!(body["event_type"], "cancel");
            cancel.write_all(b"HTTP/1.1 202 Accepted\r\nContent-Length: 34\r\n\r\n{\"accepted\":true,\"target_count\":1}").unwrap();
        });
        worker
            .submit_registration(
                "example.test",
                "block",
                publication(true),
                Duration::from_secs(2),
            )
            .unwrap();
        started_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        worker
            .submit_call("example.test", "wake", wake(), Duration::from_secs(2))
            .unwrap();
        worker
            .submit_call(
                "example.test",
                "cancel",
                CallEvent::Cancel {
                    call_id: "synthetic-call".into(),
                    callee: "sip:b@example.test".into(),
                },
                Duration::from_secs(2),
            )
            .unwrap();
        assert_eq!(
            worker.submit_call("example.test", "late", wake(), Duration::from_secs(1)),
            Err(SubmitError::Cancelled)
        );
        release_tx.send(()).unwrap();
        assert_eq!(receive(&worker).result, Ok(()));
        assert_eq!(receive(&worker).result, Err(CompletionError::Suppressed));
        assert_eq!(receive(&worker).result, Ok(()));
        server.join().unwrap();
    }
}
