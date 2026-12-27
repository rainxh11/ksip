//! Bounded stateless request dispatch to a configured component.
use ksip_observe::ObserveUdp;
use ksip_runtime::{Decision, Header, Initialization, Metadata, Request, Runtime, Transport};
use ksip_sip::{Message, ParseLimits, StartLine};
use std::{
    net::{SocketAddr, UdpSocket},
    sync::atomic::{AtomicU64, Ordering},
    sync::{
        Arc, Mutex,
        mpsc::{self, SyncSender, TrySendError},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

pub struct Job {
    message: Message,
    peer: SocketAddr,
    queued_at: Instant,
    pending: Option<Pending>,
}

pub enum Ingress {
    /// Not the configured application URI; let native health handle it.
    Native(Message),
    /// Validated local response, sent only to datagram source.
    Reply(Vec<u8>),
    /// Silently discard invalid packets and ACK.
    Drop,
    Route(Job),
}

/// Validate local response headers and protocol invariants before guest invocation.
pub fn classify(data: &[u8], limits: &ParseLimits, route_uri: &str, peer: SocketAddr) -> Ingress {
    let Ok(message) = Message::parse_datagram(data, limits) else {
        return Ingress::Drop;
    };
    classify_message(message, route_uri, peer)
}
/// Classify a previously parsed message without reparsing it.
pub fn classify_message(message: Message, route_uri: &str, peer: SocketAddr) -> Ingress {
    classify_with_health(message, route_uri, peer, None)
}

/// A health alias can reach only the stateless response worker. It cannot relay.
pub fn classify_with_health(
    message: Message,
    route_uri: &str,
    peer: SocketAddr,
    health: Option<(SocketAddr, &str)>,
) -> Ingress {
    let StartLine::Request { method, uri } = message.start_line() else {
        return Ingress::Drop;
    };
    if method == "ACK" {
        return Ingress::Drop;
    }
    if uri != route_uri
        && !(method == "OPTIONS"
            && health.is_some_and(|(source, domain)| {
                source == peer
                    && uri.strip_prefix("sip:health@") == Some(domain)
                    && message
                        .transaction_fields()
                        .is_ok_and(|f| f.to_tag.is_none())
            }))
    {
        return Ingress::Native(message);
    }
    let Ok(hops) = message.max_forwards() else {
        return Ingress::Drop;
    };
    // Build the fallback now to validate all required singleton and Via fields.
    let Ok(fallback) = message.local_response(500, "Server Internal Error") else {
        return Ingress::Drop;
    };
    if hops == Some(0) {
        return message
            .local_response(483, "Too Many Hops")
            .map_or(Ingress::Drop, Ingress::Reply);
    }
    let _ = fallback;
    if method == "CANCEL" {
        return message
            .local_response(481, "Call/Transaction Does Not Exist")
            .map_or(Ingress::Drop, Ingress::Reply);
    }
    Ingress::Route(Job {
        message,
        peer,
        queued_at: Instant::now(),
        pending: None,
    })
}

#[derive(Default)]
pub struct Stats {
    pub received: AtomicU64,
    pub dropped: AtomicU64,
    pub routed: AtomicU64,
    pub overloaded: AtomicU64,
    pub expired: AtomicU64,
    pub completed: AtomicU64,
    pub send_errors: AtomicU64,
    pending: AtomicU64,
}
struct Pending(Arc<Stats>);
impl Pending {
    fn new(stats: Arc<Stats>) -> Self {
        stats.pending.fetch_add(1, Ordering::AcqRel);
        Self(stats)
    }
}
impl Drop for Pending {
    fn drop(&mut self) {
        self.0.pending.fetch_sub(1, Ordering::AcqRel);
    }
}
fn send(socket: &UdpSocket, peer: SocketAddr, response: Option<Vec<u8>>, stats: &Stats) {
    if let Some(response) = response
        && socket.sip_send_to(&response, peer).is_err()
    {
        stats.send_errors.fetch_add(1, Ordering::Relaxed);
    }
}
pub struct WorkerPool {
    pub stats: Arc<Stats>,
    sender: Option<SyncSender<Job>>,
    workers: Vec<JoinHandle<()>>,
}
impl WorkerPool {
    pub fn new(
        runtime: Arc<Runtime>,
        initialization: Arc<Initialization>,
        socket: &UdpSocket,
        workers: usize,
        capacity: usize,
        allow_edits: bool,
    ) -> std::io::Result<Self> {
        let stats = Arc::new(Stats::default());
        let (sender, receiver) = mpsc::sync_channel::<Job>(capacity);
        let receiver = Arc::new(Mutex::new(receiver));

        let mut handles = Vec::with_capacity(workers);
        for _ in 0..workers {
            let receiver = Arc::clone(&receiver);
            let runtime = Arc::clone(&runtime);
            let initialization = Arc::clone(&initialization);
            let socket = socket.try_clone()?;
            let stats = Arc::clone(&stats);
            handles.push(thread::spawn(move || {
                loop {
                    let job = match receiver.lock() {
                        Ok(receiver) => receiver.recv(),
                        Err(_) => return,
                    };
                    let Ok(job) = job else {
                        return;
                    };
                    if expired(&job, Duration::from_millis(250)) {
                        stats.expired.fetch_add(1, Ordering::Relaxed);
                        send(&socket, job.peer, fallback(&job.message), &stats);
                        continue;
                    }
                    let response = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        process_job(&runtime, &initialization, &socket, &job, allow_edits)
                    }))
                    .unwrap_or_else(|_| fallback(&job.message));
                    let response = if expired(&job, Duration::from_millis(500)) {
                        stats.expired.fetch_add(1, Ordering::Relaxed);
                        fallback(&job.message)
                    } else {
                        response
                    };
                    stats.completed.fetch_add(1, Ordering::Relaxed);
                    send(&socket, job.peer, response, &stats);
                }
            }));
        }
        Ok(Self {
            sender: Some(sender),
            workers: handles,
            stats,
        })
    }
    /// On overload, return a safe local 500 without executing the guest.
    pub fn submit(&self, mut job: Job, socket: &UdpSocket) {
        job.pending = Some(Pending::new(Arc::clone(&self.stats)));
        match self
            .sender
            .as_ref()
            .expect("active worker pool")
            .try_send(job)
        {
            Ok(()) => {
                self.stats.routed.fetch_add(1, Ordering::Relaxed);
            }
            Err(TrySendError::Full(job) | TrySendError::Disconnected(job)) => {
                self.stats.overloaded.fetch_add(1, Ordering::Relaxed);
                send(socket, job.peer, fallback(&job.message), &self.stats);
            }
        }
    }
    pub fn has_pending(&self) -> bool {
        self.stats.pending.load(Ordering::Acquire) != 0
    }
}
impl Drop for WorkerPool {
    fn drop(&mut self) {
        self.sender.take();
        for worker in self.workers.drain(..) {
            let _ = worker.join();
        }
    }
}
fn expired(job: &Job, limit: Duration) -> bool {
    job.queued_at.elapsed() > limit
}
fn fallback(message: &Message) -> Option<Vec<u8>> {
    message.local_response(500, "Server Internal Error").ok()
}
fn process_job(
    runtime: &Runtime,
    initialization: &Initialization,
    socket: &UdpSocket,
    job: &Job,
    allow_edits: bool,
) -> Option<Vec<u8>> {
    let StartLine::Request { method, uri } = job.message.start_line() else {
        return None;
    };
    let request = Request {
        metadata: Metadata {
            method: method.clone(),
            request_uri: uri.clone(),
            source_address: job.peer.to_string(),
            listener: socket.local_addr().ok()?.to_string(),
            protocol: Transport::Udp,
            transaction_id: None,
            revision: 0,
        },
        headers: job
            .message
            .headers()
            .map(|(name, value)| Header {
                name: name.to_owned(),
                value: value.as_bytes().to_vec(),
            })
            .collect(),
        body: job.message.body().to_vec(),
    };
    let started = std::time::Instant::now();
    let result = if allow_edits {
        runtime.invoke_with_edits(initialization, request)
    } else {
        runtime.invoke(initialization, request)
    };
    ksip_observe::trace::Context::from_message(&job.message).emit(
        if result.is_err() {
            "ksip.wasm.failed"
        } else {
            "ksip.wasm.invoke"
        },
        ksip_observe::trace::Facts {
            generation: initialization.generation,
            elapsed: started.elapsed(),
            ..Default::default()
        },
    );
    let Ok(Ok(decision)) = result else {
        return fallback(&job.message);
    };
    apply_decision(&job.message, decision)
}
fn apply_decision(message: &Message, decision: Decision) -> Option<Vec<u8>> {
    let StartLine::Request { method, .. } = message.start_line() else {
        return None;
    };
    let Decision::Respond(reply) = decision else {
        return fallback(message);
    };
    // Only statuses whose mandatory response fields this host can provide.
    if !matches!(
        reply.status,
        200 | 202 | 403 | 404 | 405 | 480 | 481 | 486 | 487 | 500 | 503 | 603
    ) || ((200..=299).contains(&reply.status)
        && matches!(
            method.as_str(),
            "INVITE"
                | "REGISTER"
                | "SUBSCRIBE"
                | "REFER"
                | "PRACK"
                | "UPDATE"
                | "NOTIFY"
                | "BYE"
                | "CANCEL"
                | "PUBLISH"
                | "INFO"
        ))
    {
        return fallback(message);
    }
    let default_reason = match reply.status {
        200 => "OK",
        202 => "Accepted",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        500 => "Server Internal Error",
        _ => "Response",
    };
    let reason = reply.reason.as_deref().unwrap_or(default_reason);
    if reason.is_empty() || reason.len() > 128 || !reason.bytes().all(|b| (32..=126).contains(&b)) {
        return fallback(message);
    }
    let result = if reply.status == 405 {
        message.local_response_with_allow(reply.status, reason)
    } else {
        message.local_response(reply.status, reason)
    };
    result.ok().or_else(|| fallback(message))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn packet(method: &str, hops: &str) -> Vec<u8> {
        format!("{method} sip:route@sip.lab.invalid SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK-test\r\nFrom: <sip:a@localhost>;tag=1\r\nTo: <sip:b@localhost>\r\nCall-ID: test\r\nCSeq: 1 {method}\r\nMax-Forwards: {hops}\r\nContent-Length: 0\r\n\r\n").into_bytes()
    }
    fn routed(method: &str) -> Job {
        match classify(
            &packet(method, "70"),
            &ParseLimits::default(),
            "sip:route@sip.lab.invalid",
            "127.0.0.1:1".parse().unwrap(),
        ) {
            Ingress::Route(job) => job,
            _ => panic!("expected routed job"),
        }
    }
    #[test]
    fn health_alias_is_opt_in_and_matches_only_initial_options_from_one_socket() {
        let peer = "127.0.0.1:5060".parse().unwrap();
        let check = |method, hops, tag: &str, health| {
            let wire = String::from_utf8(packet(method, hops))
                .unwrap()
                .replace("sip:route@", "sip:health@")
                .replace("<sip:b@localhost>", &format!("<sip:b@localhost>{tag}"));
            let message =
                Message::parse_datagram(wire.as_bytes(), &ParseLimits::default()).unwrap();
            classify_with_health(message, "sip:route@sip.lab.invalid", peer, health)
        };
        let enabled = Some((peer, "sip.lab.invalid"));
        assert!(matches!(
            check("OPTIONS", "70", "", enabled),
            Ingress::Route(_)
        ));
        for scope in [
            None,
            Some((peer, "other.invalid")),
            Some(("127.0.0.1:5061".parse().unwrap(), "sip.lab.invalid")),
        ] {
            assert!(matches!(
                check("OPTIONS", "70", "", scope),
                Ingress::Native(_)
            ));
        }
        assert!(matches!(
            check("OPTIONS", "70", ";tag=bound", enabled),
            Ingress::Native(_)
        ));
        assert!(matches!(
            check("INVITE", "70", "", enabled),
            Ingress::Native(_)
        ));
        assert!(matches!(check("ACK", "70", "", enabled), Ingress::Drop));
        assert!(
            matches!(check("OPTIONS", "0", "", enabled), Ingress::Reply(r) if r.starts_with(b"SIP/2.0 483"))
        );
    }
    #[test]
    fn safety_gates_before_guest() {
        let peer = "127.0.0.1:1".parse().unwrap();
        let limits = ParseLimits::default();
        let uri = "sip:route@sip.lab.invalid";
        assert!(matches!(
            classify(&packet("ACK", "0"), &limits, uri, peer),
            Ingress::Drop
        ));
        let Ingress::Reply(bytes) = classify(&packet("OPTIONS", "0"), &limits, uri, peer) else {
            panic!("expected 483")
        };
        assert!(bytes.starts_with(b"SIP/2.0 483 "));
        let Ingress::Reply(bytes) = classify(&packet("CANCEL", "70"), &limits, uri, peer) else {
            panic!("expected 481")
        };
        assert!(bytes.starts_with(b"SIP/2.0 481 "));
        assert!(matches!(
            classify(&packet("OPTIONS", "bad"), &limits, uri, peer),
            Ingress::Drop
        ));
        let invalid = String::from_utf8(packet("OPTIONS", "70"))
            .unwrap()
            .replace("CSeq: 1 OPTIONS", "CSeq: 1 INVITE");
        assert!(matches!(
            classify(invalid.as_bytes(), &limits, uri, peer),
            Ingress::Drop
        ));
    }
    #[test]
    fn unsupported_action_fails_closed() {
        let job = routed("OPTIONS");
        let result = apply_decision(&job.message, Decision::Drop).unwrap();
        assert!(result.starts_with(b"SIP/2.0 500 "));
    }
    #[test]
    fn full_queue_returns_500_and_counts_overload() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let (sender, _receiver) = mpsc::sync_channel(0);
        let stats = Arc::new(Stats::default());
        let pool = WorkerPool {
            sender: Some(sender),
            workers: vec![],
            stats: Arc::clone(&stats),
        };
        let mut job = routed("OPTIONS");
        job.peer = client.local_addr().unwrap();
        pool.submit(job, &server);
        let mut data = [0; 1024];
        let (len, _) = client.recv_from(&mut data).unwrap();
        assert!(data[..len].starts_with(b"SIP/2.0 500 "));
        assert_eq!(stats.overloaded.load(Ordering::Relaxed), 1);
        assert!(!pool.has_pending());
    }
    #[test]
    fn pending_covers_queued_jobs_disconnect_and_unwind() {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let (sender, receiver) = mpsc::sync_channel(1);
        let stats = Arc::new(Stats::default());
        let pool = WorkerPool {
            sender: Some(sender),
            workers: vec![],
            stats: Arc::clone(&stats),
        };
        pool.submit(routed("OPTIONS"), &socket);
        assert!(pool.has_pending());
        let job = receiver.recv().unwrap();
        assert!(pool.has_pending());
        drop(job);
        assert!(!pool.has_pending());
        drop(receiver);
        pool.submit(routed("OPTIONS"), &socket);
        assert!(!pool.has_pending());
        let result = std::panic::catch_unwind(|| {
            let _guard = Pending::new(Arc::clone(&stats));
            panic!("synthetic worker failure");
        });
        assert!(result.is_err());
        assert!(!pool.has_pending());
    }
    #[test]
    fn unsafe_guest_reply_and_action_are_rejected() {
        use ksip_runtime::{Reply, Target};
        for method in [
            "INVITE",
            "REGISTER",
            "SUBSCRIBE",
            "REFER",
            "PRACK",
            "UPDATE",
            "NOTIFY",
            "BYE",
            "PUBLISH",
            "INFO",
        ] {
            let job = routed(method);
            let result = apply_decision(
                &job.message,
                Decision::Respond(Reply {
                    status: 200,
                    reason: Some("OK".into()),
                }),
            )
            .unwrap();
            assert!(result.starts_with(b"SIP/2.0 500 "));
        }
        let custom = routed("X-CUSTOM");
        assert!(
            apply_decision(
                &custom.message,
                Decision::Respond(Reply {
                    status: 202,
                    reason: None
                })
            )
            .unwrap()
            .starts_with(b"SIP/2.0 202 ")
        );
        let job = routed("OPTIONS");
        for decision in [
            Decision::Respond(Reply {
                status: 302,
                reason: None,
            }),
            Decision::Respond(Reply {
                status: 401,
                reason: None,
            }),
            Decision::Respond(Reply {
                status: 407,
                reason: None,
            }),
            Decision::Respond(Reply {
                status: 180,
                reason: None,
            }),
            Decision::Respond(Reply {
                status: 200,
                reason: Some("OK\r\nX-Injected: yes".into()),
            }),
            Decision::Relay(Target {
                uri: "sip:outside.invalid".into(),
                listener: None,
            }),
            Decision::ContinueNative,
        ] {
            assert!(
                apply_decision(&job.message, decision)
                    .unwrap()
                    .starts_with(b"SIP/2.0 500 ")
            );
        }
        let result = apply_decision(
            &job.message,
            Decision::Respond(Reply {
                status: 405,
                reason: None,
            }),
        )
        .unwrap();
        assert!(result.starts_with(b"SIP/2.0 405 "));
        assert!(
            result
                .windows(b"\r\nAllow: OPTIONS\r\n".len())
                .any(|v| v == b"\r\nAllow: OPTIONS\r\n")
        );
    }
    #[test]
    fn stale_jobs_expire_before_execution_and_before_send() {
        let mut job = routed("OPTIONS");
        job.queued_at = Instant::now()
            .checked_sub(Duration::from_millis(300))
            .unwrap();
        assert!(expired(&job, Duration::from_millis(250)));
        assert!(!expired(&job, Duration::from_millis(500)));
        job.queued_at = Instant::now().checked_sub(Duration::from_secs(1)).unwrap();
        assert!(expired(&job, Duration::from_millis(500)));
    }
}
