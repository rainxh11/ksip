//! Bounded asynchronous policy evaluation for native proxy transactions.
use ksip_runtime::{Decision, Header, Initialization, Metadata, Request, Runtime, Transport};
use ksip_sip::{Message, StartLine};
use ksip_transaction::{RouteDecision, TransactionId};
use std::{
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
        mpsc::{self, Receiver, SyncSender, TrySendError},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

pub struct Job {
    pub id: TransactionId,
    pub revision: u64,
    pub message: Message,
    pub peer: SocketAddr,
    pub queued_at: Instant,
}
pub struct Completion {
    pub id: TransactionId,
    pub revision: u64,
    pub decision: RouteDecision,
}
#[derive(Default)]
pub struct Stats {
    pub queue_full: AtomicU64,
    pub late: AtomicU64,
    pub lost_completions: AtomicU64,
}
pub struct WorkerConfig {
    pub listener: SocketAddr,
    pub trusted: SocketAddr,
    pub domain: String,
    pub target_domain: String,
    pub workers: usize,
    pub capacity: usize,
}
pub struct Workers {
    pub stats: Arc<Stats>,
    tx: Option<SyncSender<Job>>,
    rx: Receiver<Completion>,
    threads: Vec<JoinHandle<()>>,
}
impl Workers {
    pub fn new(runtime: Arc<Runtime>, init: Arc<Initialization>, config: WorkerConfig) -> Self {
        let WorkerConfig {
            listener,
            trusted,
            domain,
            target_domain,
            workers,
            capacity,
        } = config;
        let stats = Arc::new(Stats::default());
        let (tx, jobs) = mpsc::sync_channel::<Job>(capacity);
        let jobs = Arc::new(Mutex::new(jobs));
        let (results, rx) = mpsc::sync_channel::<Completion>(capacity + workers);
        let mut threads = Vec::with_capacity(workers);
        for _ in 0..workers {
            let jobs = Arc::clone(&jobs);
            let runtime = Arc::clone(&runtime);
            let init = Arc::clone(&init);
            let results = results.clone();
            let stats = Arc::clone(&stats);
            let domain = domain.clone();
            let target_domain = target_domain.clone();
            threads.push(thread::spawn(move || {
                loop {
                    let job = match jobs.lock() {
                        Ok(jobs) => jobs.recv(),
                        Err(_) => return,
                    };
                    let Ok(job) = job else {
                        return;
                    };
                    let decision = if job.queued_at.elapsed() > Duration::from_millis(250) {
                        stats.late.fetch_add(1, Ordering::Relaxed);
                        RouteDecision::Failed
                    } else {
                        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            evaluate(
                                &runtime,
                                &init,
                                listener,
                                trusted,
                                &domain,
                                &target_domain,
                                &job,
                            )
                        }))
                        .unwrap_or(RouteDecision::Failed)
                    };
                    let decision = if job.queued_at.elapsed() > Duration::from_millis(500) {
                        stats.late.fetch_add(1, Ordering::Relaxed);
                        RouteDecision::Failed
                    } else {
                        decision
                    };
                    // Never block worker or transport if completions are saturated; native timer will expire the transaction.
                    if results
                        .try_send(Completion {
                            id: job.id,
                            revision: job.revision,
                            decision,
                        })
                        .is_err()
                    {
                        stats.lost_completions.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }));
        }
        Self {
            tx: Some(tx),
            rx,
            threads,
            stats,
        }
    }
    pub fn submit(&self, job: Job) -> Result<(), (TransactionId, u64)> {
        match self
            .tx
            .as_ref()
            .expect("active proxy workers")
            .try_send(job)
        {
            Ok(()) => Ok(()),
            Err(TrySendError::Full(job) | TrySendError::Disconnected(job)) => {
                self.stats.queue_full.fetch_add(1, Ordering::Relaxed);
                Err((job.id, job.revision))
            }
        }
    }
    pub fn try_recv(&self) -> Option<Completion> {
        self.rx.try_recv().ok()
    }
}
impl Drop for Workers {
    fn drop(&mut self) {
        self.tx.take();
        for thread in self.threads.drain(..) {
            let _ = thread.join();
        }
    }
}
fn evaluate(
    runtime: &Runtime,
    init: &Initialization,
    listener: SocketAddr,
    trusted: SocketAddr,
    domain: &str,
    target_domain: &str,
    job: &Job,
) -> RouteDecision {
    if job.peer != trusted {
        return RouteDecision::Failed;
    }
    let StartLine::Request { method, uri } = job.message.start_line() else {
        return RouteDecision::Failed;
    };
    let Some(user) = numeric_user(uri, domain) else {
        return RouteDecision::Failed;
    };
    let request = Request {
        metadata: Metadata {
            method: method.clone(),
            request_uri: uri.clone(),
            source_address: job.peer.to_string(),
            listener: listener.to_string(),
            protocol: Transport::Udp,
            transaction_id: Some(job.id.to_string()),
            revision: job.revision,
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
    let Ok(Ok(decision)) = runtime.invoke_for_proxy(init, request) else {
        return RouteDecision::Failed;
    };
    translate(decision, user, target_domain)
}
fn numeric_user<'a>(uri: &'a str, domain: &str) -> Option<&'a str> {
    let user = uri
        .strip_prefix("sip:")?
        .strip_suffix(&format!("@{domain}"))?;
    (!user.is_empty() && user.bytes().all(|b| b.is_ascii_digit())).then_some(user)
}
fn translate(decision: Decision, user: &str, target_domain: &str) -> RouteDecision {
    match decision {
        Decision::Relay(target)
            if target.listener.is_none() && target.uri == format!("sip:{user}@{target_domain}") =>
        {
            RouteDecision::Relay { uri: target.uri }
        }
        Decision::Respond(reply)
            if matches!(reply.status, 403 | 404 | 405 | 480 | 486 | 500 | 503 | 603) =>
        {
            let reason = reply.reason.unwrap_or_else(|| "Response".into());
            if reason.is_empty()
                || reason.len() > 128
                || !reason.bytes().all(|b| (32..=126).contains(&b))
            {
                return RouteDecision::Failed;
            }
            RouteDecision::Reply {
                status: reply.status,
                reason,
            }
        }
        _ => RouteDecision::Failed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ksip_runtime::{Reply, Target};
    #[test]
    fn relay_target_and_user_are_exactly_authorized() {
        assert_eq!(
            numeric_user("sip:100@sip.lab.invalid", "sip.lab.invalid"),
            Some("100")
        );
        for uri in [
            "sip:a@sip.lab.invalid",
            "sip:100@sip.lab.invalid;bad",
            "sip:100@other.invalid",
            "sip:@sip.lab.invalid",
        ] {
            assert!(numeric_user(uri, "sip.lab.invalid").is_none());
        }
        let relay = |uri: &str, listener: Option<String>| {
            Decision::Relay(Target {
                uri: uri.into(),
                listener,
            })
        };
        assert!(matches!(
            translate(
                relay("sip:100@asterisk-a.invalid", None),
                "100",
                "asterisk-a.invalid"
            ),
            RouteDecision::Relay { .. }
        ));
        for (uri, listener) in [
            ("sip:101@asterisk-a.invalid", None),
            ("sip:100@evil.invalid", None),
            ("sip:100@asterisk-a.invalid;transport=udp", None),
            ("sip:100@asterisk-a.invalid", Some("other".into())),
        ] {
            assert!(matches!(
                translate(relay(uri, listener), "100", "asterisk-a.invalid"),
                RouteDecision::Failed
            ));
        }
        assert!(matches!(
            translate(
                Decision::Respond(Reply {
                    status: 200,
                    reason: None
                }),
                "100",
                "asterisk-a.invalid"
            ),
            RouteDecision::Failed
        ));
        assert!(matches!(
            translate(
                Decision::Respond(Reply {
                    status: 403,
                    reason: Some("Denied\r\nInjected".into())
                }),
                "100",
                "asterisk-a.invalid"
            ),
            RouteDecision::Failed
        ));
    }
}
