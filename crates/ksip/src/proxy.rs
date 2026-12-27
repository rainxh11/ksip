//! Bounded asynchronous policy evaluation for native proxy transactions.
use crate::generation::Generation;
use ksip_runtime::{Decision, Header, Metadata, ProxyProposal, Request, Suspension, Transport};
use ksip_sip::{Message, ParseLimits, StartLine};
use ksip_transaction::{RegisteredAdmission, RouteDecision, TransactionId};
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
    /// Native registration snapshot and listener, never supplied to the guest.
    pub web: Option<(Box<crate::registration::WebProof>, SocketAddr)>,
    pub id: TransactionId,
    pub revision: u64,
    pub message: Message,
    pub peer: SocketAddr,
    pub queued_at: Instant,
    pub started_at: Instant,
    pub admission: Option<RegisteredAdmission>,
    pub generation: Arc<Generation>,
    pub executor: Arc<Generation>,
    pub fallback: Option<Arc<Generation>>,
    pub resume: Option<ServiceResume>,
}
pub struct Completion {
    pub web: Option<Box<crate::registration::WebProof>>,
    pub id: TransactionId,
    pub revision: u64,
    pub decision: WorkDecision,
    pub peer: SocketAddr,
    pub admission: Option<RegisteredAdmission>,
    pub generation: Arc<Generation>,
    pub fallback: Option<Arc<Generation>>,
    pub resumed_user: Option<String>,
    pub started_at: Instant,
}
pub struct ServiceResume {
    pub user: String,
    pub completion: ksip_runtime::Completion,
}
pub enum WorkDecision {
    Native(RouteDecision),
    Location(String),
    GuestTrap,
    Suspend {
        user: String,
        suspension: Suspension,
        trace: ksip_observe::trace::Context,
    },
}
#[derive(Default)]
pub struct Stats {
    pub queue_full: AtomicU64,
    pub late: AtomicU64,
    pub lost_completions: AtomicU64,
    pending: AtomicU64,
}
pub struct WorkerConfig {
    pub listener: SocketAddr,
    pub trusted: Option<SocketAddr>,
    pub domain: String,
    pub target_domain: String,
    pub group: Option<ksip_config::Group>,
    pub services: bool,
    pub allow_edits: bool,
    pub workers: usize,
    pub capacity: usize,
}
mod external;
pub mod wakeup;
pub use external::DeferredRequest;
pub struct Workers {
    notify: Arc<wakeup::Notify>,
    external: Option<external::Lane>,
    results: SyncSender<Completion>,
    policy: Arc<Policy>,
    pub stats: Arc<Stats>,
    tx: Option<SyncSender<Job>>,
    rx: Receiver<Completion>,
    threads: Vec<JoinHandle<()>>,
}
impl Workers {
    pub fn new(config: WorkerConfig) -> Self {
        let WorkerConfig {
            listener,
            trusted,
            domain,
            target_domain,
            group,
            services,
            allow_edits,
            workers,
            capacity,
        } = config;
        let policy = Arc::new(Policy {
            listener,
            trusted,
            domain,
            target_domain,
            group,
            services,
            allow_edits,
        });
        let stats = Arc::new(Stats::default());
        let (tx, jobs) = mpsc::sync_channel::<Job>(capacity);
        let jobs = Arc::new(Mutex::new(jobs));
        let (results, rx) = mpsc::sync_channel::<Completion>(capacity + workers);
        let notify = Arc::new(wakeup::Notify::new());
        let mut threads = Vec::with_capacity(workers);
        for _ in 0..workers {
            let jobs = Arc::clone(&jobs);
            let results = results.clone();
            let notify = notify.clone();
            let stats = Arc::clone(&stats);
            let policy = Arc::clone(&policy);
            threads.push(thread::spawn(move || {
                loop {
                    let job = match jobs.lock() {
                        Ok(jobs) => jobs.recv(),
                        Err(_) => return,
                    };
                    let Ok(job) = job else {
                        return;
                    };
                    let trace = ksip_observe::trace::Context::from_message(&job.message);
                    let started = Instant::now();
                    let decision = if job.queued_at.elapsed() > Duration::from_millis(250) {
                        stats.late.fetch_add(1, Ordering::Relaxed);
                        WorkDecision::Native(RouteDecision::Failed)
                    } else {
                        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            evaluate(&policy, &job)
                        }))
                        .unwrap_or(WorkDecision::Native(RouteDecision::Failed))
                    };
                    let decision = if job.started_at.elapsed() > Duration::from_millis(500) {
                        stats.late.fetch_add(1, Ordering::Relaxed);
                        WorkDecision::Native(RouteDecision::Failed)
                    } else {
                        decision
                    };
                    trace.emit(
                        match &decision {
                            WorkDecision::GuestTrap => "ksip.wasm.trap",
                            WorkDecision::Suspend { .. } => "ksip.wasm.suspend",
                            WorkDecision::Native(RouteDecision::Failed) => "ksip.route.failed",
                            WorkDecision::Native(
                                RouteDecision::Relay { .. }
                                | RouteDecision::EditedRelay { .. }
                                | RouteDecision::Fork { .. },
                            ) => "ksip.branch.planned",
                            _ => "ksip.route.evaluated",
                        },
                        ksip_observe::trace::Facts {
                            transaction: job.id.0,
                            revision: job.revision,
                            generation: job.executor.id,
                            elapsed: started.elapsed(),
                            ..Default::default()
                        },
                    );
                    // Never block worker or transport if completions are saturated; native timer will expire the transaction.
                    stats.pending.fetch_add(1, Ordering::Release);
                    if results
                        .try_send(Completion {
                            web: job.web.map(|(proof, _)| proof),
                            id: job.id,
                            revision: job.revision,
                            decision,
                            peer: job.peer,
                            admission: job.admission,
                            generation: job.generation,
                            fallback: job.fallback,
                            resumed_user: job.resume.map(|resume| resume.user),
                            started_at: job.started_at,
                        })
                        .is_err()
                    {
                        stats.pending.fetch_sub(1, Ordering::AcqRel);
                        stats.lost_completions.fetch_add(1, Ordering::Relaxed);
                    } else {
                        notify.signal();
                    }
                }
            }));
        }
        Self {
            external: None,
            notify,
            results,
            policy,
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
    pub fn has_pending(&self) -> bool {
        self.has_result()
            || self
                .external
                .as_ref()
                .is_some_and(|lane| lane.has_deferred())
    }
    fn has_result(&self) -> bool {
        self.stats.pending.load(Ordering::Acquire) != 0
    }
    pub fn try_recv(&self) -> Option<Completion> {
        let mut result = self.rx.try_recv().ok()?;
        if let Some(lane) = &self.external {
            lane.complete(&mut result);
        }
        self.stats.pending.fetch_sub(1, Ordering::AcqRel);
        Some(result)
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
struct Policy {
    listener: SocketAddr,
    trusted: Option<SocketAddr>,
    domain: String,
    target_domain: String,
    group: Option<ksip_config::Group>,
    services: bool,
    allow_edits: bool,
}
fn snapshot(policy: &Policy, job: &Job, method: &str, uri: &str) -> Request {
    Request {
        metadata: Metadata {
            method: method.to_owned(),
            request_uri: uri.to_owned(),
            source_address: job.peer.to_string(),
            listener: job
                .web
                .as_ref()
                .map_or(policy.listener, |(_, addr)| *addr)
                .to_string(),
            protocol: if let Some((proof, _)) = &job.web {
                if proof.source().secure {
                    Transport::Wss
                } else {
                    Transport::Ws
                }
            } else {
                match job
                    .message
                    .transaction_fields()
                    .ok()
                    .map(|fields| fields.via.transport.to_ascii_uppercase())
                {
                    Some(transport) if transport == "TCP" => Transport::Tcp,
                    Some(transport) if transport == "TLS" => Transport::Tls,
                    _ => Transport::Udp,
                }
            },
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
    }
}
fn evaluate(policy: &Policy, job: &Job) -> WorkDecision {
    let failed = || WorkDecision::Native(RouteDecision::Failed);
    let StartLine::Request { method, uri } = job.message.start_line() else {
        return failed();
    };
    let user = match (&job.admission, policy.trusted) {
        (None, Some(trusted)) if job.peer == trusted => {
            let Some(user) = numeric_user(uri, &policy.domain) else {
                return failed();
            };
            user.to_owned()
        }
        (Some(admission), None) => {
            // The native transaction has already admitted this exact request;
            // a guest cannot create admission or choose a transport address.
            let fields = if let Some((proof, _)) = &job.web {
                job.message
                    .location_invite_websocket(&policy.domain, proof.source().secure)
            } else {
                job.message
                    .location_invite(&policy.domain, job.peer)
                    .or_else(|_| {
                        job.message
                            .location_invite_received(&policy.domain, job.peer)
                    })
            };
            let Ok(fields) = fields else {
                return failed();
            };
            if fields.source_aor != admission.source_aor
                || fields.caller_contact_uri != admission.source_contact
                || fields.recipient_aor != admission.recipient_aor
            {
                return failed();
            }
            fields.recipient_user.to_owned()
        }
        _ => return failed(),
    };
    let request = snapshot(policy, job, method, uri);
    if matches!(
        job.executor.profile(),
        crate::generation::RoutingProfile::Scoped(_)
    ) {
        if policy.services
            || job.admission.is_some()
            || job.fallback.is_some()
            || job.resume.is_some()
        {
            return failed();
        }
        return evaluate_typed_relay(policy, job, &user, request);
    }
    let Some(runtime) = job.executor.legacy_runtime() else {
        return failed();
    };
    // The trusted standalone profile evaluates once with invocation-private
    // edits. Services and local registrar admission retain their existing APIs.
    if policy.allow_edits && !policy.services && job.admission.is_none() && job.resume.is_none() {
        return evaluate_edited_relay(policy, job, &user, request);
    }
    let decision = if policy.services {
        if job.admission.is_some()
            || job.fallback.is_some()
            || !Arc::ptr_eq(&job.executor, &job.generation)
        {
            return failed();
        }
        if job
            .resume
            .as_ref()
            .is_some_and(|resume| resume.user != user)
        {
            return failed();
        }
        match runtime.invoke_for_services(
            &job.executor.init,
            request,
            job.resume.as_ref().map(|resume| resume.completion.clone()),
        ) {
            Ok(Ok(Decision::Suspend(suspension))) if job.resume.is_none() => {
                return WorkDecision::Suspend {
                    user,
                    suspension,
                    trace: Default::default(),
                };
            }
            Ok(Ok(decision)) => decision,
            _ => return failed(),
        }
    } else if job.resume.is_some() {
        return failed();
    } else if job.fallback.is_some() {
        match runtime.invoke_for_recovery_check(&job.executor.init, request) {
            Ok(Ok(decision)) => decision,
            Err(ksip_runtime::ProxyFailure::GuestTrap) => return WorkDecision::GuestTrap,
            _ => return failed(),
        }
    } else {
        match runtime.invoke_for_proxy(&job.executor.init, request) {
            Ok(Ok(decision)) => decision,
            _ => return failed(),
        }
    };
    if job.admission.is_some() {
        registered_decision(decision, &user)
    } else {
        WorkDecision::Native(translate(
            decision,
            &user,
            &policy.target_domain,
            policy.group.as_ref(),
        ))
    }
}
/// Reconstruct a bounded candidate; it remains untrusted until the native
/// transaction owner revalidates the header overlay, body, URI and generation.
fn edited_message(policy: &Policy, job: &Job, request: Request) -> Option<Message> {
    let StartLine::Request { method, .. } = job.message.start_line() else {
        return None;
    };
    let transport = job.message.transaction_fields().ok()?.via.transport;
    let protocol_matches = if transport.eq_ignore_ascii_case("TCP") {
        matches!(&request.metadata.protocol, Transport::Tcp)
    } else if transport.eq_ignore_ascii_case("TLS") {
        matches!(&request.metadata.protocol, Transport::Tls)
    } else {
        transport.eq_ignore_ascii_case("UDP")
            && matches!(&request.metadata.protocol, Transport::Udp)
    };
    if !protocol_matches
        || request.metadata.method != *method
        || request.metadata.source_address != job.peer.to_string()
        || request.metadata.listener != policy.listener.to_string()
        || request.metadata.revision != job.revision
        || request.metadata.transaction_id.as_deref() != Some(job.id.to_string().as_str())
        || request.headers.len() > ParseLimits::default().max_headers
        || request.metadata.request_uri.len() > ParseLimits::default().max_uri_bytes
        || !ksip_sip::valid_uri(&request.metadata.request_uri, method)
    {
        return None;
    }
    let mut wire = format!("{} {} SIP/2.0\r\n", method, request.metadata.request_uri).into_bytes();
    for header in &request.headers {
        if header.name.is_empty()
            || header.name.len() > 256
            || !header
                .name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-.!%*_+`'~".contains(&b))
            || header
                .value
                .iter()
                .any(|b| (*b < 32 && *b != b'\t') || *b == 127)
        {
            return None;
        }
        let added = header
            .name
            .len()
            .checked_add(header.value.len())?
            .checked_add(4)?;
        if wire.len().checked_add(added)? > ParseLimits::default().max_message_bytes {
            return None;
        }
        wire.extend_from_slice(header.name.as_bytes());
        wire.extend_from_slice(b": ");
        wire.extend_from_slice(&header.value);
        wire.extend_from_slice(b"\r\n");
    }
    if wire.len().checked_add(request.body.len())?.checked_add(2)?
        > ParseLimits::default().max_message_bytes
    {
        return None;
    }
    wire.extend_from_slice(b"\r\n");
    wire.extend_from_slice(&request.body);
    Message::parse_datagram(&wire, &ParseLimits::default()).ok()
}
fn evaluate_edited_relay(policy: &Policy, job: &Job, user: &str, request: Request) -> WorkDecision {
    let source_uri = format!("sip:{user}@{}", policy.domain);
    let target_uri = format!("sip:{user}@{}", policy.target_domain);
    let Some(runtime) = job.executor.legacy_runtime() else {
        return WorkDecision::Native(RouteDecision::Failed);
    };
    let proposed = runtime.invoke_for_proxy_with_staged_edits(
        &job.executor.init,
        request,
        |edited_uri, target| {
            if target.listener.is_some() || (edited_uri != source_uri && edited_uri != target_uri) {
                return false;
            }
            target.uri == target_uri
                || policy.group.as_ref().is_some_and(|group| {
                    target.uri == format!("sip:{user}@{}", group.serial_domain)
                        || target.uri == format!("sip:{user}@{}", group.parallel_domain)
                        || group
                            .redirect_domain
                            .as_ref()
                            .is_some_and(|domain| target.uri == format!("sip:{user}@{domain}"))
                })
        },
    );
    match proposed {
        Ok(Ok(ProxyProposal::Decision(decision))) => WorkDecision::Native(translate(
            decision,
            user,
            &policy.target_domain,
            policy.group.as_ref(),
        )),
        Ok(Ok(ProxyProposal::Relay { target, request })) => {
            let Some(candidate) = edited_message(policy, job, request) else {
                return WorkDecision::Native(RouteDecision::Failed);
            };
            let decision = translate(
                Decision::Relay(target),
                user,
                &policy.target_domain,
                policy.group.as_ref(),
            );
            match decision {
                RouteDecision::Relay { uri } if candidate == job.message => {
                    WorkDecision::Native(RouteDecision::Relay { uri })
                }
                RouteDecision::Relay { uri } => WorkDecision::Native(RouteDecision::EditedRelay {
                    uri,
                    edited: ksip_transaction::edited_relay::StagedRequest(candidate),
                    generation: job.generation.id,
                }),
                decision @ (RouteDecision::Fork { .. } | RouteDecision::Redirect { .. })
                    if candidate == job.message =>
                {
                    WorkDecision::Native(decision)
                }
                _ => WorkDecision::Native(RouteDecision::Failed),
            }
        }
        Err(ksip_runtime::ProxyFailure::GuestTrap) if job.fallback.is_some() => {
            WorkDecision::GuestTrap
        }
        _ => WorkDecision::Native(RouteDecision::Failed),
    }
}
fn evaluate_typed_relay(policy: &Policy, job: &Job, user: &str, request: Request) -> WorkDecision {
    let source_uri = format!("sip:{user}@{}", policy.domain);
    let target_uri = format!("sip:{user}@{}", policy.target_domain);
    let result = job.executor.propose_typed(request, |edited_uri, target| {
        target.listener.is_none()
            && target.uri == target_uri
            && (edited_uri == source_uri || edited_uri == target_uri)
    });
    let Ok(Ok((target, edited))) = result else {
        return WorkDecision::Native(RouteDecision::Failed);
    };
    let Some(candidate) = edited_message(policy, job, edited) else {
        return WorkDecision::Native(RouteDecision::Failed);
    };
    if candidate == job.message {
        WorkDecision::Native(RouteDecision::Relay { uri: target.uri })
    } else if policy.allow_edits {
        WorkDecision::Native(RouteDecision::EditedRelay {
            uri: target.uri,
            edited: ksip_transaction::edited_relay::StagedRequest(candidate),
            generation: job.generation.id,
        })
    } else {
        WorkDecision::Native(RouteDecision::Failed)
    }
}

fn registered_decision(decision: Decision, recipient_user: &str) -> WorkDecision {
    match decision {
        Decision::Relay(target)
            if target.listener.is_none()
                && ksip_sip::valid_location_target(&target.uri, recipient_user) =>
        {
            WorkDecision::Location(target.uri)
        }
        Decision::Respond(reply) => WorkDecision::Native(translate(
            Decision::Respond(reply),
            recipient_user,
            "",
            None,
        )),
        _ => WorkDecision::Native(RouteDecision::Failed),
    }
}
fn numeric_user<'a>(uri: &'a str, domain: &str) -> Option<&'a str> {
    let user = uri
        .strip_prefix("sip:")?
        .strip_suffix(&format!("@{domain}"))?;
    (!user.is_empty() && user.bytes().all(|b| b.is_ascii_digit())).then_some(user)
}
fn translate(
    decision: Decision,
    user: &str,
    target_domain: &str,
    group: Option<&ksip_config::Group>,
) -> RouteDecision {
    match decision {
        Decision::Relay(target)
            if target.listener.is_none() && target.uri == format!("sip:{user}@{target_domain}") =>
        {
            RouteDecision::Relay { uri: target.uri }
        }
        Decision::Relay(target) if target.listener.is_none() => {
            if let Some(group) = group {
                if group
                    .redirect_domain
                    .as_ref()
                    .is_some_and(|domain| target.uri == format!("sip:{user}@{domain}"))
                {
                    return RouteDecision::Redirect {
                        uri: format!("sip:{user}@{target_domain}"),
                    };
                }
                let parallel = if target.uri == format!("sip:{user}@{}", group.serial_domain) {
                    false
                } else if target.uri == format!("sip:{user}@{}", group.parallel_domain) {
                    true
                } else {
                    return RouteDecision::Failed;
                };
                RouteDecision::Fork {
                    uri: format!("sip:{user}@{target_domain}"),
                    parallel,
                }
            } else {
                RouteDecision::Failed
            }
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
                "asterisk-a.invalid",
                None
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
                translate(relay(uri, listener), "100", "asterisk-a.invalid", None),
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
                "asterisk-a.invalid",
                None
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
                "asterisk-a.invalid",
                None
            ),
            RouteDecision::Failed
        ));
    }
    #[test]
    fn group_policy_is_exact_and_canonicalized() {
        let group = ksip_config::Group {
            alternate: "192.0.2.11:5060".parse().unwrap(),
            serial_domain: "serial.invalid".into(),
            serial_failure_retry: false,
            parallel_domain: "parallel.invalid".into(),
            redirect_domain: Some("redirect.invalid".into()),
            media_single_dialog: false,
        };
        let relay = |uri: &str, listener: Option<String>| {
            Decision::Relay(Target {
                uri: uri.into(),
                listener,
            })
        };
        for (uri, expected_parallel) in [
            ("sip:100@serial.invalid", false),
            ("sip:100@parallel.invalid", true),
        ] {
            match translate(relay(uri, None), "100", "primary.invalid", Some(&group)) {
                RouteDecision::Fork { uri, parallel } => {
                    assert_eq!(uri, "sip:100@primary.invalid");
                    assert_eq!(parallel, expected_parallel);
                }
                _ => panic!("expected fork"),
            }
        }
        assert!(matches!(
            translate(
                relay("sip:100@redirect.invalid", None),
                "100",
                "primary.invalid",
                Some(&group)
            ),
            RouteDecision::Redirect { uri } if uri == "sip:100@primary.invalid"
        ));
        let mut without_redirect = group.clone();
        without_redirect.redirect_domain = None;
        assert!(matches!(
            translate(
                relay("sip:100@redirect.invalid", None),
                "100",
                "primary.invalid",
                Some(&without_redirect)
            ),
            RouteDecision::Failed
        ));
        for (uri, listener) in [
            ("sip:101@redirect.invalid", None),
            ("sip:100@redirect.invalid;transport=udp", None),
            ("sip:100@redirect.invalid", Some("other".into())),
            ("sip:101@serial.invalid", None),
            ("sip:100@serial.invalid;transport=udp", None),
            ("sip:100@parallel.invalid", Some("other".into())),
            ("sip:100@other.invalid", None),
        ] {
            assert!(matches!(
                translate(relay(uri, listener), "100", "primary.invalid", Some(&group)),
                RouteDecision::Failed
            ));
        }
        assert!(matches!(
            translate(
                relay("sip:100@serial.invalid", None),
                "100",
                "primary.invalid",
                None
            ),
            RouteDecision::Failed
        ));
    }
    #[test]
    fn registered_decision_only_accepts_exact_logical_recipient() {
        let target = |uri: &str, listener: Option<&str>| {
            Decision::Relay(Target {
                uri: uri.into(),
                listener: listener.map(str::to_owned),
            })
        };
        assert!(matches!(
            registered_decision(target("sip:bob@location.invalid", None), "bob"),
            WorkDecision::Location(_)
        ));
        for (uri, listener) in [
            ("sip:alice@location.invalid", None),
            ("sip:bob@outside.invalid", None),
            ("sip:bob@location.invalid;transport=udp", None),
            ("sip:bob@location.invalid", Some("other")),
        ] {
            assert!(matches!(
                registered_decision(target(uri, listener), "bob"),
                WorkDecision::Native(RouteDecision::Failed)
            ));
        }
        assert!(matches!(
            registered_decision(
                Decision::Respond(Reply {
                    status: 200,
                    reason: None
                }),
                "bob"
            ),
            WorkDecision::Native(RouteDecision::Failed)
        ));
        assert!(matches!(
            registered_decision(
                Decision::Respond(Reply {
                    status: 403,
                    reason: Some("Forbidden".into())
                }),
                "bob"
            ),
            WorkDecision::Native(RouteDecision::Reply { status: 403, .. })
        ));
    }
    #[test]
    #[ignore = "requires built services guest artifact"]
    fn service_executor_must_be_the_same_generation_lease() {
        use ksip_runtime::{Initialization, Runtime};
        use ksip_sip::ParseLimits;
        let root = std::env::var_os("KSIP_ARTIFACTS").expect("KSIP_ARTIFACTS required");
        let bytes = std::fs::read(std::path::PathBuf::from(root).join("services.wasm")).unwrap();
        let runtime = Arc::new(Runtime::compile(&bytes).unwrap());
        let init = Arc::new(Initialization {
            generation: 1,
            config_json: b"{}".to_vec(),
            config_digest: "fixture".into(),
            state_schema: 1,
        });
        let original = Generation::new(Arc::clone(&runtime), Arc::clone(&init));
        let impostor = Generation::new(runtime, init);
        let peer: SocketAddr = "127.0.0.1:5061".parse().unwrap();
        let message = Message::parse_datagram(b"INVITE sip:100@sip.lab.invalid SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:5061;branch=z9hG4bK-test\r\nFrom: <sip:a@localhost>;tag=caller\r\nTo: <sip:100@sip.lab.invalid>\r\nCall-ID: fixture\r\nCSeq: 1 INVITE\r\nMax-Forwards: 70\r\nContact: <sip:a@127.0.0.1:5061>\r\nContent-Length: 0\r\n\r\n", &ParseLimits::default()).unwrap();
        let policy = Policy {
            listener: "127.0.0.1:5060".parse().unwrap(),
            trusted: Some(peer),
            domain: "sip.lab.invalid".into(),
            target_domain: "asterisk-a.invalid".into(),
            group: None,
            services: true,
            allow_edits: false,
        };
        let now = Instant::now();
        let mut job = Job {
            web: None,
            id: TransactionId(1),
            revision: 1,
            message,
            peer,
            queued_at: now,
            started_at: now,
            admission: None,
            generation: Arc::clone(&original),
            executor: impostor,
            fallback: None,
            resume: None,
        };
        assert!(matches!(
            evaluate(&policy, &job),
            WorkDecision::Native(RouteDecision::Failed)
        ));
        job.executor = original;
        assert!(matches!(
            evaluate(&policy, &job),
            WorkDecision::Suspend { .. }
        ));
    }
    #[test]
    #[ignore = "requires the pinned host conformance component"]
    fn real_guest_staged_relay_commits_once_through_native_owner() {
        use ksip_runtime::{Initialization, Runtime};
        use ksip_transaction::{Action, Config, Engine};
        let path =
            std::env::var_os("KSIP_HOST_CONFORMANCE_COMPONENT").expect("component path required");
        let component = std::fs::read(path).unwrap();
        let runtime = Arc::new(Runtime::compile(&component).unwrap());
        let init = Arc::new(Initialization {
            generation: 1,
            config_json: b"{}".to_vec(),
            config_digest: "fixture".into(),
            state_schema: 1,
        });
        let generation = Generation::new(runtime, init);
        let peer: SocketAddr = "127.0.0.1:5061".parse().unwrap();
        let listener: SocketAddr = "127.0.0.1:5060".parse().unwrap();
        let destination: SocketAddr = "127.0.0.1:5070".parse().unwrap();
        let raw = "INVITE sip:100@source.invalid SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:5061;branch=z9hG4bK-guest\r\nFrom: <sip:a@client.invalid>;tag=caller\r\nTo: <sip:100@source.invalid>\r\nCall-ID: fixture\r\nCSeq: 1 INVITE\r\nMax-Forwards: 70\r\nContact: <sip:a@client.invalid>\r\nX-Remove: original\r\nX-Keep: original\r\nContent-Length: 0\r\n\r\n";
        let message = Message::parse_datagram(raw.as_bytes(), &ParseLimits::default()).unwrap();
        let mut engine = Engine::new(Config {
            advertised: listener,
            trusted_ingress: peer,
            upstream: destination,
            alternate: None,
            domain: "source.invalid".into(),
            target_domain: "target.invalid".into(),
            max_transactions: 8,
        });
        let actions = engine.receive(message.clone(), peer, 0).actions;
        let (id, revision) = actions
            .iter()
            .find_map(|a| match a {
                Action::Route { id, revision, .. } => Some((*id, *revision)),
                _ => None,
            })
            .unwrap();
        let mut policy = Policy {
            listener,
            trusted: Some(peer),
            domain: "source.invalid".into(),
            target_domain: "target.invalid".into(),
            group: None,
            services: false,
            allow_edits: true,
        };
        let now = Instant::now();
        let mut job = Job {
            web: None,
            id,
            revision,
            message,
            peer,
            queued_at: now,
            started_at: now,
            admission: None,
            generation: Arc::clone(&generation),
            executor: Arc::clone(&generation),
            fallback: None,
            resume: None,
        };
        let decision = match evaluate(&policy, &job) {
            WorkDecision::Native(decision @ RouteDecision::EditedRelay { .. }) => decision,
            _ => panic!("real guest proposal missing"),
        };
        let sent = engine.complete_route(id, revision, decision, 1);
        let bytes = sent
            .iter()
            .find_map(|a| match a {
                Action::Send { peer, bytes } if *peer == destination => Some(bytes),
                _ => None,
            })
            .unwrap();
        let forwarded = Message::parse_datagram(bytes, &ParseLimits::default()).unwrap();
        assert!(
            matches!(forwarded.start_line(),StartLine::Request{uri,..} if uri=="sip:100@target.invalid")
        );
        assert_eq!(
            forwarded.header_values("x-policy-trace").next(),
            Some("staged")
        );
        assert!(forwarded.header_values("x-remove").next().is_none());
        assert_eq!(forwarded.header_values("x-keep").next(), Some("original"));
        for method in [
            "BADHDR",
            "BADURI",
            "BADHDRDENY",
            "BADHDRDROP",
            "BADTARGET",
            "DROP",
            "TRAP",
        ] {
            let wire = raw
                .replacen("INVITE ", &format!("{method} "), 1)
                .replace("CSeq: 1 INVITE", &format!("CSeq: 1 {method}"));
            job.message =
                Message::parse_datagram(wire.as_bytes(), &ParseLimits::default()).unwrap();
            assert!(
                matches!(
                    evaluate(&policy, &job),
                    WorkDecision::Native(RouteDecision::Failed)
                ),
                "{method}"
            );
        }
        let wire = raw
            .replacen("INVITE ", "DENY ", 1)
            .replace("CSeq: 1 INVITE", "CSeq: 1 DENY");
        job.message = Message::parse_datagram(wire.as_bytes(), &ParseLimits::default()).unwrap();
        assert!(matches!(
            evaluate(&policy, &job),
            WorkDecision::Native(RouteDecision::Reply { status: 403, .. })
        ));
        policy.allow_edits = false;
        job.message = Message::parse_datagram(raw.as_bytes(), &ParseLimits::default()).unwrap();
        assert!(matches!(
            evaluate(&policy, &job),
            WorkDecision::Native(RouteDecision::Failed)
        ));
    }
}
