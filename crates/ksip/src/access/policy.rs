//! Bounded, fail-closed routing and deferred policy for authenticated WS traffic.
//! No SIP, network, or registrar effect is performed by this worker.
use crate::generation::Generation;
use ksip_runtime::{
    Admission, Continuation, Decision, Initialization, Metadata, RegistrationEvent, Request,
    Resolution, Runtime, Transport, Trigger,
};
use ksip_sip::{Message, SipUri, StartLine};
use std::{
    collections::HashSet,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, SyncSender, TrySendError},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

pub struct Config {
    pub runtime: Arc<Runtime>,
    pub initialization: Arc<Initialization>,
    pub workers: usize,
    /// Maximum queued, executing, and completed-but-unconsumed jobs combined.
    pub capacity: usize,
    pub domain: String,
    pub upstream: SocketAddr,
    /// Explicit host grant for the fixed upstream route.
    pub grant: bool,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubmitError {
    Invalid,
    Busy,
    Duplicate,
    Expired,
    Unavailable,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Completion {
    pub id: u64,
    pub revision: u64,
    pub allow: bool,
}
/// Native attestation of one configured mobile alias with no live flow.
/// `sip_user` is the full configured upstream username, including `.tenant`.
pub struct OfflineMobile<'a> {
    pub sip_user: &'a str,
    pub tenant: &'a str,
}
/// Native proof for one preflighted wait. No binding address, push secret
/// or client-supplied continuation can be passed to a guest.
pub struct ParkingResume {
    pub registration_revision: u64,
    pub cause: Trigger,
    pub expires: Instant,
    pub saved: Option<Continuation>,
    /// Only the owner can request authorization for an additional branch.
    pub late_fork: bool,
}
enum Route {
    Outgoing,
    Incoming,
    Offline(Option<u64>),
    Resume(ParkingResume),
    LiveFork(u64),
}
enum Grant {
    Allow,
    Defer(Continuation),
}
struct Job {
    trace: ksip_observe::trace::Context,
    id: u64,
    revision: u64,
    deadline: Instant,
    method: &'static str,
    uri: String,
    route: Route,
    generation: Arc<Generation>,
}
struct ResultItem {
    completion: Completion,
    saved: Option<Continuation>,
    deadline: Instant,
}
struct Policy {
    target: String,
    grant: bool,
}

pub struct PolicyWorker {
    sender: Option<SyncSender<Job>>,
    receiver: Receiver<ResultItem>,
    pending: Mutex<HashSet<u64>>,
    capacity: usize,
    domain: String,
    upstream: SocketAddr,
    active: RwLock<Arc<Generation>>,
    stop: Arc<AtomicBool>,
    threads: Vec<JoinHandle<()>>,
}
fn compatible(active: &Generation, candidate: &Generation) -> bool {
    candidate.legacy_runtime().is_some()
        && candidate.id == candidate.init.generation
        && active.init.config_json == candidate.init.config_json
        && active.init.config_digest == candidate.init.config_digest
        && active.init.state_schema == candidate.init.state_schema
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
fn valid_domain(domain: &str) -> bool {
    !domain.is_empty()
        && domain.len() <= 253
        && domain.is_ascii()
        && domain.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-')
                && !label.starts_with('-')
                && !label.ends_with('-')
        })
}
impl PolicyWorker {
    /// Native caller has already verified exact account, tenant and registration.
    /// Only bounded metadata reaches the guest; its grant is an authorization
    /// marker, never the physical notifier address.
    pub fn submit_feature(
        &self,
        id: u64,
        revision: u64,
        uri: &str,
        deadline: Instant,
        generation: Arc<Generation>,
    ) -> Result<(), SubmitError> {
        self.check_generation(&generation)?;
        let parsed = SipUri::parse(uri).map_err(|_| SubmitError::Invalid)?;
        let user = parsed.user.ok_or(SubmitError::Invalid)?;
        let now = Instant::now();
        if id == 0
            || revision == 0
            || deadline <= now
            || deadline.saturating_duration_since(now) > Duration::from_secs(2)
            || parsed.scheme != "sip"
            || parsed.host != self.domain
            || parsed.port.is_some()
            || parsed.query.is_some()
            || parsed.parameters().next().is_some()
            || user.is_empty()
            || user.len() > 128
            || !user
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        {
            return Err(SubmitError::Invalid);
        }
        self.enqueue(Job {
            trace: Default::default(),
            id,
            revision,
            deadline,
            method: "SUBSCRIBE",
            uri: uri.into(),
            route: Route::Outgoing,
            generation,
        })
    }
    pub fn new(config: Config) -> Result<Self, SubmitError> {
        if !(1..=8).contains(&config.workers)
            || !(1..=1024).contains(&config.capacity)
            || !valid_domain(&config.domain)
            || !private(config.upstream.ip())
            || config.upstream.port() == 0
        {
            return Err(SubmitError::Invalid);
        }
        let domain = config.domain.to_ascii_lowercase();
        let active = Generation::new(config.runtime, config.initialization);
        let policy = Arc::new(Policy {
            target: format!("sip:{}", config.upstream),
            grant: config.grant,
        });
        let (sender, jobs) = mpsc::sync_channel::<Job>(config.capacity);
        let jobs = Arc::new(Mutex::new(jobs));
        let (output, receiver) = mpsc::sync_channel::<ResultItem>(config.capacity);
        let stop = Arc::new(AtomicBool::new(false));
        let mut threads = Vec::with_capacity(config.workers);
        for _ in 0..config.workers {
            let (jobs, output, thread_stop, policy) = (
                Arc::clone(&jobs),
                output.clone(),
                Arc::clone(&stop),
                Arc::clone(&policy),
            );
            let handle = thread::Builder::new()
                .name("ksip-ws-policy".into())
                .spawn(move || {
                    loop {
                        let job = match jobs.lock() {
                            Ok(receiver) => receiver.recv(),
                            Err(_) => return,
                        };
                        let Ok(job) = job else { return };
                        if thread_stop.load(Ordering::Acquire) {
                            return;
                        }
                        let grant = if Instant::now() < job.deadline {
                            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                                evaluate(&policy, &job)
                            }))
                            .ok()
                            .flatten()
                            .filter(|_| Instant::now() < job.deadline)
                        } else {
                            None
                        };
                        if output
                            .try_send(ResultItem {
                                completion: Completion {
                                    id: job.id,
                                    revision: job.revision,
                                    allow: grant.is_some(),
                                },
                                saved: match grant {
                                    Some(Grant::Defer(saved)) => Some(saved),
                                    _ => None,
                                },
                                deadline: job.deadline,
                            })
                            .is_err()
                        {
                            return;
                        }
                    }
                });
            match handle {
                Ok(handle) => threads.push(handle),
                Err(_) => {
                    stop.store(true, Ordering::Release);
                    drop(sender);
                    for handle in threads {
                        let _ = handle.join();
                    }
                    return Err(SubmitError::Unavailable);
                }
            }
        }
        Ok(Self {
            sender: Some(sender),
            receiver,
            pending: Mutex::new(HashSet::new()),
            capacity: config.capacity,
            domain,
            upstream: config.upstream,
            active: RwLock::new(active),
            stop,
            threads,
        })
    }
    /// A queued job owns this immutable generation even if the active policy
    /// changes before its worker starts or finishes.
    pub fn generation(&self) -> Result<Arc<Generation>, SubmitError> {
        self.active
            .read()
            .map(|generation| Arc::clone(&generation))
            .map_err(|_| SubmitError::Unavailable)
    }
    /// Called by the serialized access owner after a verified legacy activation.
    pub fn set_generation(&self, generation: Arc<Generation>) -> Result<(), SubmitError> {
        let mut active = self.active.write().map_err(|_| SubmitError::Unavailable)?;
        if !compatible(&active, &generation)
            || (active.has_deferred_policy() && !generation.has_deferred_policy())
            || (active.has_late_fork_policy() && !generation.has_late_fork_policy())
            || (active.has_live_fork_policy() && !generation.has_live_fork_policy())
        {
            return Err(SubmitError::Invalid);
        }
        *active = generation;
        Ok(())
    }
    fn check_generation(&self, generation: &Generation) -> Result<(), SubmitError> {
        let active = self.active.read().map_err(|_| SubmitError::Unavailable)?;
        if compatible(&active, generation) {
            Ok(())
        } else {
            Err(SubmitError::Invalid)
        }
    }
    /// Submit an authenticated registration or initial INVITE event. A failure must be denied by its owner.
    /// INVITE routing identity is limited to a plain user at the configured domain.
    /// The deadline is monotonic and may be stricter than the coordinator deadline.
    pub fn submit(
        &self,
        id: u64,
        revision: u64,
        request: &Message,
        deadline: Instant,
    ) -> Result<(), SubmitError> {
        self.submit_with_generation(id, revision, request, deadline, self.generation()?)
    }
    /// Submit with the lease captured when the native transaction was admitted.
    pub fn submit_with_generation(
        &self,
        id: u64,
        revision: u64,
        request: &Message,
        deadline: Instant,
        generation: Arc<Generation>,
    ) -> Result<(), SubmitError> {
        self.check_generation(&generation)?;
        let now = Instant::now();
        if deadline <= now {
            return Err(SubmitError::Expired);
        }
        if deadline.saturating_duration_since(now) > Duration::from_secs(32)
            || id == 0
            || revision == 0
        {
            return Err(SubmitError::Invalid);
        }
        let StartLine::Request { method, uri } = request.start_line() else {
            return Err(SubmitError::Invalid);
        };
        let (method, uri) = match method.as_str() {
            "REGISTER" if uri.eq_ignore_ascii_case(&format!("sip:{}", self.domain)) => {
                ("REGISTER", format!("sip:{}", self.domain))
            }
            "INVITE" => {
                let parsed = SipUri::parse(uri).map_err(|_| SubmitError::Invalid)?;
                let user = parsed.user.ok_or(SubmitError::Invalid)?;
                if parsed.scheme != "sip"
                    || !parsed.host.eq_ignore_ascii_case(&self.domain)
                    || parsed.port.is_some()
                    || parsed.query.is_some()
                    || parsed.parameters().next().is_some()
                    || user.is_empty()
                    || user.len() > 128
                    || !user
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-_.+".contains(&b))
                {
                    return Err(SubmitError::Invalid);
                }
                ("INVITE", format!("sip:{user}@{}", self.domain))
            }
            _ => return Err(SubmitError::Invalid),
        };
        self.enqueue(Job {
            trace: ksip_observe::trace::Context::from_message(request),
            id,
            revision,
            deadline,
            method,
            uri,
            route: Route::Outgoing,
            generation,
        })
    }

    /// Submit an inbound INVITE after native authentication and exact registered
    /// contact matching; request must already be canonicalized to the configured
    /// application domain and `active_user` must be the selected configured alias.
    /// The owner must recheck authentication and the registered flow at commit.
    #[allow(clippy::too_many_arguments)] // Keep distinct native trust, flow and timing inputs explicit.
    pub fn submit_inbound(
        &self,
        id: u64,
        revision: u64,
        request: &Message,
        peer: SocketAddr,
        authenticated: bool,
        active_user: Option<&str>,
        deadline: Instant,
    ) -> Result<(), SubmitError> {
        self.submit_inbound_with_generation(
            id,
            revision,
            request,
            peer,
            authenticated,
            active_user,
            deadline,
            self.generation()?,
        )
    }
    #[allow(clippy::too_many_arguments)]
    pub fn submit_inbound_with_generation(
        &self,
        id: u64,
        revision: u64,
        request: &Message,
        peer: SocketAddr,
        authenticated: bool,
        active_user: Option<&str>,
        deadline: Instant,
        generation: Arc<Generation>,
    ) -> Result<(), SubmitError> {
        self.submit_registered(
            id,
            revision,
            request,
            peer,
            authenticated,
            active_user,
            deadline,
            generation,
            None,
        )
    }
    #[allow(clippy::too_many_arguments)]
    pub fn submit_registered(
        &self,
        id: u64,
        revision: u64,
        request: &Message,
        peer: SocketAddr,
        authenticated: bool,
        active_user: Option<&str>,
        deadline: Instant,
        generation: Arc<Generation>,
        resume: Option<ParkingResume>,
    ) -> Result<(), SubmitError> {
        self.submit_registered_route(
            id,
            revision,
            request,
            peer,
            authenticated,
            active_user,
            deadline,
            generation,
            resume.map_or(Route::Incoming, Route::Resume),
        )
    }

    /// Authorize an additional live branch using the transaction's pinned policy.
    /// The owner must recheck transaction and registration revisions before commit.
    #[allow(clippy::too_many_arguments)]
    pub fn submit_live_fork(
        &self,
        id: u64,
        revision: u64,
        request: &Message,
        peer: SocketAddr,
        authenticated: bool,
        active_user: Option<&str>,
        deadline: Instant,
        generation: Arc<Generation>,
        registration_revision: u64,
    ) -> Result<(), SubmitError> {
        if registration_revision == 0 || !generation.has_live_fork_policy() {
            return Err(SubmitError::Invalid);
        }
        self.submit_registered_route(
            id,
            revision,
            request,
            peer,
            authenticated,
            active_user,
            deadline,
            generation,
            Route::LiveFork(registration_revision),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn submit_registered_route(
        &self,
        id: u64,
        revision: u64,
        request: &Message,
        peer: SocketAddr,
        authenticated: bool,
        active_user: Option<&str>,
        deadline: Instant,
        generation: Arc<Generation>,
        route: Route,
    ) -> Result<(), SubmitError> {
        self.check_generation(&generation)?;
        let now = Instant::now();
        if let Route::Resume(p) = &route
            && (p.expires < deadline
                || (p.late_fork
                    && (!generation.has_late_fork_policy()
                        || !matches!(p.cause, Trigger::Registration)))
                || p.expires.saturating_duration_since(now) > Duration::from_secs(30)
                || p.registration_revision == 0
                || p.saved.is_some() != generation.has_deferred_policy()
                || p.saved.as_ref().is_some_and(|s| {
                    s.state.len() > 256 || s.schema != generation.init.state_schema
                }))
        {
            return Err(SubmitError::Invalid);
        }
        if deadline <= now {
            return Err(SubmitError::Expired);
        }
        if deadline.saturating_duration_since(now) > Duration::from_secs(32)
            || id == 0
            || revision == 0
            || peer != self.upstream
            || !authenticated
        {
            return Err(SubmitError::Invalid);
        }
        let StartLine::Request { method, uri } = request.start_line() else {
            return Err(SubmitError::Invalid);
        };
        if method != "INVITE" {
            return Err(SubmitError::Invalid);
        }
        let parsed = SipUri::parse(uri).map_err(|_| SubmitError::Invalid)?;
        let user = parsed.user.ok_or(SubmitError::Invalid)?;
        if parsed.scheme != "sip"
            || !parsed.host.eq_ignore_ascii_case(&self.domain)
            || parsed.port.is_some()
            || parsed.query.is_some()
            || parsed.parameters().next().is_some()
            || user.is_empty()
            || user.len() > 128
            || !user
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.+".contains(&b))
            || active_user != Some(user)
            || (matches!(route, Route::LiveFork(_))
                && uri != &format!("sip:{user}@{}", self.domain))
        {
            return Err(SubmitError::Invalid);
        }
        self.enqueue(Job {
            trace: ksip_observe::trace::Context::from_message(request),
            id,
            revision,
            deadline,
            method: "INVITE",
            uri: format!("sip:{user}@{}", self.domain),
            route,
            generation,
        })
    }
    /// Submit only after native authentication and an unambiguous configured
    /// mobile/device lookup has established there is no live WS flow. The
    /// caller rechecks the exact user, tenant, inactivity and transaction at commit.
    #[allow(clippy::too_many_arguments)] // Keep native identity and trust attestations explicit.
    pub fn submit_offline_inbound(
        &self,
        id: u64,
        revision: u64,
        request: &Message,
        peer: SocketAddr,
        authenticated: bool,
        offline: Option<OfflineMobile<'_>>,
        deadline: Instant,
    ) -> Result<(), SubmitError> {
        self.submit_offline_inbound_with_generation(
            id,
            revision,
            request,
            peer,
            authenticated,
            offline,
            deadline,
            self.generation()?,
        )
    }
    #[allow(clippy::too_many_arguments)]
    pub fn submit_offline_inbound_with_generation(
        &self,
        id: u64,
        revision: u64,
        request: &Message,
        peer: SocketAddr,
        authenticated: bool,
        offline: Option<OfflineMobile<'_>>,
        deadline: Instant,
        generation: Arc<Generation>,
    ) -> Result<(), SubmitError> {
        self.submit_parking(
            id,
            revision,
            request,
            peer,
            authenticated,
            offline,
            deadline,
            generation,
            None,
        )
    }
    #[allow(clippy::too_many_arguments)]
    pub fn submit_parking(
        &self,
        id: u64,
        revision: u64,
        request: &Message,
        peer: SocketAddr,
        authenticated: bool,
        offline: Option<OfflineMobile<'_>>,
        deadline: Instant,
        generation: Arc<Generation>,
        registration_revision: Option<u64>,
    ) -> Result<(), SubmitError> {
        self.check_generation(&generation)?;
        if generation.has_deferred_policy() && registration_revision.is_none() {
            return Err(SubmitError::Invalid);
        }
        let now = Instant::now();
        if deadline <= now {
            return Err(SubmitError::Expired);
        }
        if deadline.saturating_duration_since(now) > Duration::from_secs(32)
            || id == 0
            || revision == 0
            || peer != self.upstream
            || !authenticated
        {
            return Err(SubmitError::Invalid);
        }
        let mobile = offline.ok_or(SubmitError::Invalid)?;
        let tenant = mobile.tenant;
        let user = mobile.sip_user;
        if tenant.is_empty()
            || tenant.len() > 128
            || !tenant
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
            || user.len() > 128
            || !user
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.+".contains(&b))
            || user
                .strip_prefix("m-")
                .and_then(|s| s.strip_suffix(&format!(".{tenant}")))
                .is_none_or(str::is_empty)
        {
            return Err(SubmitError::Invalid);
        }
        let StartLine::Request { method, uri } = request.start_line() else {
            return Err(SubmitError::Invalid);
        };
        if method != "INVITE" || uri != &format!("sip:{user}@{}", self.domain) {
            return Err(SubmitError::Invalid);
        }
        self.enqueue(Job {
            trace: ksip_observe::trace::Context::from_message(request),
            id,
            revision,
            deadline,
            method: "INVITE",
            uri: uri.clone(),
            route: Route::Offline(registration_revision),
            generation,
        })
    }
    fn enqueue(&self, job: Job) -> Result<(), SubmitError> {
        let id = job.id;
        let mut pending = self.pending.try_lock().map_err(|_| SubmitError::Busy)?;
        if pending.contains(&id) {
            return Err(SubmitError::Duplicate);
        }
        if pending.len() >= self.capacity {
            return Err(SubmitError::Busy);
        }
        pending.insert(id);
        match self
            .sender
            .as_ref()
            .ok_or(SubmitError::Unavailable)?
            .try_send(job)
        {
            Ok(()) => Ok(()),
            Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => {
                pending.remove(&id);
                Err(SubmitError::Busy)
            }
        }
    }
    /// Owner must still validate revision and deadline when applying the result.
    pub fn try_recv(&self) -> Option<Completion> {
        self.try_recv_parking().map(|(mut result, saved)| {
            // Ordinary routing cannot consume a typed wait grant.
            result.allow &= saved.is_none();
            result
        })
    }
    pub fn try_recv_parking(&self) -> Option<(Completion, Option<Continuation>)> {
        let item = self.receiver.try_recv().ok()?;
        let mut pending = self.pending.lock().ok()?;
        pending.remove(&item.completion.id);
        let allow = item.completion.allow && Instant::now() < item.deadline;
        let completion = Completion {
            allow,
            ..item.completion
        };
        Some((completion, if allow { item.saved } else { None }))
    }
}
impl Drop for PolicyWorker {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        self.sender.take();
        for thread in self.threads.drain(..) {
            let _ = thread.join();
        }
    }
}
fn evaluate(policy: &Policy, job: &Job) -> Option<Grant> {
    if !policy.grant {
        return None;
    }
    let inbound = !matches!(job.route, Route::Outgoing);
    let request = Request {
        metadata: Metadata {
            method: job.method.into(),
            request_uri: job.uri.clone(),
            source_address: String::new(),
            listener: if matches!(job.route, Route::Offline(_)) {
                "pbx-offline".into()
            } else if inbound {
                "pbx-inbound".into()
            } else {
                String::new()
            },
            protocol: if inbound {
                Transport::Udp
            } else {
                Transport::Ws
            },
            transaction_id: None,
            revision: job.revision,
        },
        headers: vec![],
        body: vec![],
    };
    let expected = if inbound { &job.uri } else { &policy.target };
    let runtime = job.generation.legacy_runtime()?;
    let init = &job.generation.init;
    let started = Instant::now();
    let result = runtime.invoke_for_proxy(init, request);
    job.trace.emit(
        if result.is_err() {
            "ksip.wasm.failed"
        } else {
            "ksip.wasm.invoke"
        },
        ksip_observe::trace::Facts {
            transaction: job.id,
            generation: job.generation.id,
            revision: job.revision,
            elapsed: started.elapsed(),
            ..Default::default()
        },
    );
    if !matches!(result, Ok(Ok(Decision::Relay(target))) if target.uri == *expected && target.listener.is_none())
        || Instant::now() >= job.deadline
    {
        return None;
    }
    if let Route::LiveFork(registration_revision) = &job.route {
        let input = Admission {
            generation: job.generation.id,
            request_uri: job.uri.clone(),
            revision: job.revision,
            registration_revision: *registration_revision,
        };
        return matches!(
            runtime.authorize_live_fork(init, &input),
            Ok(Resolution::Append)
        )
        .then_some(Grant::Allow);
    }
    if !runtime.has_deferred_policy() {
        return Some(Grant::Allow);
    }
    match &job.route {
        Route::Offline(revision) => {
            let input = Admission {
                generation: job.generation.id,
                request_uri: job.uri.clone(),
                revision: job.revision,
                registration_revision: (*revision)?,
            };
            runtime.admit_deferred(init, &input).ok()?.map(Grant::Defer)
        }
        Route::Resume(proof) => {
            let input = RegistrationEvent {
                generation: job.generation.id,
                request_uri: job.uri.clone(),
                revision: job.revision,
                registration_revision: proof.registration_revision,
                cause: proof.cause,
                remaining_ms: proof
                    .expires
                    .checked_duration_since(Instant::now())?
                    .as_millis()
                    .try_into()
                    .ok()?,
                saved: proof.saved.clone()?,
            };
            if !matches!(
                runtime.resume_deferred(init, &input),
                Ok(Resolution::Append)
            ) {
                return None;
            }
            if proof.late_fork {
                let event = RegistrationEvent {
                    remaining_ms: proof
                        .expires
                        .checked_duration_since(Instant::now())?
                        .as_millis()
                        .try_into()
                        .ok()?,
                    ..input
                };
                if Instant::now() >= job.deadline
                    || !matches!(
                        runtime.authorize_late_fork(init, &event),
                        Ok(Resolution::Append)
                    )
                {
                    return None;
                }
            }
            Some(Grant::Allow)
        }
        Route::Incoming | Route::Outgoing => Some(Grant::Allow),
        Route::LiveFork(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ksip_sip::ParseLimits;

    #[test]
    #[ignore = "requires benchmarks/asbc/access Rust component"]
    fn feature_policy_is_bounded_pinned_and_requires_exact_grant() {
        let bytes = std::fs::read(std::env::var_os("KSIP_FEATURE_COMPONENT").unwrap()).unwrap();
        let runtime = Arc::new(Runtime::compile(&bytes).unwrap());
        let init = Arc::new(Initialization {
            generation: 1,
            config_json: b"{}".to_vec(),
            config_digest: "fixture".into(),
            state_schema: 1,
        });
        let make = |upstream, grant| {
            PolicyWorker::new(Config {
                runtime: runtime.clone(),
                initialization: init.clone(),
                workers: 1,
                capacity: 1,
                domain: "local.sip".into(),
                upstream,
                grant,
            })
            .unwrap()
        };
        let worker = make("127.0.0.1:5090".parse().unwrap(), true);
        let pinned = worker.generation().unwrap();
        let next = Generation::stage(&bytes, &init, 2).unwrap();
        worker.set_generation(next).unwrap();
        let deadline = || Instant::now() + Duration::from_secs(1);
        for bad in [
            "sip:m-alice@other.invalid",
            "sip:m-alice@local.sip:5090",
            "sip:m-alice@local.sip;transport=udp",
            "sip:m-alice@local.sip?secret=value",
            "sip:m+alice@local.sip",
        ] {
            assert_eq!(
                worker.submit_feature(1, 7, bad, deadline(), pinned.clone()),
                Err(SubmitError::Invalid)
            );
        }
        let submit = |id, uri: &str| worker.submit_feature(id, 7, uri, deadline(), pinned.clone());
        submit(1, "sip:m-alice@local.sip").unwrap();
        assert_eq!(
            submit(1, "sip:m-alice@local.sip"),
            Err(SubmitError::Duplicate)
        );
        assert_eq!(
            submit(2, "sip:m-alice.blue@local.sip"),
            Err(SubmitError::Busy)
        );
        assert!(output(&worker).allow);
        submit(2, "sip:m-alice.blue@local.sip").unwrap();
        assert!(output(&worker).allow);
        submit(3, "sip:other@local.sip").unwrap();
        assert!(
            !output(&worker).allow,
            "an application denial must fail closed"
        );
        for worker in [
            make("127.0.0.1:5091".parse().unwrap(), true),
            make("127.0.0.1:5090".parse().unwrap(), false),
        ] {
            worker
                .submit_feature(
                    1,
                    1,
                    "sip:m-alice@local.sip",
                    deadline(),
                    worker.generation().unwrap(),
                )
                .unwrap();
            assert!(
                !output(&worker).allow,
                "wrong route or missing host grant must fail closed"
            );
        }
    }

    fn message(method: &str, uri: &str) -> Message {
        Message::parse_datagram(format!("{method} {uri} SIP/2.0\r\nVia: SIP/2.0/WS client.invalid;branch=z9hG4bK-test\r\nFrom: <sip:a@local.sip>;tag=1\r\nTo: <sip:a@local.sip>\r\nCall-ID: synthetic\r\nCSeq: 1 REGISTER\r\nContact: <sip:a@client.invalid;pn-token=synthetic>\r\nX-Authorization-JWT: synthetic-secret\r\nContent-Length: 4\r\n\r\nbody").as_bytes(), &ParseLimits::default()).unwrap()
    }
    fn output(worker: &PolicyWorker) -> Completion {
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            if let Some(result) = worker.try_recv() {
                return result;
            }
            assert!(Instant::now() < deadline, "policy worker timed out");
            std::thread::yield_now();
        }
    }
    #[test]
    #[ignore = "requires components from lab/parking/build-generations.sh"]
    fn live_fork_requires_both_grants_and_preserves_exports() {
        let dir =
            std::path::PathBuf::from(std::env::var_os("KSIP_PARKING_GENERATION_OUTPUT").unwrap());
        let init = Initialization {
            generation: 1,
            config_json: b"{}".to_vec(),
            config_digest: "fixture".into(),
            state_schema: 1,
        };
        let stage = |name: &str, id| {
            Generation::stage(
                &std::fs::read(dir.join(format!("{name}.wasm"))).unwrap(),
                &init,
                id,
            )
            .unwrap()
        };
        let allow = stage("typed-live-allow", 1);
        let deny = stage("typed-live-deny", 2);
        let trap = stage("typed-live-trap", 3);
        let late = stage("typed-fork-allow", 4);
        let deferred = stage("typed-allow", 5);
        let worker = PolicyWorker::new(Config {
            runtime: Arc::new(
                Runtime::compile(&std::fs::read(dir.join("typed-live-allow.wasm")).unwrap())
                    .unwrap(),
            ),
            initialization: Arc::new(init),
            workers: 1,
            capacity: 4,
            domain: "local.sip".into(),
            upstream: "127.0.0.1:5090".parse().unwrap(),
            grant: true,
        })
        .unwrap();
        assert_eq!(
            worker.set_generation(late.clone()),
            Err(SubmitError::Invalid)
        );
        assert_eq!(worker.set_generation(deferred), Err(SubmitError::Invalid));
        let request = message("INVITE", "sip:m-alice.blue@local.sip");
        let peer = "127.0.0.1:5090".parse().unwrap();
        let deadline = || Instant::now() + Duration::from_secs(3);
        for (id, generation, expected) in
            [(1, allow.clone(), true), (2, deny, false), (3, trap, false)]
        {
            worker
                .submit_live_fork(
                    id,
                    7,
                    &request,
                    peer,
                    true,
                    Some("m-alice.blue"),
                    deadline(),
                    generation,
                    9,
                )
                .unwrap();
            let timeout = deadline();
            let (completion, saved) = loop {
                if let Some(result) = worker.try_recv_parking() {
                    break result;
                }
                assert!(Instant::now() < timeout, "policy worker timed out");
                std::thread::yield_now();
            };
            assert_eq!(
                completion,
                Completion {
                    id,
                    revision: 7,
                    allow: expected
                }
            );
            assert!(saved.is_none());
        }
        assert_eq!(
            worker.submit_live_fork(
                4,
                7,
                &request,
                peer,
                true,
                Some("m-alice.blue"),
                deadline(),
                late,
                9
            ),
            Err(SubmitError::Invalid)
        );
        assert_eq!(
            worker.submit_live_fork(
                4,
                7,
                &request,
                peer,
                true,
                Some("m-alice.blue"),
                deadline(),
                allow.clone(),
                0
            ),
            Err(SubmitError::Invalid)
        );
        assert_eq!(
            worker.submit_live_fork(
                4,
                7,
                &request,
                peer,
                false,
                Some("m-alice.blue"),
                deadline(),
                allow.clone(),
                9
            ),
            Err(SubmitError::Invalid)
        );
        let noncanonical = message("INVITE", "sip:m-alice.blue@LOCAL.SIP");
        assert_eq!(
            worker.submit_live_fork(
                4,
                7,
                &noncanonical,
                peer,
                true,
                Some("m-alice.blue"),
                deadline(),
                allow,
                9
            ),
            Err(SubmitError::Invalid)
        );
    }
    #[test]
    #[ignore = "requires the two test components from lab/parking/build-generations.sh"]
    fn queued_offline_decision_uses_explicit_immutable_generation() {
        let allow = std::fs::read(std::env::var_os("KSIP_PARK_ALLOW_COMPONENT").unwrap()).unwrap();
        let deny = std::fs::read(std::env::var_os("KSIP_PARK_DENY_COMPONENT").unwrap()).unwrap();
        let init = Initialization {
            generation: 1,
            config_json: b"{}".to_vec(),
            config_digest: "fixture".into(),
            state_schema: 1,
        };
        let old = Generation::stage(&allow, &init, 1).unwrap();
        let new = Generation::stage(&deny, &init, 2).unwrap();
        let worker = PolicyWorker::new(Config {
            runtime: Arc::new(Runtime::compile(&allow).unwrap()),
            initialization: Arc::new(init),
            workers: 1,
            capacity: 4,
            domain: "local.sip".into(),
            upstream: "127.0.0.1:5090".parse().unwrap(),
            grant: true,
        })
        .unwrap();
        worker.set_generation(old.clone()).unwrap();
        worker.set_generation(new.clone()).unwrap();
        let request = message("INVITE", "sip:m-alice.blue@local.sip");
        let submit = |id, generation| {
            worker
                .submit_offline_inbound_with_generation(
                    id,
                    1,
                    &request,
                    "127.0.0.1:5090".parse().unwrap(),
                    true,
                    Some(OfflineMobile {
                        sip_user: "m-alice.blue",
                        tenant: "blue",
                    }),
                    Instant::now() + Duration::from_secs(3),
                    generation,
                )
                .unwrap()
        };
        submit(1, old);
        assert!(
            output(&worker).allow,
            "old admitted event must retain old decision"
        );
        submit(2, new);
        assert!(
            !output(&worker).allow,
            "new events must observe the activated policy"
        );
    }
    #[test]
    #[ignore = "requires the test component built by lab/ws-upstream-policy/build.sh"]
    fn real_component_policy_is_scoped_and_bounded() {
        let path = std::env::var_os("KSIP_WS_POLICY_COMPONENT").expect("component path required");
        let bytes = std::fs::read(path).unwrap();
        let runtime = Arc::new(Runtime::compile(&bytes).unwrap());
        let init = Arc::new(Initialization {
            generation: 1,
            config_json: b"{}".to_vec(),
            config_digest: "fixture".into(),
            state_schema: 1,
        });
        let target: SocketAddr = std::env::var("KSIP_WS_POLICY_EXPECT_TARGET")
            .unwrap_or_else(|_| "127.0.0.1:5090".into())
            .parse()
            .unwrap();
        let make = |upstream, grant| {
            PolicyWorker::new(Config {
                runtime: Arc::clone(&runtime),
                initialization: Arc::clone(&init),
                workers: 1,
                capacity: 1,
                domain: "local.sip".into(),
                upstream,
                grant,
            })
            .unwrap()
        };
        let worker = make(target, true);
        let input = message("REGISTER", "sip:local.sip");
        let deadline = || Instant::now() + Duration::from_secs(2);
        worker.submit(1, 7, &input, deadline()).unwrap();
        assert_eq!(
            worker.submit(1, 7, &input, deadline()),
            Err(SubmitError::Duplicate)
        );
        assert_eq!(
            worker.submit(2, 7, &input, deadline()),
            Err(SubmitError::Busy)
        );
        assert_eq!(
            output(&worker),
            Completion {
                id: 1,
                revision: 7,
                allow: true
            }
        );
        assert_eq!(
            worker.submit(2, 8, &message("INVITE", "sip:local.sip"), deadline()),
            Err(SubmitError::Invalid)
        );
        assert_eq!(
            worker.submit(2, 8, &message("REGISTER", "sip:other.invalid"), deadline()),
            Err(SubmitError::Invalid)
        );
        assert_eq!(
            worker.submit(
                2,
                8,
                &message("REGISTER", "sip:local.sip;transport=udp"),
                deadline()
            ),
            Err(SubmitError::Invalid)
        );
        assert_eq!(
            worker.submit(2, 8, &input, Instant::now()),
            Err(SubmitError::Expired)
        );
        worker
            .submit(3, 8, &input, Instant::now() + Duration::from_millis(10))
            .unwrap();
        std::thread::sleep(Duration::from_millis(30));
        assert!(!output(&worker).allow);
        let invite = message("INVITE", "sip:1002@local.sip");
        worker.submit(6, 11, &invite, deadline()).unwrap();
        assert_eq!(
            output(&worker),
            Completion {
                id: 6,
                revision: 11,
                allow: true
            }
        );
        for uri in [
            "sip:1002@other.invalid",
            "sip:1002@local.sip:5060",
            "sip:1002@local.sip;transport=udp",
            "sip:1002@local.sip?x=y",
            "sip:local.sip",
        ] {
            assert_eq!(
                worker.submit(7, 12, &message("INVITE", uri), deadline()),
                Err(SubmitError::Invalid)
            );
        }
        assert_eq!(
            worker.submit(7, 12, &message("BYE", "sip:1002@local.sip"), deadline()),
            Err(SubmitError::Invalid)
        );
        worker
            .submit_inbound(10, 15, &invite, target, true, Some("1002"), deadline())
            .unwrap();
        assert_eq!(
            output(&worker),
            Completion {
                id: 10,
                revision: 15,
                allow: true
            }
        );
        for (id, alias) in [(20, "e2e.target"), (21, "m-e2e.mobile")] {
            let request = message("INVITE", &format!("sip:{alias}@local.sip"));
            worker
                .submit_inbound(id, 15, &request, target, true, Some(alias), deadline())
                .unwrap();
            assert!(output(&worker).allow);
        }
        let other_peer =
            SocketAddr::new(target.ip(), if target.port() == 5091 { 5092 } else { 5091 });
        assert_eq!(
            worker.submit_inbound(11, 15, &invite, other_peer, true, Some("1002"), deadline()),
            Err(SubmitError::Invalid)
        );
        assert_eq!(
            worker.submit_inbound(11, 15, &invite, target, false, Some("1002"), deadline()),
            Err(SubmitError::Invalid)
        );
        assert_eq!(
            worker.submit_inbound(11, 15, &invite, target, true, None, deadline()),
            Err(SubmitError::Invalid)
        );
        assert_eq!(
            worker.submit_inbound(11, 15, &invite, target, true, Some("1003"), deadline()),
            Err(SubmitError::Invalid)
        );
        assert_eq!(
            worker.submit_inbound(
                11,
                15,
                &message("INVITE", "sip:alice@local.sip"),
                target,
                true,
                Some("other"),
                deadline()
            ),
            Err(SubmitError::Invalid)
        );
        assert_eq!(
            worker.submit_inbound(
                11,
                15,
                &message("INVITE", "sip:1002@other.invalid"),
                target,
                true,
                Some("1002"),
                deadline()
            ),
            Err(SubmitError::Invalid)
        );
        assert_eq!(
            worker.submit_inbound(11, 15, &input, target, true, Some("1002"), deadline()),
            Err(SubmitError::Invalid)
        );
        worker
            .submit_inbound(
                12,
                u64::MAX,
                &invite,
                target,
                true,
                Some("1002"),
                deadline(),
            )
            .unwrap();
        assert!(
            !output(&worker).allow,
            "guest's unrelated network target must be denied"
        );
        let offline_request = message("INVITE", "sip:m-e2e.mobile.2251399624@local.sip");
        let proof = || {
            Some(OfflineMobile {
                sip_user: "m-e2e.mobile.2251399624",
                tenant: "2251399624",
            })
        };
        worker
            .submit_offline_inbound(30, 17, &offline_request, target, true, proof(), deadline())
            .unwrap();
        assert_eq!(
            output(&worker),
            Completion {
                id: 30,
                revision: 17,
                allow: true
            }
        );
        assert_eq!(
            worker.submit_offline_inbound(
                31,
                17,
                &offline_request,
                other_peer,
                true,
                proof(),
                deadline()
            ),
            Err(SubmitError::Invalid)
        );
        assert_eq!(
            worker.submit_offline_inbound(
                31,
                17,
                &offline_request,
                target,
                false,
                proof(),
                deadline()
            ),
            Err(SubmitError::Invalid)
        );
        assert_eq!(
            worker.submit_offline_inbound(31, 17, &offline_request, target, true, None, deadline()),
            Err(SubmitError::Invalid)
        );
        let wrong_tenant = Some(OfflineMobile {
            sip_user: "m-e2e.mobile.2251399624",
            tenant: "other",
        });
        assert_eq!(
            worker.submit_offline_inbound(
                31,
                17,
                &offline_request,
                target,
                true,
                wrong_tenant,
                deadline()
            ),
            Err(SubmitError::Invalid)
        );
        let wrong_alias = Some(OfflineMobile {
            sip_user: "m-other.2251399624",
            tenant: "2251399624",
        });
        assert_eq!(
            worker.submit_offline_inbound(
                31,
                17,
                &offline_request,
                target,
                true,
                wrong_alias,
                deadline()
            ),
            Err(SubmitError::Invalid)
        );
        let desktop = message("INVITE", "sip:d-e2e.mobile.2251399624@local.sip");
        let desktop_proof = Some(OfflineMobile {
            sip_user: "d-e2e.mobile.2251399624",
            tenant: "2251399624",
        });
        assert_eq!(
            worker.submit_offline_inbound(
                31,
                17,
                &desktop,
                target,
                true,
                desktop_proof,
                deadline()
            ),
            Err(SubmitError::Invalid)
        );
        let foreign = message("INVITE", "sip:m-e2e.mobile.2251399624@other.invalid");
        assert_eq!(
            worker.submit_offline_inbound(31, 17, &foreign, target, true, proof(), deadline()),
            Err(SubmitError::Invalid)
        );
        assert_eq!(
            worker.submit_offline_inbound(
                31,
                17,
                &offline_request,
                target,
                true,
                proof(),
                Instant::now()
            ),
            Err(SubmitError::Expired)
        );
        worker
            .submit_offline_inbound(
                32,
                u64::MAX,
                &offline_request,
                target,
                true,
                proof(),
                deadline(),
            )
            .unwrap();
        assert!(!output(&worker).allow);
        let wrong_target =
            SocketAddr::new(target.ip(), if target.port() == 5091 { 5092 } else { 5091 });
        let denied = make(wrong_target, true);
        denied.submit(4, 9, &input, deadline()).unwrap();
        assert!(!output(&denied).allow);
        denied.submit(8, 13, &invite, deadline()).unwrap();
        assert!(!output(&denied).allow);
        let denied = make(target, false);
        denied.submit(5, 10, &input, deadline()).unwrap();
        assert!(!output(&denied).allow);
        denied.submit(9, 14, &invite, deadline()).unwrap();
        assert!(!output(&denied).allow);
        denied
            .submit_inbound(13, 16, &invite, target, true, Some("1002"), deadline())
            .unwrap();
        assert!(!output(&denied).allow);
        denied
            .submit_offline_inbound(33, 18, &offline_request, target, true, proof(), deadline())
            .unwrap();
        assert!(!output(&denied).allow);
    }
}
