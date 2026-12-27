//! Trusted PBX offline-call host. The access owner serializes this with the
//! registrar, device store and flow registry; all network effects follow native
//! state commit and journal reservation.
mod late;
mod live;
use super::{
    mobile::{CallIntent, CommittedWake, Mobile},
    park_path,
};
use ksip::{
    access::{
        device::{DeviceEvent, Store},
        policy::{self, OfflineMobile},
        secrets::EnvSecrets,
    },
    push::publication::Outcome,
    ws_access::Registry,
    ws_upstream::{Coordinator, Event},
};
use ksip_observe::trace::{Binding, Context as Trace, Facts};
use ksip_registrar::Registrar;
use ksip_sip::{Message, ParseLimits, SipUri, StartLine};
use ksip_transaction::{
    Action, Config, Engine, RouteDecision, TransactionId,
    deferred::Identity,
    flow::{Endpoint, FlowId, ReliableTransport, Send},
};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};

pub struct Context<'a> {
    pub calls: Option<&'a super::call_path::CallPath>,
    pub wall: u64,
    pub upstream: &'a Coordinator,
    pub flows: &'a Registry,
    pub devices: &'a mut Store,
    pub registrar: &'a mut Registrar,
    pub mobile: &'a mut Mobile,
}
#[derive(Clone)]
struct Account {
    sip_user: String,
    tenant: String,
    alias: String,
}
enum Target {
    Offline(DeviceEvent),
    Live(Box<live::Pair>),
    NoInvite,
}
struct Pending {
    trace: Trace,
    engine: Engine,
    generation: Arc<ksip::generation::Generation>,
    transaction: TransactionId,
    revision: u64,
    target: Target,
    // A sibling can disconnect after this device. Its removal advances the
    // AoR revision without changing the selected device's inactive proof.
    registration_baseline: u64,
    identity: Identity,
    caller: String,
    deadline_ms: u64,
    waiting: bool,
}
/// The policy worker holds the immutable generation. The owner holds only
/// the exact binding proof to recheck, never a guest resource or socket.
struct PendingResume {
    parked: u64,
    revision: u64,
    deadline_ms: u64,
    fingerprint: String,
    device: DeviceEvent,
    flow: std::num::NonZeroU64,
    baseline: Option<DeviceEvent>,
    endpoint: Endpoint,
    allow_siblings: bool,
}
/// The journal owns deduplication across restarts. Consume the first
/// terminal event once here even if a later completion contradicts it.
enum WakeDelivery {
    Pending(String),
    Attempted,
}
#[derive(PartialEq, Eq, Debug)]
enum WakeFailure {
    Unsent,
    NoTargets,
}
fn settle_wake(
    wake: &mut Option<WakeDelivery>,
    key: &str,
    outcome: Outcome,
) -> Option<WakeFailure> {
    if !matches!(wake, Some(WakeDelivery::Pending(id)) if id == key) {
        return None;
    }
    match outcome {
        Outcome::Queued => None,
        Outcome::Completed | Outcome::Unknown | Outcome::NoTargets => {
            // A lost reply may still wake the handset. Preserve the original
            // deadline and never retry. An accepted event needs teardown.
            *wake = Some(WakeDelivery::Attempted);
            (outcome == Outcome::NoTargets).then_some(WakeFailure::NoTargets)
        }
        Outcome::Expired | Outcome::JournalFailed | Outcome::NotQueued | Outcome::Suppressed => {
            *wake = None;
            Some(WakeFailure::Unsent)
        }
    }
}

struct Call {
    trace: Trace,
    generation_id: u64,
    tenant: String,
    aor: String,
    call_id: String,
    wake: Option<WakeDelivery>,
    // Keyed by native wait ID. Retain only until the wait is closed.
    saved: Option<ksip_runtime::Continuation>,
    deadline_ms: u64,
    endpoint: Option<Endpoint>,
    ws_face: Option<String>,
    ws_alias: Option<String>,
    pbx_alias: Option<String>,
    second: Option<late::Leg>,
    cancel: bool,
}
pub struct ParkHost {
    path: park_path::Path<ksip::generation::Generation>,
    policy: policy::PolicyWorker,
    generation: Arc<ksip::generation::Generation>,
    accounts: Vec<Account>,
    devices: BTreeMap<u64, DeviceEvent>,
    ordinary: BTreeMap<u64, u64>,
    pending: BTreeMap<u64, Pending>,
    resumes: BTreeMap<u64, PendingResume>,
    late: BTreeMap<u64, late::Watch>,
    late_jobs: BTreeMap<u64, late::Pending>,
    #[cfg(test)]
    held_late: Option<policy::Completion>,
    calls: BTreeMap<u64, Call>,
    cancel_effects: BTreeSet<String>,
    next: u64,
    max: usize,
    domain: String,
    parking_host: String,
    advertised: SocketAddr,
    ws_advertised: Option<SocketAddr>,
    wss_advertised: Option<SocketAddr>,
    pbx: SocketAddr,
    push_timeout: Duration,
}
impl ParkHost {
    #[cfg(test)]
    pub(super) fn test_resource_counts(&self) -> [usize; 9] {
        let [entries, fingerprints, generations] = self.path.test_resource_counts();
        let held_without_job = self
            .held_late
            .as_ref()
            .is_some_and(|done| !self.late_jobs.contains_key(&done.id));
        [
            self.pending.len(),
            self.resumes.len(),
            self.late.len(),
            self.late_jobs.len() + usize::from(held_without_job),
            self.calls.len(),
            self.cancel_effects.len(),
            entries,
            fingerprints,
            generations,
        ]
    }

    pub fn new(
        config: &ksip_config::Config,
        _secret: &EnvSecrets,
        runtime: Arc<ksip_runtime::Runtime>,
        initialization: Arc<ksip_runtime::Initialization>,
    ) -> Result<Option<Self>, &'static str> {
        let access = config.access.as_ref().ok_or("missing access profile")?;
        let Some(push) = access.push.as_ref() else {
            return Ok(None);
        };
        let generation = ksip::generation::Generation::new(runtime.clone(), initialization.clone());
        let policy = policy::PolicyWorker::new(policy::Config {
            runtime,
            initialization: initialization.clone(),
            workers: config.workers,
            capacity: config.queue_capacity,
            domain: config.domain.clone(),
            upstream: access.upstream,
            grant: true,
        })
        .map_err(|_| "offline policy unavailable")?;
        policy
            .set_generation(generation.clone())
            .map_err(|_| "offline generation unavailable")?;
        let mut path =
            park_path::Path::new(access.pending_capacity).map_err(|_| "invalid park capacity")?;
        if access.hide_via_topology {
            path = path.with_via_privacy(access.advertised);
        }
        Ok(Some(Self {
            path,
            policy,
            generation,
            accounts: access
                .accounts
                .iter()
                .filter(|a| a.sip_user.starts_with("m-"))
                .map(|a| Account {
                    sip_user: a.sip_user.clone(),
                    tenant: a.tenant_code.clone(),
                    alias: a.upstream_username.clone(),
                })
                .collect(),
            devices: BTreeMap::new(),
            ordinary: BTreeMap::new(),
            pending: BTreeMap::new(),
            resumes: BTreeMap::new(),
            late: BTreeMap::new(),
            late_jobs: BTreeMap::new(),
            #[cfg(test)]
            held_late: None,
            calls: BTreeMap::new(),
            cancel_effects: BTreeSet::new(),
            next: 1,
            max: access.pending_capacity,
            domain: config.domain.clone(),
            parking_host: push.parking_host.clone(),
            advertised: access.advertised,
            ws_advertised: access.ws_advertised,
            wss_advertised: access.wss_advertised,
            pbx: access.upstream,
            push_timeout: Duration::from_millis(push.timeout_ms),
        }))
    }
    /// Install only the already validated legacy generation on the access owner.
    /// Queued jobs and parked calls retain their previous immutable leases.
    pub fn set_generation(
        &mut self,
        generation: Arc<ksip::generation::Generation>,
    ) -> Result<(), &'static str> {
        self.policy
            .set_generation(generation.clone())
            .map_err(|_| "offline generation rejected")?;
        self.generation = generation;
        Ok(())
    }
    pub fn live_generations(&self) -> Vec<u64> {
        let mut ids = self.path.live_generations();
        for pending in self.pending.values() {
            ids.extend(pending.engine.live_generations());
        }
        ids.sort_unstable();
        ids.dedup();
        ids
    }
    /// Events are observed only after the registrar and device-store commit.
    pub fn observe(&mut self, event: &Event) {
        match event {
            Event::Committed {
                sip_user,
                tenant,
                device: Some(device),
                ..
            } => {
                if accepts_event(&self.devices, device, self.max)
                    && self.accounts.iter().any(|a| {
                        a.sip_user == *sip_user
                            && a.tenant == *tenant
                            && a.tenant == device.tenant
                            && device.aor == format!("sip:{}@{}", a.alias, self.domain)
                    })
                {
                    self.ordinary.remove(&device.device.get().get());
                    self.devices
                        .insert(device.device.get().get(), device.clone());
                }
            }
            Event::Disconnected { devices, .. } => {
                for device in devices {
                    self.ordinary.remove(&device.device.get().get());
                }
                record_disconnected(
                    &mut self.devices,
                    &self.accounts,
                    &self.domain,
                    self.max,
                    devices,
                );
            }
            _ => {}
        }
    }
    /// Classify committed registrations only after mobile authorization. A wake,
    /// decline or failed authorization can never trigger an offline lookup race.
    pub fn observe_registration(&mut self, event: &Event, ordinary: bool) {
        self.observe(event);
        if let Event::Committed {
            device: Some(device),
            ..
        } = event
        {
            let key = device.device.get().get();
            if ordinary && device.active && self.devices.get(&key) == Some(device) {
                self.ordinary.insert(key, device.revision);
                for watch in self.late.values_mut() {
                    watch.notify(device);
                }
            } else {
                self.ordinary.remove(&key);
            }
        }
    }
    fn account(&self, message: &Message) -> Option<ParkingTarget<'_>> {
        target_account(
            &self.accounts,
            self.advertised,
            &self.parking_host,
            &self.domain,
            message,
        )
    }
    fn canonical(&self, message: &Message, alias: &str) -> Result<Message, &'static str> {
        let bytes = message.serialize();
        let end = bytes
            .windows(2)
            .position(|v| v == b"\r\n")
            .ok_or("invalid request")?;
        let mut replacement = format!("INVITE sip:{alias}@{} SIP/2.0", self.domain).into_bytes();
        replacement.extend_from_slice(&bytes[end..]);
        Message::parse_datagram(&replacement, &ParseLimits::default())
            .map_err(|_| "invalid request")
    }
    fn send_pbx(ctx: &Context<'_>, actions: Vec<Action>) -> Result<(), &'static str> {
        for action in actions {
            match action {
                Action::Send { bytes, .. } => {
                    let message = Message::parse_datagram(&bytes, &ParseLimits::default())
                        .map_err(|_| "invalid native SIP")?;
                    ctx.upstream
                        .send_proxy(&message)
                        .map_err(|_| "PBX send failed")?;
                }
                Action::Route { .. } => {}
                _ => return Err("unsupported native effect"),
            }
        }
        Ok(())
    }
    fn send_path(
        &mut self,
        ctx: &Context<'_>,
        id: u64,
        actions: Vec<Action>,
    ) -> Result<(), &'static str> {
        for action in actions {
            let Action::Send { peer, bytes } = action else {
                return Err("unsupported parked effect");
            };
            match self
                .path
                .resolve_send(id, peer, bytes)
                .map_err(|_| "missing parked owner")?
            {
                Send::Datagram { peer, bytes } if peer == self.pbx => {
                    let mut m = Message::parse_datagram(&bytes, &ParseLimits::default())
                        .map_err(|_| "invalid native SIP")?;
                    m = map_pbx_response(&self.path, &mut self.calls, self.advertised, id, m)?;
                    ctx.upstream.send_proxy(&m).map_err(|_| "PBX send failed")?;
                }
                Send::Reliable {
                    endpoint:
                        Endpoint::Reliable {
                            id,
                            peer,
                            transport,
                        },
                    bytes,
                } => {
                    let flow = ctx
                        .flows
                        .flow(std::num::NonZeroU64::new(id.get()).ok_or("invalid flow")?)
                        .ok_or("closed flow")?;
                    let expected = if flow.secure {
                        ReliableTransport::Wss
                    } else {
                        ReliableTransport::Ws
                    };
                    if flow.peer != peer || transport != expected {
                        return Err("stale flow");
                    }
                    ctx.flows
                        .send(flow.id, bytes)
                        .map_err(|_| "WS send failed")?;
                }
                _ => return Err("invalid parked endpoint"),
            }
        }
        Ok(())
    }
    /// Resolve only an exact host-issued alias against the native dialog's
    /// pinned endpoint, tags, CSeq and lifetime, before rewriting its URI.
    fn restore_dialog(
        &self,
        message: &Message,
        endpoint: Endpoint,
        now_ms: u64,
    ) -> Result<Option<Message>, &'static str> {
        restore_parked_dialog(
            &self.path,
            &self.calls,
            self.pbx,
            self.advertised,
            message,
            endpoint,
            now_ms,
        )
    }
    /// Returns false only when the packet belongs to another access call path.
    pub fn receive(
        &mut self,
        ctx: &mut Context<'_>,
        message: Message,
        endpoint: Endpoint,
        start: Instant,
        now_ms: u64,
    ) -> Result<bool, &'static str> {
        if let Some((id, outcome)) = self
            .path
            .receive(message.clone(), endpoint, now_ms)
            .map_err(|_| "ambiguous parked call")?
        {
            if matches!(message.start_line(),StartLine::Request{method,..} if method=="CANCEL")
                && let Some(call) = self.calls.get(&id)
            {
                call.trace.emit(
                    "ksip.deferred.cancel_received",
                    Facts {
                        generation: call.generation_id,
                        wait: id,
                        ..Facts::default()
                    },
                );
            }
            self.send_path(ctx, id, outcome.actions)?;
            return Ok(true);
        }
        if let Some(mapped) = self.restore_dialog(&message, endpoint, now_ms)? {
            let (id, outcome) = self
                .path
                .receive(mapped, endpoint, now_ms)
                .map_err(|_| "ambiguous parked call")?
                .ok_or("parked dialog correlation failed")?;
            self.send_path(ctx, id, outcome.actions)?;
            return Ok(true);
        }
        if self.path.owns_message(&message) {
            return Ok(true);
        }
        let mut matches = self.pending.iter().filter_map(|(id, p)| {
            p.engine
                .is_correlated_endpoint(&message, endpoint)
                .then_some(*id)
        });
        if let Some(id) = matches.next() {
            if matches.next().is_some() {
                return Err("ambiguous pending call");
            }
            let pending = self.pending.get_mut(&id).ok_or("missing pending call")?;
            let out = pending.engine.receive_endpoint(message, endpoint, now_ms);
            Self::send_pbx(ctx, out.actions)?;
            return Ok(true);
        }
        if endpoint != Endpoint::Udp(self.pbx) {
            return Ok(false);
        }
        let account = match self.account(&message) {
            Some(ParkingTarget::Known(account)) => account.clone(),
            Some(ParkingTarget::Unavailable(reply)) => {
                ctx.upstream
                    .send_proxy(&reply)
                    .map_err(|_| "PBX send failed")?;
                return Ok(true);
            }
            None => return Ok(false),
        };
        let aor = format!("sip:{}@{}", account.alias, self.domain);
        let (target, registration_baseline) = if let Some((event, revision)) =
            offline_candidate(&self.devices, ctx, &account.tenant, &aor, now_ms / 1000)
        {
            (Target::Offline(event), revision)
        } else if self.generation.has_live_fork_policy()
            && let Some((pair, revision)) =
                self.live_pair(ctx, &account.tenant, &aor, now_ms / 1000)
        {
            (Target::Live(Box::new(pair)), revision)
        } else if let Ok(active) = ctx.registrar.snapshot(now_ms / 1000, &aor, None)
            && !active.bindings.is_empty()
            && ctx
                .registrar
                .recheck(now_ms / 1000, &aor, active.revision, Some("INVITE"))
                .is_ok_and(|eligible| eligible.bindings.is_empty())
        {
            // Retain a native final even if a later refresh permits INVITE.
            // An active, method-ineligible device is not an offline push target.
            (Target::NoInvite, active.revision)
        } else {
            // Single live endpoints continue through the ordinary access owner.
            return Ok(false);
        };
        if self.pending.len() >= self.max || self.next == u64::MAX {
            return Err("offline queue full");
        }
        let canonical = self.canonical(&message, &account.alias)?;
        let mut engine = Engine::new(Config {
            advertised: self.advertised,
            trusted_ingress: self.pbx,
            upstream: self.pbx,
            alternate: None,
            domain: self.domain.clone(),
            target_domain: self.domain.clone(),
            max_transactions: 4,
        });
        if !engine.authorize_uri_user(&account.alias) {
            return Err("invalid configured alias");
        }
        let generation = self.generation.clone();
        engine.set_active_generation(generation.id);
        let out = engine.receive(canonical.clone(), self.pbx, now_ms);
        let Some((transaction, revision)) = out.actions.iter().find_map(|a| {
            if let Action::Route { id, revision, .. } = a {
                Some((*id, *revision))
            } else {
                None
            }
        }) else {
            Self::send_pbx(ctx, out.actions)?;
            return Ok(true);
        };
        let id = self.next;
        self.next += 1;
        let deadline_ms = now_ms.saturating_add(2_000);
        let caller = caller_uri(&message).ok_or("invalid caller")?;
        let unavailable = |_| (503, "Service Unavailable");
        let submitted = match &target {
            Target::NoInvite => Err((480, "Temporarily Unavailable")),
            Target::Live(_) => self
                .policy
                .submit_live_fork(
                    id,
                    revision,
                    &canonical,
                    self.pbx,
                    true,
                    Some(&account.alias),
                    start + Duration::from_millis(deadline_ms),
                    generation.clone(),
                    registration_baseline,
                )
                .map_err(unavailable),
            Target::Offline(_) => self
                .policy
                .submit_parking(
                    id,
                    revision,
                    &canonical,
                    self.pbx,
                    true,
                    Some(OfflineMobile {
                        sip_user: &account.alias,
                        tenant: &account.tenant,
                    }),
                    start + Duration::from_millis(deadline_ms),
                    generation.clone(),
                    Some(registration_baseline),
                )
                .map_err(unavailable),
        };
        if let Err((status, reason)) = submitted {
            let actions = engine.complete_route(
                transaction,
                revision,
                RouteDecision::Reply {
                    status,
                    reason: reason.into(),
                },
                now_ms,
            );
            Self::send_pbx(ctx, actions)?;
        } else {
            Self::send_pbx(ctx, out.actions)?;
        }
        self.pending.insert(
            id,
            Pending {
                trace: Trace::from_message(&message),
                engine,
                generation,
                transaction,
                revision,
                target,
                registration_baseline,
                identity: Identity {
                    tenant: account.tenant,
                    aor,
                },
                caller,
                deadline_ms,
                waiting: submitted.is_ok(),
            },
        );
        Ok(true)
    }
    pub fn effect_authorized(&self, effect_id: &str, now_ms: u64) -> bool {
        self.cancel_effects.contains(effect_id)
            || effect_id
                .strip_prefix("wake:")
                .and_then(|key| self.path.wait_id(key))
                .is_some_and(|id| {
                    self.calls.get(&id).is_some_and(|call| {
                        matches!(&call.wake, Some(WakeDelivery::Pending(key)) if key == effect_id)
                            && now_ms < call.deadline_ms
                            && self.path.is_waiting(id, now_ms)
                    })
                })
    }
    pub fn effect_completed(
        &mut self,
        ctx: &mut Context<'_>,
        effect_id: &str,
        outcome: Outcome,
        now_ms: u64,
    ) -> Result<(), &'static str> {
        if outcome == Outcome::Queued || self.cancel_effects.remove(effect_id) {
            return Ok(());
        }
        let Some(fingerprint) = effect_id.strip_prefix("wake:") else {
            return Ok(());
        };
        let Some(id) = self.path.wait_id(fingerprint) else {
            return Ok(());
        };
        let Some(call) = self.calls.get_mut(&id) else {
            return Ok(());
        };
        if matches!(&call.wake, Some(WakeDelivery::Pending(key)) if key == effect_id) {
            let event = match outcome {
                Outcome::Completed => "ksip.push.accepted",
                Outcome::Unknown => "ksip.push.unknown",
                Outcome::NoTargets => "ksip.push.no_targets",
                Outcome::Expired => "ksip.push.expired",
                Outcome::JournalFailed => "ksip.push.journal_failed",
                Outcome::NotQueued => "ksip.push.not_queued",
                Outcome::Suppressed => "ksip.push.suppressed",
                Outcome::Queued => return Ok(()),
            };
            call.trace.emit(
                event,
                Facts {
                    generation: call.generation_id,
                    wait: id,
                    ..Facts::default()
                },
            );
        }
        let Some(failure) = settle_wake(&mut call.wake, effect_id, outcome) else {
            return Ok(());
        };
        let actions = self
            .path
            .fail_wake(id, now_ms, failure == WakeFailure::NoTargets);
        if actions.is_empty() {
            return Ok(());
        }
        self.resumes.retain(|_, job| job.parked != id);
        let sent = self.send_path(ctx, id, actions);
        let cancelled = self.cancel(ctx, id);
        sent.and(cancelled)
    }
    pub fn wake(
        &mut self,
        ctx: &mut Context<'_>,
        wake: CommittedWake,
        start: Instant,
        now_ms: u64,
    ) -> Result<(), &'static str> {
        let endpoint = wake_endpoint(ctx, &wake).ok_or("closed flow")?;
        if wake.decline {
            return self.commit_wake(
                ctx,
                wake.fingerprint,
                wake.device,
                wake.flow,
                true,
                endpoint,
                now_ms,
            );
        }
        self.start_resume(
            ctx,
            wake.fingerprint,
            wake.device,
            wake.flow,
            endpoint,
            None,
            start,
            now_ms,
        )
    }
    #[allow(clippy::too_many_arguments)]
    fn start_resume(
        &mut self,
        ctx: &mut Context<'_>,
        fingerprint: String,
        device: DeviceEvent,
        flow: std::num::NonZeroU64,
        endpoint: Endpoint,
        baseline: Option<DeviceEvent>,
        start: Instant,
        now_ms: u64,
    ) -> Result<(), &'static str> {
        let marker = ksip::push::contact::Wake {
            fingerprint: fingerprint.clone(),
            decline: false,
        };
        let resume = self
            .path
            .preflight(
                &marker,
                &device,
                endpoint,
                now_ms,
                ctx.devices,
                ctx.registrar,
                |id| ctx.flows.is_live(id),
            )
            .map_err(|_| "park preflight rejected")?;
        if self
            .resumes
            .values()
            .any(|job| job.parked == resume.id && job.device.revision >= device.revision)
        {
            return Ok(());
        }
        self.resumes.retain(|_, job| job.parked != resume.id);
        if self.resumes.len() >= self.max || self.next == u64::MAX {
            return self.reject_resume(ctx, resume.id, now_ms);
        }
        let job = self.next;
        self.next += 1;
        let deadline_ms = resume.deadline_ms.min(now_ms.saturating_add(2_000));
        let saved = self
            .calls
            .get(&resume.id)
            .and_then(|call| call.saved.clone());
        let trigger = policy::ParkingResume {
            late_fork: false,
            registration_revision: device.registration_revision,
            cause: if baseline.is_some() {
                ksip_runtime::Trigger::Registration
            } else {
                ksip_runtime::Trigger::Wake
            },
            expires: start + Duration::from_millis(resume.deadline_ms),
            saved,
        };
        let allow_siblings = baseline.is_none() && resume.generation.has_late_fork_policy();
        if let Some(call) = self.calls.get(&resume.id) {
            call.trace.link(
                "ksip.deferred.resume_requested",
                Facts {
                    generation: resume.generation.id,
                    wait: resume.id,
                    revision: resume.revision,
                    ..Facts::default()
                },
                Some(Binding {
                    tenant: &device.tenant,
                    device: device.device.get().get(),
                    revision: device.registration_revision,
                }),
            );
        }
        if self
            .policy
            .submit_registered(
                job,
                resume.revision,
                &resume.request,
                self.pbx,
                true,
                Some(&resume.user),
                start + Duration::from_millis(deadline_ms),
                resume.generation,
                Some(trigger),
            )
            .is_err()
        {
            return self.reject_resume(ctx, resume.id, now_ms);
        }
        self.resumes.insert(
            job,
            PendingResume {
                parked: resume.id,
                revision: resume.revision,
                deadline_ms,
                fingerprint,
                device,
                flow,
                baseline,
                endpoint,
                allow_siblings,
            },
        );
        Ok(())
    }
    fn reject_resume(
        &mut self,
        ctx: &mut Context<'_>,
        id: u64,
        now_ms: u64,
    ) -> Result<(), &'static str> {
        if !self.path.is_waiting(id, now_ms) {
            return Ok(());
        }
        let actions = self.path.fail_wake(id, now_ms, false);
        if actions.is_empty() {
            return Err("resume abort failed");
        }
        let sent = self.send_path(ctx, id, actions);
        let cancelled = self.cancel(ctx, id);
        sent.and(cancelled)
    }
    fn finish_resume(
        &mut self,
        ctx: &mut Context<'_>,
        job: PendingResume,
        allowed: bool,
        now_ms: u64,
    ) -> Result<(), &'static str> {
        if !self.path.is_waiting(job.parked, now_ms) {
            return Ok(());
        }
        let endpoint = flow_endpoint(ctx, job.flow);
        let live = |flow| flow == job.flow && ctx.flows.is_live(flow);
        let now = now_ms / 1000;
        let current = ctx
            .devices
            .recheck_invite(now, &job.device, ctx.registrar, live, job.allow_siblings)
            .is_ok();
        let unique = job.baseline.as_ref().is_none_or(|baseline| {
            registration_race_candidate(&self.devices, &self.ordinary, baseline, ctx, now_ms)
                .is_some_and(|(event, flow)| event == job.device && flow == job.flow)
        });
        if !allowed
            || now_ms >= job.deadline_ms
            || endpoint != Some(job.endpoint)
            || !current
            || !unique
        {
            // An ordinary-race wait has no external wake capable of retrying it.
            if job.baseline.is_some() || (current && endpoint == Some(job.endpoint)) {
                return self.reject_resume(ctx, job.parked, now_ms);
            }
            return Ok(());
        }
        let ordinary_race = job.baseline.is_some();
        let result = self.commit_wake(
            ctx,
            job.fingerprint,
            job.device,
            job.flow,
            false,
            job.endpoint,
            now_ms,
        );
        if result.is_err() && ordinary_race {
            self.reject_resume(ctx, job.parked, now_ms)?;
        }
        result
    }
    #[allow(clippy::too_many_arguments)]
    fn commit_wake(
        &mut self,
        ctx: &mut Context<'_>,
        fingerprint: String,
        device: DeviceEvent,
        flow_id: std::num::NonZeroU64,
        decline: bool,
        endpoint: Endpoint,
        now_ms: u64,
    ) -> Result<(), &'static str> {
        let flow = ctx.flows.flow(flow_id).ok_or("closed flow")?;
        let advertised = if decline {
            None
        } else {
            Some(
                if flow.secure {
                    self.wss_advertised
                } else {
                    self.ws_advertised
                }
                .ok_or("missing advertised websocket")?,
            )
        };
        let marker = ksip::push::contact::Wake {
            fingerprint,
            decline,
        };
        let (id, actions) = self
            .path
            .registered(
                &marker,
                &device,
                endpoint,
                now_ms,
                ctx.devices,
                ctx.registrar,
                |id| ctx.flows.is_live(id),
            )
            .map_err(|_| "park claim rejected")?;
        if let Some(call) = self.calls.get(&id) {
            call.trace.link(
                if marker.decline {
                    "ksip.deferred.declined"
                } else {
                    "ksip.deferred.resume"
                },
                Facts {
                    generation: call.generation_id,
                    wait: id,
                    revision: device.registration_revision,
                    ..Facts::default()
                },
                Some(Binding {
                    tenant: &device.tenant,
                    device: device.device.get().get(),
                    revision: device.registration_revision,
                }),
            );
        }
        let actions = if marker.decline {
            actions
        } else {
            let advertised = advertised.ok_or("missing advertised websocket")?;
            let transformed = self
                .path
                .transform_claim(id, endpoint, advertised, now_ms)
                .map_err(|_| "park branch transform failed")?;
            if let Some(Action::Send { bytes, .. }) = transformed.first() {
                let message = Message::parse_datagram(bytes, &ParseLimits::default())
                    .map_err(|_| "invalid parked branch")?;
                if matches!(message.start_line(), StartLine::Request { method, .. } if method == "INVITE")
                {
                    let call = self.calls.get_mut(&id).ok_or("missing parked call")?;
                    call.endpoint = Some(endpoint);
                    call.ws_face = Some(format!(
                        "sip:{advertised};transport={};lr",
                        if flow.secure { "wss" } else { "ws" }
                    ));
                    call.ws_alias = Some(contact_uri(&message).ok_or("missing parked contact")?);
                    if let Some(saved) = call.saved.take()
                        && self
                            .path
                            .arm_second(id, now_ms, |g| g.has_late_fork_policy())
                    {
                        self.late
                            .insert(id, late::Watch::new(device, endpoint, advertised, saved));
                    }
                }
            }
            transformed
        };
        self.send_path(ctx, id, actions)?;
        self.cancel(ctx, id)?;
        Ok(())
    }
    fn try_offline_result(
        &mut self,
    ) -> Option<(policy::Completion, Option<ksip_runtime::Continuation>)> {
        #[cfg(test)]
        if super::hold_offline_results() {
            return None;
        }
        // Test-only rendezvous after Wasm has granted the additional branch.
        // Keep receiving SIP and processing timers while the result is held.
        #[cfg(test)]
        if let Some(config) = std::env::var_os("KSIP_RACE_SERVER_CONFIG") {
            let root = std::path::Path::new(&config);
            if !root.with_file_name("hold-late").exists() {
                if let Some(done) = self.held_late.take() {
                    return Some((done, None));
                }
            } else {
                if self.held_late.is_some() {
                    return None;
                }
                let (done, saved) = self.policy.try_recv_parking()?;
                let live = self
                    .pending
                    .get(&done.id)
                    .is_some_and(|p| matches!(p.target, Target::Live(_)));
                if (live || self.late_jobs.contains_key(&done.id)) && done.allow && saved.is_none()
                {
                    self.held_late = Some(done);
                    let marker = if live {
                        "live-approved"
                    } else {
                        "late-approved"
                    };
                    std::fs::write(root.with_file_name(marker), b"").unwrap();
                    return None;
                }
                return Some((done, saved));
            }
        }
        self.policy.try_recv_parking()
    }
    fn cancel(&mut self, ctx: &mut Context<'_>, id: u64) -> Result<(), &'static str> {
        let Some(call) = self.calls.get_mut(&id) else {
            return Ok(());
        };
        call.saved = None;
        if call.cancel {
            return Ok(());
        }
        call.trace.emit(
            "ksip.deferred.closed",
            Facts {
                generation: call.generation_id,
                wait: id,
                ..Facts::default()
            },
        );
        if call.wake.is_none() {
            call.cancel = true;
            return Ok(());
        }
        if self.cancel_effects.len() >= self.max {
            return Err("cancel journal full");
        }
        call.cancel = true;
        let effect = format!("cancel:{}", digest(&call.call_id));
        ctx.mobile
            .submit_call(
                &call.tenant,
                &call.aor,
                &effect,
                CallIntent::Cancel {
                    call_id: call.call_id.clone(),
                },
                self.push_timeout,
            )
            .map_err(|_| "cancel journal unavailable")?;
        self.cancel_effects.insert(effect);
        Ok(())
    }
    pub fn service(
        &mut self,
        ctx: &mut Context<'_>,
        start: Instant,
        now_ms: u64,
    ) -> Result<(), &'static str> {
        self.devices.retain(|_, event| {
            if event.active {
                ctx.devices
                    .recheck_route(now_ms / 1000, event, ctx.registrar, |flow| {
                        ctx.flows.is_live(flow)
                    })
                    .is_ok()
            } else {
                ctx.devices.recheck_inactive(now_ms / 1000, event)
            }
        });
        self.ordinary.retain(|id, revision| {
            self.devices
                .get(id)
                .is_some_and(|event| event.active && event.revision == *revision)
        });
        while let Some((done, saved)) = self.try_offline_result() {
            if let Some(job) = self.late_jobs.remove(&done.id) {
                self.finish_second(ctx, job, done, saved.is_none(), now_ms)?;
                continue;
            }
            if let Some(job) = self.resumes.remove(&done.id) {
                let allowed = done.revision == job.revision && done.allow && saved.is_none();
                self.finish_resume(ctx, job, allowed, now_ms)?;
                continue;
            }
            let Some(mut p) = self.pending.remove(&done.id) else {
                continue;
            };
            if !p.waiting
                || done.revision != p.revision
                || now_ms >= p.deadline_ms
                || !done.allow
                || (matches!(p.target, Target::Offline(_)) && p.generation.has_deferred_policy())
                    != saved.is_some()
            {
                let actions = p.engine.complete_route(
                    p.transaction,
                    p.revision,
                    RouteDecision::Reply {
                        status: 403,
                        reason: "Forbidden".into(),
                    },
                    now_ms,
                );
                Self::send_pbx(ctx, actions)?;
                p.waiting = false;
                self.pending.insert(done.id, p);
                continue;
            }
            let event = match &p.target {
                Target::Live(_) => {
                    self.finish_live(ctx, done.id, p, now_ms)?;
                    continue;
                }
                Target::Offline(event) => event.clone(),
                Target::NoInvite => return Err("unexpected completion for local rejection"),
            };
            let inactive =
                offline_candidate(&self.devices, ctx, &event.tenant, &event.aor, now_ms / 1000)
                    .is_some_and(|(current, revision)| {
                        current == event && revision == p.registration_baseline
                    });
            let race = if inactive {
                None
            } else {
                registration_race_candidate(&self.devices, &self.ordinary, &event, ctx, now_ms)
                    .filter(|(event, _)| event.registration_revision > p.registration_baseline)
            };
            if !inactive && race.is_none() {
                let actions = p.engine.complete_route(
                    p.transaction,
                    p.revision,
                    RouteDecision::Reply {
                        status: 403,
                        reason: "Forbidden".into(),
                    },
                    now_ms,
                );
                Self::send_pbx(ctx, actions)?;
                p.waiting = false;
                self.pending.insert(done.id, p);
                continue;
            }
            match self.path.stage(
                p.engine,
                p.transaction,
                p.revision,
                p.identity.clone(),
                event.device.get(),
                p.registration_baseline,
                now_ms,
                p.generation.clone(),
            ) {
                Ok(staged) => {
                    let facts = Facts {
                        transaction: p.transaction.0,
                        generation: p.generation.id,
                        wait: staged.id,
                        revision: p.revision,
                        ..Facts::default()
                    };
                    p.trace.emit("ksip.deferred.wait", facts);
                    if let Some((device, flow)) = race {
                        let fingerprint = digest(&staged.call_id);
                        let Some(endpoint) = flow_endpoint(ctx, flow) else {
                            let actions = self
                                .path
                                .abort_staged(staged.id, now_ms)
                                .map_err(|_| "park abort failed")?;
                            self.send_path(ctx, staged.id, actions)?;
                            continue;
                        };
                        self.calls.insert(
                            staged.id,
                            Call {
                                trace: p.trace,
                                generation_id: p.generation.id,
                                tenant: p.identity.tenant,
                                aor: p.identity.aor,
                                call_id: staged.call_id,
                                wake: None,
                                saved,
                                deadline_ms: staged.deadline_ms,
                                endpoint: None,
                                ws_face: None,
                                ws_alias: None,
                                pbx_alias: None,
                                second: None,
                                cancel: false,
                            },
                        );
                        if let Err(error) = self.send_path(ctx, staged.id, staged.ringing) {
                            let _ = self.path.abort_staged(staged.id, now_ms);
                            return Err(error);
                        }
                        if self
                            .start_resume(
                                ctx,
                                fingerprint,
                                device,
                                flow,
                                endpoint,
                                Some(event),
                                start,
                                now_ms,
                            )
                            .is_err()
                        {
                            self.reject_resume(ctx, staged.id, now_ms)?;
                        }
                        continue;
                    }
                    let effect = format!("wake:{}", digest(&staged.call_id));
                    if ctx
                        .mobile
                        .submit_call(
                            &p.identity.tenant,
                            &p.identity.aor,
                            &effect,
                            CallIntent::Wake {
                                call_id: staged.call_id.clone(),
                                caller: p.caller,
                                display: String::new(),
                            },
                            self.push_timeout,
                        )
                        .is_err()
                    {
                        let actions = self
                            .path
                            .abort_staged(staged.id, now_ms)
                            .map_err(|_| "park abort failed")?;
                        self.send_path(ctx, staged.id, actions)?;
                        continue;
                    }
                    p.trace.emit("ksip.push.submit", facts);
                    self.calls.insert(
                        staged.id,
                        Call {
                            trace: p.trace,
                            generation_id: p.generation.id,
                            tenant: p.identity.tenant,
                            aor: p.identity.aor,
                            call_id: staged.call_id,
                            wake: Some(WakeDelivery::Pending(effect)),
                            saved,
                            deadline_ms: staged.deadline_ms,
                            endpoint: None,
                            ws_face: None,
                            ws_alias: None,
                            pbx_alias: None,
                            second: None,
                            cancel: false,
                        },
                    );
                    self.send_path(ctx, staged.id, staged.ringing)?;
                }
                Err(failure) => {
                    let _reason = failure.error;
                    p.engine = *failure.engine;
                    p.waiting = false;
                    Self::send_pbx(ctx, failure.actions)?;
                    self.pending.insert(done.id, p);
                }
            }
        }
        let expired: Vec<_> = self
            .resumes
            .iter()
            .filter_map(|(key, job)| {
                (now_ms >= job.deadline_ms || !self.path.is_waiting(job.parked, now_ms))
                    .then_some(*key)
            })
            .collect();
        for key in expired {
            if let Some(job) = self.resumes.remove(&key) {
                self.finish_resume(ctx, job, false, now_ms)?;
            }
        }
        for p in self.pending.values_mut() {
            let actions = p.engine.tick(now_ms);
            Self::send_pbx(ctx, actions)?;
            if now_ms >= p.deadline_ms && p.waiting {
                p.waiting = false;
                let actions = p.engine.complete_route(
                    p.transaction,
                    p.revision,
                    RouteDecision::Reply {
                        status: 503,
                        reason: "Service Unavailable".into(),
                    },
                    now_ms,
                );
                Self::send_pbx(ctx, actions)?;
            }
        }
        self.pending
            .retain(|_, p| !p.engine.live_generations().is_empty());
        for (id, actions) in self.path.tick(now_ms) {
            self.send_path(ctx, id, actions)?;
        }
        self.service_second(ctx, start, now_ms);
        let ended: Vec<_> = self
            .calls
            .iter()
            .filter_map(|(id, c)| (!c.cancel && !self.path.is_waiting(*id, now_ms)).then_some(*id))
            .collect();
        for id in ended {
            if let Some(call) = self.calls.get(&id)
                && now_ms >= call.deadline_ms
                && call.endpoint.is_none()
            {
                call.trace.emit(
                    "ksip.deferred.expired",
                    Facts {
                        generation: call.generation_id,
                        wait: id,
                        ..Facts::default()
                    },
                );
            }
            self.cancel(ctx, id)?;
        }
        self.path.reap();
        self.calls.retain(|id, _| self.path.contains_id(*id));
        Ok(())
    }
}
/// Pin a single locally confirmed mobile identity. A successful push submission
/// does not disclose the gateway's device choice or authorize another device.
fn offline_candidate(
    retained: &BTreeMap<u64, DeviceEvent>,
    ctx: &mut Context<'_>,
    tenant: &str,
    aor: &str,
    now: u64,
) -> Option<(DeviceEvent, u64)> {
    if retained
        .values()
        .any(|e| e.active && e.tenant == tenant && e.aor == aor)
    {
        return None;
    }
    let event = ctx.devices.latest_inactive(now, tenant, aor)?;
    if retained.get(&event.device.get().get()) != Some(&event) {
        return None;
    }
    let snapshot = ctx.registrar.snapshot(now, aor, None).ok()?;
    if !snapshot.bindings.is_empty() || snapshot.revision < event.registration_revision {
        return None;
    }
    Some((event, snapshot.revision))
}
/// Select only the exact offline identity after a verified, newer ordinary
/// registration. The registrar and device proof are rechecked under the owner.
fn registration_race_candidate(
    retained: &BTreeMap<u64, DeviceEvent>,
    ordinary: &BTreeMap<u64, u64>,
    baseline: &DeviceEvent,
    ctx: &mut Context<'_>,
    now_ms: u64,
) -> Option<(DeviceEvent, std::num::NonZeroU64)> {
    let event = registration_race_event(retained, ordinary, baseline)?;
    let proof = ctx
        .devices
        .recheck_invite(
            now_ms / 1000,
            event,
            ctx.registrar,
            |flow| ctx.flows.is_live(flow),
            false,
        )
        .ok()?;
    let snapshot = ctx
        .registrar
        .recheck(now_ms / 1000, &event.aor, event.registration_revision, None)
        .ok()?;
    if snapshot.bindings.len() != 1
        || snapshot.bindings[0].binding.uri != proof.contact
        || snapshot.bindings[0].metadata.flow_id != Some(proof.flow)
        || flow_endpoint(ctx, proof.flow).is_none()
    {
        return None;
    }
    Some((event.clone(), proof.flow))
}
fn registration_race_event<'a>(
    retained: &'a BTreeMap<u64, DeviceEvent>,
    ordinary: &BTreeMap<u64, u64>,
    baseline: &DeviceEvent,
) -> Option<&'a DeviceEvent> {
    if baseline.active {
        return None;
    }
    let mut scope = retained.values().filter(|event| {
        event.active && event.tenant == baseline.tenant && event.aor == baseline.aor
    });
    let event = scope.next()?;
    if scope.next().is_some()
        || event.device != baseline.device
        || event.revision <= baseline.revision
        || event.registration_revision <= baseline.registration_revision
        || ordinary.get(&event.device.get().get()) != Some(&event.revision)
    {
        return None;
    }
    Some(event)
}
fn wake_endpoint(ctx: &Context<'_>, wake: &CommittedWake) -> Option<Endpoint> {
    flow_endpoint(ctx, wake.flow)
}
fn flow_endpoint(ctx: &Context<'_>, flow_id: std::num::NonZeroU64) -> Option<Endpoint> {
    let flow = ctx.flows.flow(flow_id)?;
    Some(Endpoint::Reliable {
        peer: flow.peer,
        transport: if flow.secure {
            ReliableTransport::Wss
        } else {
            ReliableTransport::Ws
        },
        id: FlowId::new(flow.id.get())?,
    })
}
enum ParkingTarget<'a> {
    Known(&'a Account),
    Unavailable(Message),
}

fn target_account<'a>(
    accounts: &'a [Account],
    advertised: SocketAddr,
    parking_host: &str,
    domain: &str,
    message: &Message,
) -> Option<ParkingTarget<'a>> {
    let StartLine::Request { method, uri } = message.start_line() else {
        return None;
    };
    if method != "INVITE" || message.transaction_fields().ok()?.to_tag.is_some() {
        return None;
    }
    let target = SipUri::parse(uri).ok()?;
    if target.scheme != "sip"
        || !target.host.eq_ignore_ascii_case(parking_host)
        || target.port != Some(advertised.port())
        || target.query.is_some()
        || target.parameters().next().is_some()
    {
        return None;
    }
    let user = target.user?;
    let mut to = message.header_values("to");
    let value = to.next()?;
    if to.next().is_some() {
        return None;
    }
    let (_, tail) = value.split_once('<')?;
    let (to, _) = tail.split_once('>')?;
    let to = SipUri::parse(to).ok()?;
    if to.scheme != "sip"
        || to.user != Some(user)
        || (!to.host.eq_ignore_ascii_case(parking_host)
            && to.host != domain
            && to.host != advertised.ip().to_string())
        || to.port.is_some_and(|port| port != advertised.port())
        || to.query.is_some()
        || to.parameters().next().is_some()
    {
        return None;
    }
    if let Some(account) = accounts.iter().find(|account| account.alias == user) {
        return Some(ParkingTarget::Known(account));
    }
    // The PBX also forks to permanent mobile addresses for browser-only
    // recipients. End that branch without affecting the live browser branch.
    // Only the fixed PBX socket can reach this path. Never answer an ACK.
    let (mobile, tenant) = user.strip_prefix("m-")?.rsplit_once('.')?;
    if mobile.is_empty() || !accounts.iter().any(|account| account.tenant == tenant) {
        return None;
    }
    let bytes = message
        .local_response(480, "Temporarily Unavailable")
        .ok()?;
    Some(ParkingTarget::Unavailable(
        Message::parse_datagram(&bytes, &ParseLimits::default()).ok()?,
    ))
}

fn map_pbx_response<G>(
    path: &park_path::Path<G>,
    calls: &mut BTreeMap<u64, Call>,
    advertised: SocketAddr,
    id: u64,
    mut message: Message,
) -> Result<Message, &'static str> {
    let face = calls.get(&id).and_then(|call| {
        let rr = message.header_values("record-route").next();
        if let Some(leg) = &call.second
            && rr.is_some_and(|value| value.trim() == format!("<{}>", leg.face))
        {
            return Some(leg.face.clone());
        }
        call.ws_face.clone()
    });
    if let Some(face) = face
        && matches!(message.start_line(), StartLine::Response { .. })
        && message
            .transaction_fields()
            .is_ok_and(|fields| fields.cseq_method == "INVITE")
    {
        let core = format!("sip:{advertised};lr");
        if message.header_values("record-route").next().is_some() {
            message = ksip::access::call_wire::map_record_route(&message, &face, &core)
                .map_err(|_| "invalid parked record route")?;
        }
        let original = path.original_invite(id).ok_or("missing original invite")?;
        message =
            ksip::access::call_wire::response_pbx(&message, &original, &advertised.to_string())
                .map_err(|_| "invalid parked response")?;
        if matches!(
            message.start_line(),
            StartLine::Response {
                status: 200..=299,
                ..
            }
        ) {
            let alias = contact_uri(&message).ok_or("missing PBX dialog contact")?;
            calls.get_mut(&id).ok_or("missing parked call")?.pbx_alias = Some(alias);
        }
    }
    Ok(message)
}
fn restore_parked_dialog<G>(
    path: &park_path::Path<G>,
    calls: &BTreeMap<u64, Call>,
    pbx: SocketAddr,
    advertised: SocketAddr,
    message: &Message,
    endpoint: Endpoint,
    now_ms: u64,
) -> Result<Option<Message>, &'static str> {
    if !matches!(message.start_line(), StartLine::Request { method, .. } if matches!(method.as_str(), "ACK" | "BYE" | "INVITE"))
    {
        return Ok(None);
    }
    let mut result = None;
    for (id, call) in calls {
        let (alias, face) = if endpoint == Endpoint::Udp(pbx) {
            (call.pbx_alias.as_deref(), None)
        } else if call.endpoint == Some(endpoint) {
            (call.ws_alias.as_deref(), call.ws_face.as_deref())
        } else if let Some(leg) = call.second.as_ref().filter(|leg| leg.endpoint == endpoint) {
            (Some(leg.alias.as_str()), Some(leg.face.as_str()))
        } else {
            continue;
        };
        let Some(alias) = alias else {
            continue;
        };
        let Some(target) = path.dialog_target(*id, message, endpoint, alias, now_ms) else {
            continue;
        };
        let mut mapped = rewrite_target(message, &target).ok_or("invalid parked dialog target")?;
        if let Some(face) = face
            && mapped.header_values("route").next().is_some()
        {
            let core = format!("sip:{};lr", advertised);
            mapped = ksip::access::call_wire::map_proxy_route(&mapped, face, &core)
                .map_err(|_| "invalid parked dialog route")?;
        }
        if result.replace(mapped).is_some() {
            return Err("ambiguous parked dialog");
        }
    }
    Ok(result)
}

fn accepts_event(
    retained: &BTreeMap<u64, DeviceEvent>,
    event: &DeviceEvent,
    capacity: usize,
) -> bool {
    retained
        .get(&event.device.get().get())
        .map_or(retained.len() < capacity, |current| {
            event.revision > current.revision
        })
}
fn record_disconnected(
    retained: &mut BTreeMap<u64, DeviceEvent>,
    accounts: &[Account],
    domain: &str,
    capacity: usize,
    events: &[DeviceEvent],
) {
    for event in events {
        // The active event may have been pruned before disconnect was drained.
        if accepts_event(retained, event, capacity)
            && accounts.iter().any(|a| {
                a.tenant == event.tenant && event.aor == format!("sip:{}@{}", a.alias, domain)
            })
        {
            retained.insert(event.device.get().get(), event.clone());
        }
    }
}
fn contact_uri(message: &Message) -> Option<String> {
    let mut values = message.header_values("contact");
    let value = values.next()?;
    if values.next().is_some() || value.contains(',') {
        return None;
    }
    let (_, tail) = value.split_once('<')?;
    let (uri, suffix) = tail.split_once('>')?;
    if suffix.contains(['<', '>']) || SipUri::parse(uri).is_err() {
        return None;
    }
    Some(uri.to_owned())
}
fn rewrite_target(message: &Message, uri: &str) -> Option<Message> {
    let StartLine::Request { method, .. } = message.start_line() else {
        return None;
    };
    if SipUri::parse(uri).is_err() {
        return None;
    }
    let raw = message.serialize();
    let end = raw.windows(2).position(|v| v == b"\r\n")?;
    let mut bytes = format!("{method} {uri} SIP/2.0\r\n").into_bytes();
    bytes.extend_from_slice(&raw[end + 2..]);
    Message::parse_datagram(&bytes, &ParseLimits::default()).ok()
}
fn caller_uri(message: &Message) -> Option<String> {
    let value = message.header_values("from").next()?;
    let (_, tail) = value.split_once('<')?;
    let (uri, _) = tail.split_once('>')?;
    let parsed = SipUri::parse(uri).ok()?;
    (parsed.scheme == "sip" && uri.len() <= 256).then(|| uri.to_owned())
}
fn digest(value: &str) -> String {
    let hash = Sha256::digest(value.as_bytes());
    let mut out = String::with_capacity(64);
    use std::fmt::Write;
    for b in hash {
        write!(&mut out, "{b:02x}").expect("string write");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use ksip::access::device::Claim;
    use ksip_registrar::{Changes, ContactMetadata, ContactUpdate, Registration};
    use std::num::NonZeroU64;
    #[test]
    fn only_the_first_matching_terminal_wake_result_can_end_a_wait() {
        for (result, expected) in [
            (Outcome::Completed, None),
            (Outcome::Unknown, None),
            (Outcome::NoTargets, Some(WakeFailure::NoTargets)),
            (Outcome::NotQueued, Some(WakeFailure::Unsent)),
            (Outcome::Suppressed, Some(WakeFailure::Unsent)),
            (Outcome::Expired, Some(WakeFailure::Unsent)),
            (Outcome::JournalFailed, Some(WakeFailure::Unsent)),
        ] {
            let mut wake = Some(WakeDelivery::Pending("wake:a".into()));
            assert_eq!(settle_wake(&mut wake, "wake:b", Outcome::NoTargets), None);
            assert_eq!(settle_wake(&mut wake, "wake:a", Outcome::Queued), None);
            assert_eq!(settle_wake(&mut wake, "wake:a", result), expected);
            assert_eq!(wake.is_none(), expected == Some(WakeFailure::Unsent));
            assert_eq!(settle_wake(&mut wake, "wake:a", Outcome::NoTargets), None);
            assert_eq!(settle_wake(&mut wake, "wake:a", Outcome::Expired), None);
        }
    }
    #[test]
    fn parking_target_requires_configured_host_port_and_exact_alias() {
        fn message(host: &str, port: u16, user: &str, to_user: &str) -> Message {
            let wire = format!(
                "INVITE sip:{user}@{host}:{port} SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:5090;branch=z9hG4bK-1\r\nFrom: <sip:a@pbx.invalid>;tag=caller\r\nTo: <sip:{to_user}@{host}:{port}>\r\nCall-ID: synthetic\r\nCSeq: 1 INVITE\r\nContact: <sip:a@pbx.invalid>\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n"
            );
            Message::parse_datagram(wire.as_bytes(), &ParseLimits::default()).unwrap()
        }
        let accounts = vec![Account {
            sip_user: "m-e2e.mobile".into(),
            tenant: "2251399624".into(),
            alias: "m-e2e.mobile.2251399624".into(),
        }];
        let advertised: SocketAddr = "127.0.0.1:5062".parse().unwrap();
        let alias = "m-e2e.mobile.2251399624";
        let missing = "m-e2e.browser.2251399624";
        let request = message("ksip", 5062, missing, missing);
        let unavailable =
            |m: &Message| match target_account(&accounts, advertised, "ksip", "example.test", m) {
                Some(ParkingTarget::Unavailable(reply)) => Some(reply),
                _ => None,
            };
        let reply = unavailable(&request).unwrap();
        assert!(matches!(
            reply.start_line(),
            StartLine::Response { status: 480, .. }
        ));
        assert!(reply.transaction_fields().unwrap().to_tag.is_some());
        assert_eq!(unavailable(&request).unwrap(), reply);
        for method in ["ACK", "CANCEL", "BYE"] {
            let bytes = String::from_utf8(request.serialize())
                .unwrap()
                .replace("INVITE", method);
            let other = Message::parse_datagram(bytes.as_bytes(), &ParseLimits::default()).unwrap();
            assert!(unavailable(&other).is_none());
        }
        assert!(unavailable(&message("ksip", 5062, alias, alias)).is_none());
        assert!(
            target_account(
                &accounts,
                advertised,
                "ksip",
                "example.test",
                &message("ksip", 5062, alias, alias)
            )
            .is_some()
        );
        assert!(
            target_account(
                &accounts,
                advertised,
                "ksip",
                "example.test",
                &message("other", 5062, alias, alias)
            )
            .is_none()
        );
        assert!(
            target_account(
                &accounts,
                advertised,
                "ksip",
                "example.test",
                &message("ksip", 5063, alias, alias)
            )
            .is_none()
        );
        assert!(
            target_account(
                &accounts,
                advertised,
                "ksip",
                "example.test",
                &message("ksip", 5062, alias, "m-e2e.mobile.other")
            )
            .is_none()
        );
        assert!(
            target_account(
                &accounts,
                advertised,
                "ksip",
                "example.test",
                &message("ksip", 5062, "m-e2e.mobile.other", "m-e2e.mobile.other")
            )
            .is_none()
        );
    }
    #[test]
    fn parked_ws_dialog_maps_both_faces_and_tears_down() {
        check_parked_dialog(false);
    }
    #[test]
    fn parked_ws_via_privacy_checks_peer_and_restores_both_directions() {
        check_parked_dialog(true);
    }
    fn check_parked_dialog(privacy: bool) {
        use ksip::push::contact::Wake;
        use ksip_transaction::{
            deferred::Identity,
            flow::{FlowId, ReliableTransport},
        };
        let aor = "sip:m-e2e.mobile.2251399624@example.test";
        let contact = "sip:m-e2e.mobile@client.invalid;transport=ws";
        let flow = NonZeroU64::new(7).unwrap();
        let pbx: SocketAddr = "127.0.0.1:5090".parse().unwrap();
        let core: SocketAddr = "127.0.0.1:5062".parse().unwrap();
        let ws: SocketAddr = "127.0.0.1:8080".parse().unwrap();
        let endpoint = Endpoint::Reliable {
            peer: "127.0.0.1:50000".parse().unwrap(),
            transport: ReliableTransport::Ws,
            id: FlowId::new(7).unwrap(),
        };
        let mut registrar = Registrar::new(ksip_registrar::Limits::default(), &[aor]).unwrap();
        let mut devices = Store::new(4).unwrap();
        let reg = Registration {
            aor: aor.into(),
            call_id: "reg".into(),
            cseq: 1,
            updates: Changes::Contacts(vec![ContactUpdate {
                uri: contact.into(),
                expires: 60,
                q: 1000,
                flow: Some(flow.to_string()),
            }]),
        };
        let metadata = BTreeMap::from([(
            contact.into(),
            ContactMetadata {
                flow_id: Some(flow),
                ..Default::default()
            },
        )]);
        let (_, event) = registrar
            .register_with_metadata(1, aor, reg, metadata, |_| Ok::<_, ()>(()))
            .unwrap();
        let event = devices
            .confirm(
                1,
                Claim {
                    tenant: "2251399624",
                    aor,
                    device_key: "synthetic",
                    contact,
                    flow,
                },
                event.unwrap().revision,
                &mut registrar,
            )
            .unwrap();
        let raw = format!(
            "INVITE {aor} SIP/2.0\r\nVia: SIP/2.0/UDP {pbx};branch=z9hG4bK-pbx\r\nFrom: <sip:caller@pbx.invalid>;tag=caller\r\nTo: <{aor}>\r\nCall-ID: parked-dialog\r\nCSeq: 1 INVITE\r\nContact: <sip:caller@pbx.invalid>\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n"
        );
        let original = Message::parse_datagram(raw.as_bytes(), &ParseLimits::default()).unwrap();
        let mut engine = Engine::new(Config {
            advertised: core,
            trusted_ingress: pbx,
            upstream: pbx,
            alternate: None,
            domain: "example.test".into(),
            target_domain: "example.test".into(),
            max_transactions: 4,
        });
        assert!(engine.authorize_uri_user("m-e2e.mobile.2251399624"));
        let admission = engine.receive(original.clone(), pbx, 1000);
        let (tx, rev) = admission
            .actions
            .iter()
            .find_map(|a| {
                if let Action::Route { id, revision, .. } = a {
                    Some((*id, *revision))
                } else {
                    None
                }
            })
            .unwrap();
        let mut path = park_path::Path::new(4).unwrap();
        if privacy {
            path = path.with_via_privacy(core);
        }
        let staged = path
            .stage(
                engine,
                tx,
                rev,
                Identity {
                    tenant: "2251399624".into(),
                    aor: aor.into(),
                },
                event.device.get(),
                event.registration_revision,
                1001,
                Arc::new(()),
            )
            .ok()
            .unwrap();
        let wake = Wake {
            fingerprint: digest(&staged.call_id),
            decline: false,
        };
        let (id, _) = path
            .registered(
                &wake,
                &event,
                endpoint,
                1002,
                &mut devices,
                &mut registrar,
                |_| true,
            )
            .unwrap();
        let branch = path.transform_claim(id, endpoint, ws, 1002).unwrap();
        let Action::Send { bytes, peer } = &branch[0] else {
            panic!("branch")
        };
        let Send::Reliable {
            bytes,
            endpoint: dest,
        } = path.resolve_send(id, *peer, bytes.clone()).unwrap()
        else {
            panic!("WS branch")
        };
        assert_eq!(dest, endpoint);
        let branch = Message::parse_datagram(&bytes, &ParseLimits::default()).unwrap();
        assert_eq!(
            branch.via_chain().unwrap().len(),
            if privacy { 1 } else { 2 }
        );
        assert!(
            branch
                .header_values("to")
                .next()
                .unwrap()
                .contains("sip:m-e2e.mobile@example.test")
        );
        let ws_face = format!("sip:{ws};transport=ws;lr");
        let mut calls = BTreeMap::from([(
            id,
            Call {
                trace: Trace::default(),
                generation_id: 1,
                tenant: "2251399624".into(),
                aor: aor.into(),
                call_id: staged.call_id,
                wake: Some(WakeDelivery::Pending("wake".into())),
                saved: None,
                deadline_ms: staged.deadline_ms,
                endpoint: Some(endpoint),
                ws_face: Some(ws_face.clone()),
                ws_alias: contact_uri(&branch),
                pbx_alias: None,
                second: None,
                cancel: false,
            },
        )]);
        let raw = String::from_utf8(branch.local_response(200, "OK").unwrap())
            .unwrap()
            .replace(
                "Content-Length:",
                &format!("Contact: <{contact}>\r\nRecord-Route: <{ws_face}>\r\nContent-Length:"),
            );
        let response = Message::parse_datagram(raw.as_bytes(), &ParseLimits::default()).unwrap();
        let tag = response
            .transaction_fields()
            .unwrap()
            .to_tag
            .unwrap()
            .to_owned();
        if privacy {
            assert!(
                path.receive(response.clone(), Endpoint::Udp(pbx), 1003)
                    .unwrap()
                    .is_none()
            );
            assert!(path.owns_message(&response));
            let forged = raw.replace(
                "Content-Length:",
                "Via: SIP/2.0/UDP forged.invalid;branch=z9hG4bK-fake\r\nContent-Length:",
            );
            let forged =
                Message::parse_datagram(forged.as_bytes(), &ParseLimits::default()).unwrap();
            assert!(path.receive(forged, endpoint, 1003).is_err());
        }
        let (_, native) = path.receive(response, endpoint, 1003).unwrap().unwrap();
        let Action::Send { bytes, .. } = &native.actions[0] else {
            panic!("response")
        };
        let native = Message::parse_datagram(bytes, &ParseLimits::default()).unwrap();
        let mapped = map_pbx_response(&path, &mut calls, core, id, native).unwrap();
        assert_eq!(
            contact_uri(&mapped).as_deref(),
            Some("sip:m-e2e.mobile.2251399624@127.0.0.1:5062")
        );
        assert_eq!(
            mapped.header_values("record-route").next(),
            Some("<sip:127.0.0.1:5062;lr>")
        );
        let pbx_alias = calls[&id].pbx_alias.as_ref().unwrap();
        let ack = format!(
            "ACK {pbx_alias} SIP/2.0\r\nVia: SIP/2.0/UDP {pbx};branch=z9hG4bK-ack\r\nFrom: <sip:caller@pbx.invalid>;tag=caller\r\nTo: <sip:m-e2e.mobile@example.test>;tag={tag}\r\nCall-ID: parked-dialog\r\nCSeq: 1 ACK\r\nRoute: <sip:{core};lr>\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n"
        );
        let ack = Message::parse_datagram(ack.as_bytes(), &ParseLimits::default()).unwrap();
        let ack = restore_parked_dialog(&path, &calls, pbx, core, &ack, Endpoint::Udp(pbx), 1004)
            .unwrap()
            .unwrap();
        let (_, sent) = path
            .receive(ack, Endpoint::Udp(pbx), 1004)
            .unwrap()
            .unwrap();
        assert_eq!(sent.actions.len(), 1);
        let Action::Send { peer, bytes } = &sent.actions[0] else {
            panic!("ACK")
        };
        let Send::Reliable { bytes, .. } = path.resolve_send(id, *peer, bytes.clone()).unwrap()
        else {
            panic!("WS ACK")
        };
        let ack = Message::parse_datagram(&bytes, &ParseLimits::default()).unwrap();
        assert_eq!(ack.via_chain().unwrap().len(), if privacy { 1 } else { 2 });
        let ws_alias = calls[&id].ws_alias.as_ref().unwrap();
        let bye = format!(
            "BYE {ws_alias} SIP/2.0\r\nVia: SIP/2.0/WS client.invalid;branch=z9hG4bK-bye\r\nFrom: <sip:m-e2e.mobile@example.test>;tag={tag}\r\nTo: <sip:caller@pbx.invalid>;tag=caller\r\nCall-ID: parked-dialog\r\nCSeq: 2 BYE\r\nRoute: <{ws_face}>\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n"
        );
        let bye = Message::parse_datagram(bye.as_bytes(), &ParseLimits::default()).unwrap();
        let bye = restore_parked_dialog(&path, &calls, pbx, core, &bye, endpoint, 1005)
            .unwrap()
            .unwrap();
        let (_, sent) = path.receive(bye, endpoint, 1005).unwrap().unwrap();
        assert_eq!(sent.actions.len(), 1);
        let Action::Send { peer, bytes } = &sent.actions[0] else {
            panic!("BYE")
        };
        assert_eq!(*peer, pbx);
        let Send::Datagram { bytes, .. } = path.resolve_send(id, *peer, bytes.clone()).unwrap()
        else {
            panic!("UDP BYE")
        };
        let sent = Message::parse_datagram(&bytes, &ParseLimits::default()).unwrap();
        assert_eq!(sent.via_chain().unwrap().len(), if privacy { 1 } else { 2 });
        assert!(
            matches!(sent.start_line(),StartLine::Request {method,uri} if method=="BYE" && uri=="sip:caller@pbx.invalid")
        );
        let response = Message::parse_datagram(
            &sent.local_response(200, "OK").unwrap(),
            &ParseLimits::default(),
        )
        .unwrap();
        let (_, done) = path
            .receive(response, Endpoint::Udp(pbx), 1006)
            .unwrap()
            .unwrap();
        assert_eq!(done.actions.len(), 1);
    }
    #[test]
    fn disconnect_restores_an_already_pruned_exact_mobile_scope() {
        let aor = "sip:m-e2e.mobile.2251399624@example.test";
        let contact = "sip:e2e@client.invalid;transport=ws";
        let flow = NonZeroU64::new(7).unwrap();
        let mut registrar = Registrar::new(ksip_registrar::Limits::default(), &[aor]).unwrap();
        let mut devices = Store::new(4).unwrap();
        let registration = Registration {
            aor: aor.into(),
            call_id: "reg".into(),
            cseq: 1,
            updates: Changes::Contacts(vec![ContactUpdate {
                uri: contact.into(),
                expires: 60,
                q: 1000,
                flow: Some(flow.to_string()),
            }]),
        };
        let metadata = BTreeMap::from([(
            contact.into(),
            ContactMetadata {
                flow_id: Some(flow),
                ..Default::default()
            },
        )]);
        let (_, event) = registrar
            .register_with_metadata(1, aor, registration, metadata, |_| Ok::<_, ()>(()))
            .unwrap();
        let active = devices
            .confirm(
                1,
                Claim {
                    tenant: "2251399624",
                    aor,
                    device_key: "synthetic-device",
                    contact,
                    flow,
                },
                event.unwrap().revision,
                &mut registrar,
            )
            .unwrap();
        let offline = devices.invalidate_flow(2, flow, &mut registrar).unwrap();
        let accounts = vec![Account {
            sip_user: "m-e2e.mobile".into(),
            tenant: "2251399624".into(),
            alias: "m-e2e.mobile.2251399624".into(),
        }];
        let mut retained = BTreeMap::new(); // Simulates active pruning before disconnect delivery.
        record_disconnected(&mut retained, &accounts, "example.test", 1, &offline);
        let found = retained.get(&active.device.get().get()).unwrap();
        assert!(!found.active);
        assert!(devices.recheck_inactive(2, found));
        let mut newer_active = active.clone();
        newer_active.revision = found.revision + 1;
        newer_active.registration_revision = found.registration_revision + 1;
        let key = active.device.get().get();
        let mut candidates = BTreeMap::from([(key, newer_active.clone())]);
        let mut ordinary = BTreeMap::from([(key, newer_active.revision)]);
        assert!(registration_race_event(&candidates, &ordinary, found).is_some());
        ordinary.clear(); // Wake, decline, or unverified event cannot authorize pickup.
        assert!(registration_race_event(&candidates, &ordinary, found).is_none());
        ordinary.insert(key, newer_active.revision);
        let mut stale = newer_active.clone();
        stale.registration_revision = found.registration_revision;
        candidates.insert(key, stale);
        assert!(registration_race_event(&candidates, &ordinary, found).is_none());
        candidates.insert(key, newer_active.clone());
        let mut mixed = newer_active.clone();
        mixed.revision += 1;
        candidates.insert(key + 1, mixed);
        assert!(registration_race_event(&candidates, &ordinary, found).is_none());
        candidates.remove(&(key + 1));
        let mut wrong_scope = newer_active.clone();
        wrong_scope.tenant = "other".into();
        candidates.insert(key, wrong_scope);
        assert!(registration_race_event(&candidates, &ordinary, found).is_none());
        retained.insert(active.device.get().get(), newer_active);
        record_disconnected(&mut retained, &accounts, "example.test", 1, &offline);
        assert!(retained.get(&active.device.get().get()).unwrap().active);
        let mut mismatched = offline[0].clone();
        mismatched.tenant = "other".into();
        let mut rejected = BTreeMap::new();
        record_disconnected(&mut rejected, &accounts, "example.test", 1, &[mismatched]);
        assert!(rejected.is_empty());
    }
}
