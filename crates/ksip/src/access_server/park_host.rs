//! Trusted PBX offline-call host. The access owner serializes this with the
//! registrar, device store and flow registry; all network effects follow native
//! state commit and journal reservation.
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
    ws_access::Registry,
    ws_upstream::{Coordinator, Event},
};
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
struct Pending {
    engine: Engine,
    transaction: TransactionId,
    revision: u64,
    event: DeviceEvent,
    identity: Identity,
    caller: String,
    deadline_ms: u64,
    waiting: bool,
}
struct Call {
    tenant: String,
    aor: String,
    call_id: String,
    wake: String,
    deadline_ms: u64,
    cancel: bool,
}
pub struct ParkHost {
    path: park_path::Path<ksip_runtime::Initialization>,
    policy: policy::PolicyWorker,
    initialization: Arc<ksip_runtime::Initialization>,
    accounts: Vec<Account>,
    devices: BTreeMap<u64, DeviceEvent>,
    pending: BTreeMap<u64, Pending>,
    calls: BTreeMap<u64, Call>,
    cancel_effects: BTreeSet<String>,
    next: u64,
    max: usize,
    domain: String,
    parking_host: String,
    advertised: SocketAddr,
    pbx: SocketAddr,
    push_timeout: Duration,
}
impl ParkHost {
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
        Ok(Some(Self {
            path: park_path::Path::new(access.pending_capacity)
                .map_err(|_| "invalid park capacity")?,
            policy,
            initialization,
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
            pending: BTreeMap::new(),
            calls: BTreeMap::new(),
            cancel_effects: BTreeSet::new(),
            next: 1,
            max: access.pending_capacity,
            domain: config.domain.clone(),
            parking_host: push.parking_host.clone(),
            advertised: access.advertised,
            pbx: access.upstream,
            push_timeout: Duration::from_millis(push.timeout_ms),
        }))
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
                    self.devices
                        .insert(device.device.get().get(), device.clone());
                }
            }
            Event::Disconnected { devices, .. } => {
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
    fn account(&self, message: &Message) -> Option<&Account> {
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
        &self,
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
                    let m = Message::parse_datagram(&bytes, &ParseLimits::default())
                        .map_err(|_| "invalid native SIP")?;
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
        let Some(account) = self.account(&message).cloned() else {
            return Ok(false);
        };
        let aor = format!("sip:{}@{}", account.alias, self.domain);
        // Prefer an already-connected recipient; this path only owns a uniquely
        // identified offline mobile, and never races an active registration.
        if self
            .devices
            .values()
            .any(|e| e.active && e.tenant == account.tenant && e.aor == aor)
        {
            return Ok(false);
        }
        let candidates: Vec<_> = self
            .devices
            .values()
            .filter(|e| {
                !e.active
                    && e.tenant == account.tenant
                    && e.aor == aor
                    && ctx.devices.recheck_inactive(now_ms / 1000, e)
            })
            .cloned()
            .collect();
        let candidates: Vec<_> = candidates
            .into_iter()
            .filter(|e| {
                ctx.registrar
                    .recheck(now_ms / 1000, &e.aor, e.registration_revision, None)
                    .is_ok_and(|snapshot| snapshot.bindings.is_empty())
            })
            .collect();
        if candidates.len() != 1 {
            return Ok(false);
        }
        if self.pending.len() >= self.max || self.next == u64::MAX {
            return Err("offline queue full");
        }
        let event = candidates
            .into_iter()
            .next()
            .ok_or("offline device missing")?;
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
        engine.set_active_generation(self.initialization.generation);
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
        if self
            .policy
            .submit_offline_inbound(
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
            )
            .is_err()
        {
            let actions = engine.complete_route(
                transaction,
                revision,
                RouteDecision::Reply {
                    status: 503,
                    reason: "Service Unavailable".into(),
                },
                now_ms,
            );
            Self::send_pbx(ctx, actions)?;
            return Ok(true);
        }
        Self::send_pbx(ctx, out.actions)?;
        self.pending.insert(
            id,
            Pending {
                engine,
                transaction,
                revision,
                event,
                identity: Identity {
                    tenant: account.tenant,
                    aor,
                },
                caller,
                deadline_ms,
                waiting: true,
            },
        );
        Ok(true)
    }
    pub fn effect_authorized(&self, effect_id: &str, now_ms: u64) -> bool {
        self.cancel_effects.contains(effect_id)
            || self.calls.iter().any(|(id, call)| {
                call.wake == effect_id
                    && now_ms < call.deadline_ms
                    && self.path.is_waiting(*id, now_ms)
            })
    }
    pub fn effect_completed(&mut self, effect_id: &str) {
        self.cancel_effects.remove(effect_id);
    }
    pub fn wake(
        &mut self,
        ctx: &mut Context<'_>,
        wake: CommittedWake,
        now_ms: u64,
    ) -> Result<(), &'static str> {
        let flow = ctx.flows.flow(wake.flow).ok_or("closed flow")?;
        let endpoint = Endpoint::Reliable {
            peer: flow.peer,
            transport: if flow.secure {
                ReliableTransport::Wss
            } else {
                ReliableTransport::Ws
            },
            id: FlowId::new(flow.id.get()).ok_or("invalid flow")?,
        };
        let marker = ksip::push::contact::Wake {
            fingerprint: wake.fingerprint,
            decline: wake.decline,
        };
        let (id, actions) = self
            .path
            .registered(
                &marker,
                &wake.device,
                endpoint,
                now_ms,
                ctx.devices,
                ctx.registrar,
                |id| ctx.flows.is_live(id),
            )
            .map_err(|_| "park claim rejected")?;
        self.send_path(ctx, id, actions)?;
        self.cancel(ctx, id)?;
        Ok(())
    }
    fn cancel(&mut self, ctx: &mut Context<'_>, id: u64) -> Result<(), &'static str> {
        if self.cancel_effects.len() >= self.max {
            return Err("cancel journal full");
        }
        let Some(call) = self.calls.get_mut(&id) else {
            return Ok(());
        };
        if call.cancel {
            return Ok(());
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
        _start: Instant,
        now_ms: u64,
    ) -> Result<(), &'static str> {
        self.devices.retain(|_, event| {
            if event.active {
                ctx.devices
                    .recheck(now_ms / 1000, event, ctx.registrar, |flow| {
                        ctx.flows.is_live(flow)
                    })
                    .is_ok()
            } else {
                ctx.devices.recheck_inactive(now_ms / 1000, event)
            }
        });
        while let Some(done) = self.policy.try_recv() {
            let Some(mut p) = self.pending.remove(&done.id) else {
                continue;
            };
            if !p.waiting
                || done.revision != p.revision
                || now_ms >= p.deadline_ms
                || !done.allow
                || !ctx.devices.recheck_inactive(now_ms / 1000, &p.event)
                || !ctx
                    .registrar
                    .recheck(
                        now_ms / 1000,
                        &p.event.aor,
                        p.event.registration_revision,
                        None,
                    )
                    .is_ok_and(|snapshot| snapshot.bindings.is_empty())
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
            match self.path.stage(
                p.engine,
                p.transaction,
                p.revision,
                p.identity.clone(),
                p.event.device.get(),
                p.event.registration_revision,
                now_ms,
                self.initialization.clone(),
            ) {
                Ok(staged) => {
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
                    self.calls.insert(
                        staged.id,
                        Call {
                            tenant: p.identity.tenant,
                            aor: p.identity.aor,
                            call_id: staged.call_id,
                            wake: effect,
                            deadline_ms: staged.deadline_ms,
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
        let ended: Vec<_> = self
            .calls
            .iter()
            .filter_map(|(id, c)| (!c.cancel && !self.path.is_waiting(*id, now_ms)).then_some(*id))
            .collect();
        for id in ended {
            self.cancel(ctx, id)?;
        }
        self.path.reap();
        self.calls.retain(|id, _| self.path.contains_id(*id));
        Ok(())
    }
}
fn target_account<'a>(
    accounts: &'a [Account],
    advertised: SocketAddr,
    parking_host: &str,
    domain: &str,
    message: &Message,
) -> Option<&'a Account> {
    let StartLine::Request { method, uri } = message.start_line() else {
        return None;
    };
    if method != "INVITE" || message.transaction_fields().ok()?.to_tag.is_some() {
        return None;
    }
    let target = SipUri::parse(uri).ok()?;
    if target.scheme != "sip"
        || !target.host.eq_ignore_ascii_case(&parking_host)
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
        || (!to.host.eq_ignore_ascii_case(&parking_host)
            && to.host != domain
            && to.host != advertised.ip().to_string())
        || to.port.is_some_and(|port| port != advertised.port())
        || to.query.is_some()
        || to.parameters().next().is_some()
    {
        return None;
    }
    accounts.iter().find(|account| account.alias == user)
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
