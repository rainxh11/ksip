//! Bounded WS/PBX native transaction ownership. No network I/O occurs here.
//! Caller serializes this owner, registrar, device store, routing decisions and
//! transport liveness; emitted sends are attempts and require a final live check.
mod transfer;

pub fn sanitize_browser_transfer(
    message: &Message,
    alias: &str,
    domain: &str,
) -> Result<Message, Error> {
    transfer::sanitize_for(message, Some((alias, domain))).ok_or(Error::Invalid)
}

/// Strip untrusted asserted identity and credentials before retaining transfer bytes.
pub fn sanitize_transfer(message: &Message) -> Result<Message, Error> {
    transfer::sanitize(message).ok_or(Error::Invalid)
}
use super::{
    device::{DeviceEvent, Store},
    digest, secrets,
};
use crate::introspection::Identity;
use ksip_registrar::Registrar;
use ksip_sip::{Message, StartLine};
use ksip_transaction::{
    Action, Config, Engine, RouteDecision, TransactionId,
    flow::{Endpoint, FlowId, ReliableTransport},
};
use std::{
    collections::BTreeMap,
    net::SocketAddr,
    num::NonZeroU64,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Direction {
    WsToPbx,
    PbxToWs,
}
#[derive(Clone)]
pub struct Flow {
    pub id: NonZeroU64,
    pub peer: SocketAddr,
    pub secure: bool,
    pub alive: Arc<AtomicBool>,
}
#[derive(Clone)]
pub struct Settings {
    pub advertised: SocketAddr,
    pub pbx: SocketAddr,
    pub ws_domain: String,
    pub pbx_domain: String,
    pub upstream_realm: String,
    /// Operator-authorized outbound users, never supplied by a guest.
    pub authorized_users: Vec<String>,
    pub max_flows: usize,
    pub max_transactions_per_flow: usize,
}
#[derive(Clone, Copy)]
pub struct Times {
    pub monotonic_ms: u64,
    pub registrar_seconds: u64,
    pub wall_seconds: u64,
}
pub struct Bindings<'a> {
    pub devices: &'a mut Store,
    pub registrar: &'a mut Registrar,
}
#[derive(Clone)]
pub struct AuthenticatedDevice {
    pub identity: Identity,
    pub sip_user: String,
}
pub struct WsIngress<'a> {
    pub times: Times,
    pub flow: Flow,
    pub message: Message,
    pub event: Option<&'a DeviceEvent>,
    /// Host-attested identity bound to this device; required for new INVITE.
    pub authentication: Option<AuthenticatedDevice>,
}
pub struct PbxIngress<'a> {
    pub times: Times,
    pub peer: SocketAddr,
    pub message: Message,
    pub target: Option<(Flow, &'a DeviceEvent)>,
}
/// The exposed alias must come from a correlated, host-issued 2xx Contact.
pub struct DialogTarget<'a> {
    pub now_ms: u64,
    pub flow: NonZeroU64,
    pub direction: Direction,
    pub source: Endpoint,
    pub message: &'a Message,
    pub exposed_uri: &'a str,
}
pub struct RouteCompletion {
    pub times: Times,
    pub flow: NonZeroU64,
    pub direction: Direction,
    pub transaction: TransactionId,
    pub revision: u64,
    pub decision: RouteDecision,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Invalid,
    Unauthorized,
    Capacity,
    Stale,
    Ambiguous,
    Unsupported,
}
/// Host-internal native actions. Send bytes may contain private Contact values:
/// the caller must correlate and sanitize them before any transport write.
/// Submit authorization events without holding the transaction-owner boundary.
pub enum Event {
    SendWs {
        flow: NonZeroU64,
        direction: Direction,
        transaction: Option<TransactionId>,
        bytes: Vec<u8>,
    },
    SendPbx {
        flow: NonZeroU64,
        direction: Direction,
        transaction: Option<TransactionId>,
        peer: SocketAddr,
        bytes: Vec<u8>,
    },
    Authorize {
        flow: NonZeroU64,
        direction: Direction,
        transaction: TransactionId,
        revision: u64,
        deadline_ms: u64,
        message: Message,
    },
    /// Correlated PBX challenge, intercepted before native final response handling.
    Challenge {
        flow: NonZeroU64,
        direction: Direction,
        message: Message,
    },
}
struct PendingProof {
    event: DeviceEvent,
    auth: Option<AuthenticatedDevice>,
    deadline_ms: u64,
}
struct Leg {
    flow: Flow,
    proof: DeviceEvent,
    current_auth: Option<AuthenticatedDevice>,
    pinned_auth: BTreeMap<u64, PendingProof>,
    pending: BTreeMap<u64, PendingProof>,
    engine: Engine,
}
pub struct Owner {
    config: Settings,
    legs: BTreeMap<(NonZeroU64, Direction), Leg>,
    tenant_dial_users: Option<BTreeMap<String, Vec<String>>>,
    transfers: transfer::Guard,
    last_ms: u64,
    active_generation: u64,
}
fn valid_domain(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-".contains(&b))
}
fn valid_user(user: &str) -> bool {
    !user.is_empty()
        && user.len() <= 64
        && user.as_bytes()[0].is_ascii_alphanumeric()
        && user.as_bytes()[user.len() - 1].is_ascii_alphanumeric()
        && user
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-_".contains(&b))
}
fn endpoint(flow: &Flow) -> Endpoint {
    Endpoint::Reliable {
        peer: flow.peer,
        transport: if flow.secure {
            ReliableTransport::Wss
        } else {
            ReliableTransport::Ws
        },
        id: FlowId::new(flow.id.get()).expect("nonzero"),
    }
}
fn header_user<'a>(message: &'a Message, name: &'a str) -> Option<&'a str> {
    let mut values = message.header_values(name);
    let value = values.next()?;
    if values.next().is_some() {
        return None;
    }
    let (_, tail) = value.split_once('<')?;
    let (uri, _) = tail.split_once('>')?;
    let (user, _) = uri.strip_prefix("sip:")?.split_once('@')?;
    (!user.is_empty()).then_some(user)
}
fn device_user(event: &DeviceEvent, direction: Direction) -> Option<String> {
    let (user, _) = event.aor.strip_prefix("sip:")?.split_once('@')?;
    if direction == Direction::PbxToWs {
        let suffix = format!(".{}", event.tenant);
        Some(user.strip_suffix(&suffix)?.to_owned())
    } else {
        Some(user.to_owned())
    }
}
impl Owner {
    /// Whether this exact flow incarnation still owns the native transaction.
    /// A disconnected flow can retain transactions until native timers expire.
    pub fn transaction_live(&self, flow: &Flow, direction: Direction, id: TransactionId) -> bool {
        self.legs.get(&(flow.id, direction)).is_some_and(|leg| {
            leg.flow.peer == flow.peer
                && leg.flow.secure == flow.secure
                && Arc::ptr_eq(&leg.flow.alive, &flow.alive)
                && leg.engine.transaction_generation(id).is_some()
        })
    }
    /// Query a transaction or its originating dialog in the exact flow leg.
    /// The caller must advance native timers before using this to release state.
    pub fn transaction_or_dialog_live(
        &self,
        flow: &Flow,
        direction: Direction,
        id: TransactionId,
        generation: u64,
        now: u64,
    ) -> bool {
        self.legs.get(&(flow.id, direction)).is_some_and(|leg| {
            leg.flow.peer == flow.peer
                && leg.flow.secure == flow.secure
                && Arc::ptr_eq(&leg.flow.alive, &flow.alive)
                && leg.engine.transaction_or_dialog_live(id, generation, now)
        })
    }
    /// Change only the generation used by future transactions. Existing native
    /// transactions and dialogs keep their already-pinned generation.
    pub fn set_generation(&mut self, generation: u64) -> Result<(), Error> {
        if generation == 0 {
            return Err(Error::Invalid);
        }
        self.active_generation = generation;
        for leg in self.legs.values_mut() {
            leg.engine.set_active_generation(generation);
        }
        Ok(())
    }
    pub fn new(config: Settings) -> Result<Self, Error> {
        if config.advertised.port() == 0
            || config.pbx.port() == 0
            || config.advertised == config.pbx
            || !valid_domain(&config.ws_domain)
            || !valid_domain(&config.pbx_domain)
            || config.upstream_realm.is_empty()
            || config.upstream_realm.len() > 128
            || config.upstream_realm.chars().any(char::is_control)
            || config.authorized_users.len() > 1024
            || config
                .authorized_users
                .iter()
                .enumerate()
                .any(|(i, user)| !valid_user(user) || config.authorized_users[..i].contains(user))
            || config.max_flows == 0
            || config.max_flows > 4096
            || config.max_transactions_per_flow == 0
            || config.max_transactions_per_flow
                > ksip_config::AccessConfig::MAX_TRANSACTIONS_PER_FLOW
        {
            return Err(Error::Invalid);
        }
        Ok(Self {
            config,
            legs: BTreeMap::new(),
            tenant_dial_users: None,
            transfers: transfer::Guard::default(),
            last_ms: 0,
            active_generation: 1,
        })
    }
    /// Transfers are disabled until the host grants exact tenant scopes.
    #[cfg(test)]
    pub fn enable_transfer(&mut self, tenant: &str) -> Result<(), Error> {
        let mut scopes = BTreeMap::new();
        scopes.insert(tenant.to_owned(), self.config.authorized_users.clone());
        self.set_tenant_dial_users(scopes)
    }
    /// Configure host-authorized targets before any dialog is created.
    pub fn set_tenant_dial_users(
        &mut self,
        scopes: BTreeMap<String, Vec<String>>,
    ) -> Result<(), Error> {
        if self.tenant_dial_users.is_some()
            || !self.legs.is_empty()
            || scopes.len() > 256
            || scopes.iter().any(|(tenant, users)| {
                !valid_user(tenant)
                    || users.len() > self.config.authorized_users.len()
                    || users.iter().enumerate().any(|(i, user)| {
                        !self.config.authorized_users.contains(user) || users[..i].contains(user)
                    })
            })
        {
            return Err(Error::Invalid);
        }
        self.tenant_dial_users = Some(scopes);
        Ok(())
    }
    /// Advance existing legs only for the same committed device and flow incarnation.
    /// Sensitive operations still recheck the event against the live stores.
    pub fn refresh_flow_proof(&mut self, flow: &Flow, event: &DeviceEvent) -> Result<(), Error> {
        if !event.active || !flow.alive.load(Ordering::Acquire) {
            return Err(Error::Stale);
        }
        for ((id, _), leg) in self.legs.iter().filter(|((id, _), _)| *id == flow.id) {
            if *id != flow.id
                || leg.flow.peer != flow.peer
                || leg.flow.secure != flow.secure
                || !Arc::ptr_eq(&leg.flow.alive, &flow.alive)
                || leg.proof.tenant != event.tenant
                || leg.proof.aor != event.aor
                || leg.proof.device != event.device
                || event.revision < leg.proof.revision
                || event.registration_revision < leg.proof.registration_revision
            {
                return Err(Error::Stale);
            }
        }
        for ((id, _), leg) in &mut self.legs {
            if *id == flow.id {
                leg.proof = event.clone();
            }
        }
        Ok(())
    }
    #[allow(clippy::too_many_arguments)] // Explicitly recheck the owner-bound flow and stores.
    fn check_transfer(
        &mut self,
        key: (NonZeroU64, Direction),
        side: transfer::Side,
        message: &Message,
        now_ms: u64,
        now_seconds: u64,
        devices: &mut Store,
        registrar: &mut Registrar,
    ) -> Result<Option<transfer::Permit>, Error> {
        let method = match message.start_line() {
            StartLine::Request { method, .. } => method.as_str(),
            _ => return Ok(None),
        };
        if !matches!(method, "REFER" | "NOTIFY") {
            return Ok(None);
        }
        let leg = self.legs.get(&key).ok_or(Error::Unauthorized)?;
        let source = match side {
            transfer::Side::Ws => endpoint(&leg.flow),
            transfer::Side::Pbx => Endpoint::Udp(self.config.pbx),
        };
        if method == "NOTIFY"
            && leg.engine.correlated_at(message, source, now_ms)
            && let Some(permit) = self.transfers.duplicate(key.0, side, message, now_ms)
        {
            return Ok(Some(permit));
        }
        let allowed = self
            .tenant_dial_users
            .as_ref()
            .and_then(|scopes| scopes.get(&leg.proof.tenant))
            .ok_or(Error::Unauthorized)?;
        Self::recheck(now_seconds, &leg.flow, &leg.proof, devices, registrar)?;
        if method == "REFER" {
            let refer = transfer::refer(message, &self.config.ws_domain, allowed)
                .ok_or(Error::Unauthorized)?;
            if let Some(replaces) = &refer.replaces {
                let current = message.transaction_fields().map_err(|_| Error::Invalid)?;
                if replaces.call_id == current.call_id {
                    return Err(Error::Unauthorized);
                }
                let target = format!("sip:{}@{}", refer.target, self.config.ws_domain);
                let owned = self
                    .legs
                    .iter()
                    .filter(|((flow, _), candidate)| {
                        *flow == key.0 && candidate.proof.tenant == leg.proof.tenant
                    })
                    .filter(|(_, candidate)| {
                        candidate.engine.owns_transfer_replacement(
                            endpoint(&candidate.flow),
                            &replaces.call_id,
                            &replaces.from_tag,
                            &replaces.to_tag,
                            &target,
                            now_ms,
                        )
                    })
                    .count();
                if owned != 1 {
                    return Err(Error::Unauthorized);
                }
            }
            match self.transfers.replay(key.0, side, message, now_ms) {
                transfer::Replay::Conflict => return Err(Error::Unauthorized),
                transfer::Replay::Exact => {}
                transfer::Replay::New if !self.transfers.room(now_ms) => {
                    return Err(Error::Capacity);
                }
                transfer::Replay::New => {}
            }
            Ok(None)
        } else {
            self.transfers
                .permit(key.0, side, message, now_ms)
                .map(Some)
                .ok_or(Error::Unauthorized)
        }
    }
    fn stage_transfer(
        &mut self,
        flow: NonZeroU64,
        side: transfer::Side,
        original: &Message,
        output: &[Event],
        permit: Option<transfer::Permit>,
        now_ms: u64,
    ) -> Result<(), Error> {
        let method = match original.start_line() {
            StartLine::Request { method, .. } => method.as_str(),
            _ => return Ok(()),
        };
        if !matches!(method, "REFER" | "NOTIFY") {
            return Ok(());
        }
        let mut forwarded = None;
        for action in output {
            let bytes = match (side, action) {
                (
                    transfer::Side::Ws,
                    Event::SendPbx {
                        flow: target,
                        bytes,
                        ..
                    },
                ) if *target == flow => Some(bytes),
                (
                    transfer::Side::Pbx,
                    Event::SendWs {
                        flow: target,
                        bytes,
                        ..
                    },
                ) if *target == flow => Some(bytes),
                _ => None,
            };
            let Some(bytes) = bytes else { continue };
            let parsed = Message::parse_datagram(bytes, &ksip_sip::ParseLimits::default())
                .map_err(|_| Error::Invalid)?;
            if matches!(parsed.start_line(), StartLine::Request { method: forwarded_method, .. } if forwarded_method == method)
                && forwarded.replace(parsed).is_some()
            {
                return Err(Error::Ambiguous);
            }
        }
        if let Some(forwarded) = forwarded {
            if method == "REFER" {
                self.transfers
                    .record(flow, side, original, &forwarded, now_ms)
                    .ok_or(Error::Capacity)?;
            } else {
                self.transfers
                    .commit(permit.ok_or(Error::Unauthorized)?)
                    .ok_or(Error::Stale)?;
            }
        }
        Ok(())
    }
    fn reject_transfer(
        &self,
        key: (NonZeroU64, Direction),
        side: transfer::Side,
        message: &Message,
    ) -> Result<Vec<Event>, Error> {
        let leg = self.legs.get(&key).ok_or(Error::Stale)?;
        if !leg.flow.alive.load(Ordering::Acquire) {
            return Err(Error::Stale);
        }
        let code = if matches!(message.start_line(), StartLine::Request { method, .. } if method == "NOTIFY")
        {
            (481, "Call/Transaction Does Not Exist")
        } else {
            (403, "Forbidden")
        };
        let bytes = message
            .local_response(code.0, code.1)
            .map_err(|_| Error::Invalid)?;
        Ok(vec![match side {
            transfer::Side::Ws => Event::SendWs {
                flow: key.0,
                direction: key.1,
                transaction: None,
                bytes,
            },
            transfer::Side::Pbx => Event::SendPbx {
                flow: key.0,
                direction: key.1,
                transaction: None,
                peer: self.config.pbx,
                bytes,
            },
        }])
    }
    fn clock(&mut self, now: u64) -> Result<(), Error> {
        if now < self.last_ms {
            return Err(Error::Stale);
        }
        self.last_ms = now;
        Ok(())
    }
    fn recheck(
        now_seconds: u64,
        flow: &Flow,
        event: &DeviceEvent,
        devices: &mut Store,
        registrar: &mut Registrar,
    ) -> Result<(), Error> {
        Self::recheck_for(now_seconds, flow, event, devices, registrar, false)
    }
    fn recheck_for(
        now_seconds: u64,
        flow: &Flow,
        event: &DeviceEvent,
        devices: &mut Store,
        registrar: &mut Registrar,
        inbound_invite: bool,
    ) -> Result<(), Error> {
        if !flow.alive.load(Ordering::Acquire) || flow.peer.port() == 0 {
            return Err(Error::Stale);
        }
        let live = |id| id == flow.id && flow.alive.load(Ordering::Acquire);
        let proof = if inbound_invite {
            devices.recheck_invite(now_seconds, event, registrar, live, true)
        } else {
            devices.recheck_route(now_seconds, event, registrar, live)
        }
        .map_err(|_| Error::Unauthorized)?;
        if proof.flow != flow.id {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }
    fn make_leg(&self, flow: Flow, proof: DeviceEvent, direction: Direction) -> Result<Leg, Error> {
        if flow.peer == self.config.pbx || flow.peer == self.config.advertised {
            return Err(Error::Invalid);
        }
        let (source, target, domain, target_domain) = match direction {
            Direction::WsToPbx => (
                flow.peer,
                self.config.pbx,
                &self.config.ws_domain,
                &self.config.pbx_domain,
            ),
            Direction::PbxToWs => (
                self.config.pbx,
                flow.peer,
                &self.config.pbx_domain,
                &self.config.ws_domain,
            ),
        };
        let mut engine = Engine::new(Config {
            advertised: self.config.advertised,
            trusted_ingress: source,
            upstream: target,
            alternate: None,
            domain: domain.clone(),
            target_domain: target_domain.clone(),
            max_transactions: self.config.max_transactions_per_flow,
        });
        engine.set_active_generation(self.active_generation);
        engine.reserve_dialog_teardown();
        if self.tenant_dial_users.is_some() {
            engine.enable_dialog_transfer();
        }
        if !engine.enable_access_bodyless_update(self.config.pbx) {
            return Err(Error::Invalid);
        }
        if direction == Direction::WsToPbx
            && self
                .config
                .authorized_users
                .iter()
                .any(|user| !engine.authorize_uri_user(user))
        {
            return Err(Error::Invalid);
        }
        if !engine.bind_reliable_endpoint(endpoint(&flow)) {
            return Err(Error::Invalid);
        }
        Ok(Leg {
            flow,
            proof,
            current_auth: None,
            pinned_auth: BTreeMap::new(),
            pending: BTreeMap::new(),
            engine,
        })
    }
    fn output(
        config: &Settings,
        leg: &mut Leg,
        direction: Direction,
        actions: Vec<Action>,
        now_ms: u64,
    ) -> Result<Vec<Event>, Error> {
        let mut out = Vec::new();
        for action in actions {
            match action {
                Action::Send { peer, bytes } if peer == config.pbx => {
                    let transaction = leg.engine.emitted_transaction(Endpoint::Udp(peer), &bytes);
                    out.push(Event::SendPbx {
                        flow: leg.flow.id,
                        direction,
                        transaction,
                        peer,
                        bytes,
                    })
                }
                Action::Send { peer, bytes } if peer == leg.flow.peer => {
                    if leg.flow.alive.load(Ordering::Acquire) {
                        let transaction =
                            leg.engine.emitted_transaction(endpoint(&leg.flow), &bytes);
                        out.push(Event::SendWs {
                            flow: leg.flow.id,
                            direction,
                            transaction,
                            bytes,
                        });
                    }
                }
                Action::Send { .. } => return Err(Error::Stale),
                Action::Route {
                    id,
                    revision,
                    message,
                    ..
                } => {
                    let deadline_ms = now_ms.checked_add(32_000).ok_or(Error::Stale)?;
                    leg.pending.insert(
                        id.0,
                        PendingProof {
                            event: leg.proof.clone(),
                            auth: leg.current_auth.clone(),
                            deadline_ms,
                        },
                    );
                    out.push(Event::Authorize {
                        flow: leg.flow.id,
                        direction,
                        transaction: id,
                        revision,
                        deadline_ms,
                        message,
                    });
                }
                Action::Media(_) | Action::MediaFailure { .. } => return Err(Error::Unsupported),
            }
        }
        Ok(out)
    }
    /// Process an initial or correlated WS message. `message` must already be
    /// transformed and authorized by host ingress; new INVITEs additionally bind
    /// their From user to the freshly rechecked committed device.
    pub fn receive_ws(
        &mut self,
        input: WsIngress<'_>,
        bindings: &mut Bindings<'_>,
    ) -> Result<Vec<Event>, Error> {
        let WsIngress {
            times:
                Times {
                    monotonic_ms: now_ms,
                    registrar_seconds: now_seconds,
                    wall_seconds,
                },
            flow,
            message,
            event,
            authentication,
        } = input;
        let Bindings { devices, registrar } = bindings;
        self.clock(now_ms)?;
        if !flow.alive.load(Ordering::Acquire) {
            return Err(Error::Stale);
        }
        let ep = endpoint(&flow);
        let matched: Vec<_> = self
            .legs
            .iter()
            .filter(|((id, _), leg)| {
                *id == flow.id && leg.engine.is_correlated_endpoint(&message, ep)
            })
            .map(|(key, _)| *key)
            .collect();
        if matched.len() > 1 {
            return Err(Error::Ambiguous);
        }
        let key = if let Some(key) = matched.first() {
            *key
        } else {
            let event = event.ok_or(Error::Unauthorized)?;
            let target_user = match message.start_line() {
                StartLine::Request { uri, .. } => uri
                    .strip_prefix("sip:")
                    .and_then(|u| u.split_once('@'))
                    .filter(|(_, host)| *host == self.config.ws_domain)
                    .map(|(user, _)| user)
                    .ok_or(Error::Unauthorized)?,
                _ => return Err(Error::Unauthorized),
            };
            if !self
                .config
                .authorized_users
                .iter()
                .any(|allowed| allowed == target_user)
            {
                return Err(Error::Unauthorized);
            }
            if self.tenant_dial_users.as_ref().is_some_and(|scopes| {
                !scopes
                    .get(&event.tenant)
                    .is_some_and(|users| users.iter().any(|user| user == target_user))
            }) {
                return Err(Error::Unauthorized);
            }

            if !matches!(message.start_line(),StartLine::Request{method,..} if method=="INVITE")
                || message
                    .transaction_fields()
                    .map_err(|_| Error::Invalid)?
                    .to_tag
                    .is_some()
                || header_user(&message, "from")
                    != device_user(event, Direction::WsToPbx).as_deref()
            {
                return Err(Error::Unauthorized);
            }
            let auth = authentication.ok_or(Error::Unauthorized)?;
            let alias = format!("{}.{}", auth.sip_user, event.tenant);
            if auth.identity.expires_at <= wall_seconds
                || auth.identity.tenant != event.tenant
                || device_user(event, Direction::WsToPbx).as_deref() != Some(alias.as_str())
                || !(auth.sip_user == auth.identity.user
                    || auth.sip_user == format!("m-{}", auth.identity.user)
                    || auth.sip_user == format!("d-{}", auth.identity.user))
            {
                return Err(Error::Unauthorized);
            }
            Self::recheck(now_seconds, &flow, event, devices, registrar)?;
            let key = (flow.id, Direction::WsToPbx);
            if !self.legs.contains_key(&key) {
                if !self.legs.keys().any(|(id, _)| *id == flow.id)
                    && self
                        .legs
                        .keys()
                        .map(|(id, _)| *id)
                        .collect::<std::collections::BTreeSet<_>>()
                        .len()
                        >= self.config.max_flows
                {
                    return Err(Error::Capacity);
                }
                let leg = self.make_leg(flow.clone(), event.clone(), Direction::WsToPbx)?;
                self.legs.insert(key, leg);
            } else {
                let leg = self.legs.get_mut(&key).ok_or(Error::Stale)?;
                if leg.flow.peer != flow.peer
                    || leg.flow.secure != flow.secure
                    || !Arc::ptr_eq(&leg.flow.alive, &flow.alive)
                {
                    return Err(Error::Stale);
                }
                leg.proof = event.clone();
            }
            let leg = self.legs.get_mut(&key).ok_or(Error::Stale)?;
            leg.pinned_auth
                .retain(|_, pinned| now_ms < pinned.deadline_ms);
            if leg.pinned_auth.len() >= self.config.max_transactions_per_flow {
                return Err(Error::Capacity);
            }
            leg.current_auth = Some(auth);
            key
        };
        let transfer_request = matches!(message.start_line(), StartLine::Request { method, .. } if matches!(method.as_str(), "REFER" | "NOTIFY"));
        let transfer_original = transfer_request.then(|| message.clone());
        let refer_rejection = (matches!(
            message.start_line(),
            StartLine::Response {
                status: 300..=699,
                ..
            }
        ) && message
            .transaction_fields()
            .is_ok_and(|tx| tx.cseq_method == "REFER"))
        .then(|| message.clone());
        let permit = match self.check_transfer(
            key,
            transfer::Side::Ws,
            &message,
            now_ms,
            now_seconds,
            devices,
            registrar,
        ) {
            Ok(permit) => permit,
            Err(_) if transfer_request => {
                return self.reject_transfer(key, transfer::Side::Ws, &message);
            }
            Err(error) => return Err(error),
        };
        let message = if let Some(id) = permit
            .as_ref()
            .and_then(transfer::Permit::original_event_id)
        {
            transfer::restore_event_id(&message, id).ok_or(Error::Invalid)?
        } else {
            message
        };
        let leg = self.legs.get_mut(&key).ok_or(Error::Stale)?;
        if leg.flow.peer != flow.peer
            || leg.flow.secure != flow.secure
            || !Arc::ptr_eq(&leg.flow.alive, &flow.alive)
        {
            return Err(Error::Stale);
        }
        let outcome = leg.engine.receive_endpoint(message, ep, now_ms);
        if !outcome.handled {
            return Err(Error::Invalid);
        }
        let output = Self::output(&self.config, leg, key.1, outcome.actions, now_ms)?;
        if let Some(response) = refer_rejection {
            self.transfers.reject(key.0, transfer::Side::Ws, &response);
        }
        if let Some(original) = transfer_original {
            self.stage_transfer(
                key.0,
                transfer::Side::Ws,
                &original,
                &output,
                permit,
                now_ms,
            )?;
        }
        Ok(output)
    }
    /// Trusted PBX messages use a fixed peer. A fresh proof is required for a
    /// new initial INVITE; existing native transactions/dialogs need no re-auth.
    pub fn receive_pbx(
        &mut self,
        input: PbxIngress<'_>,
        bindings: &mut Bindings<'_>,
    ) -> Result<Vec<Event>, Error> {
        let PbxIngress {
            times:
                Times {
                    monotonic_ms: now_ms,
                    registrar_seconds: now_seconds,
                    wall_seconds: _,
                },
            peer,
            message,
            target,
        } = input;
        let Bindings { devices, registrar } = bindings;
        self.clock(now_ms)?;
        if peer != self.config.pbx {
            return Err(Error::Unauthorized);
        }
        let matched: Vec<_> = self
            .legs
            .iter()
            .filter(|(_, leg)| {
                leg.engine
                    .is_correlated_endpoint(&message, Endpoint::Udp(peer))
            })
            .map(|(key, _)| *key)
            .collect();
        if matched.len() > 1 {
            return Err(Error::Ambiguous);
        }
        let key = if let Some(key) = matched.first() {
            *key
        } else {
            let (flow, event) = target.ok_or(Error::Unauthorized)?;
            if !matches!(message.start_line(),StartLine::Request{method,..} if method=="INVITE")
                || message
                    .transaction_fields()
                    .map_err(|_| Error::Invalid)?
                    .to_tag
                    .is_some()
                || header_user(&message, "to") != device_user(event, Direction::PbxToWs).as_deref()
            {
                return Err(Error::Unauthorized);
            }
            let expected_user =
                device_user(event, Direction::PbxToWs).ok_or(Error::Unauthorized)?;
            if !matches!(message.start_line(), StartLine::Request{uri,..} if uri == &format!("sip:{}@{}",expected_user,self.config.pbx_domain))
            {
                return Err(Error::Unauthorized);
            }
            Self::recheck_for(now_seconds, &flow, event, devices, registrar, true)?;
            let key = (flow.id, Direction::PbxToWs);
            if !self.legs.contains_key(&key) {
                if !self.legs.keys().any(|(id, _)| *id == flow.id)
                    && self
                        .legs
                        .keys()
                        .map(|(id, _)| *id)
                        .collect::<std::collections::BTreeSet<_>>()
                        .len()
                        >= self.config.max_flows
                {
                    return Err(Error::Capacity);
                }
                let leg = self.make_leg(flow.clone(), event.clone(), Direction::PbxToWs)?;
                self.legs.insert(key, leg);
            } else {
                let leg = self.legs.get_mut(&key).ok_or(Error::Stale)?;
                if !leg.flow.alive.load(Ordering::Acquire) {
                    return Err(Error::Stale);
                }
                if leg.flow.peer != flow.peer
                    || leg.flow.secure != flow.secure
                    || !Arc::ptr_eq(&leg.flow.alive, &flow.alive)
                {
                    return Err(Error::Stale);
                }
                leg.proof = event.clone();
            }
            if !self
                .legs
                .get_mut(&key)
                .ok_or(Error::Stale)?
                .engine
                .authorize_uri_user(&expected_user)
            {
                return Err(Error::Unauthorized);
            }
            key
        };
        let transfer_request = matches!(message.start_line(), StartLine::Request { method, .. } if matches!(method.as_str(), "REFER" | "NOTIFY"));
        let transfer_original = transfer_request.then(|| message.clone());
        let refer_rejection = (matches!(
            message.start_line(),
            StartLine::Response {
                status: 300..=699,
                ..
            }
        ) && message
            .transaction_fields()
            .is_ok_and(|tx| tx.cseq_method == "REFER"))
        .then(|| message.clone());
        let permit = match self.check_transfer(
            key,
            transfer::Side::Pbx,
            &message,
            now_ms,
            now_seconds,
            devices,
            registrar,
        ) {
            Ok(permit) => permit,
            Err(_) if transfer_request => {
                return self.reject_transfer(key, transfer::Side::Pbx, &message);
            }
            Err(error) => return Err(error),
        };
        let message = if let Some(id) = permit
            .as_ref()
            .and_then(transfer::Permit::original_event_id)
        {
            transfer::restore_event_id(&message, id).ok_or(Error::Invalid)?
        } else {
            message
        };
        let leg = self.legs.get_mut(&key).ok_or(Error::Stale)?;
        if !leg.flow.alive.load(Ordering::Acquire) {
            return Err(Error::Stale);
        }
        if matches!(
            message.start_line(),
            StartLine::Response {
                status: 401 | 407,
                ..
            }
        ) && message
            .transaction_fields()
            .is_ok_and(|tx| tx.cseq_method == "INVITE")
        {
            if leg
                .engine
                .digest_snapshot(&message, Endpoint::Udp(peer), now_ms)
                .is_some()
            {
                return Ok(vec![Event::Challenge {
                    flow: leg.flow.id,
                    direction: key.1,
                    message,
                }]);
            }
            // Only native retransmitted-challenge ACKs may leave this path;
            // never forward an upstream authentication challenge to a browser.
            let outcome = leg
                .engine
                .receive_endpoint(message, Endpoint::Udp(peer), now_ms);
            let safe: Vec<_> = outcome.actions.into_iter().filter(|a| matches!(a, Action::Send {peer: target, bytes} if *target == peer && bytes.starts_with(b"ACK "))).collect();
            return Self::output(&self.config, leg, key.1, safe, now_ms);
        }
        let outcome = leg
            .engine
            .receive_endpoint(message, Endpoint::Udp(peer), now_ms);
        if !outcome.handled {
            return Err(Error::Invalid);
        }
        let output = Self::output(&self.config, leg, key.1, outcome.actions, now_ms)?;
        if let Some(response) = refer_rejection {
            self.transfers.reject(key.0, transfer::Side::Pbx, &response);
        }
        if let Some(original) = transfer_original {
            self.stage_transfer(
                key.0,
                transfer::Side::Pbx,
                &original,
                &output,
                permit,
                now_ms,
            )?;
        }
        Ok(output)
    }
    /// Commit only a still-current native revision after a fresh binding recheck.
    pub fn complete_route(
        &mut self,
        input: RouteCompletion,
        bindings: &mut Bindings<'_>,
    ) -> Result<Vec<Event>, Error> {
        let RouteCompletion {
            times:
                Times {
                    monotonic_ms: now_ms,
                    registrar_seconds: now_seconds,
                    wall_seconds,
                },
            flow,
            direction,
            transaction,
            revision,
            decision,
        } = input;
        let Bindings { devices, registrar } = bindings;
        self.clock(now_ms)?;
        let leg = self.legs.get_mut(&(flow, direction)).ok_or(Error::Stale)?;
        let proof = leg.pending.get(&transaction.0).ok_or(Error::Stale)?;
        if now_ms >= proof.deadline_ms {
            return Err(Error::Stale);
        }
        Self::recheck_for(
            now_seconds,
            &leg.flow,
            &proof.event,
            devices,
            registrar,
            direction == Direction::PbxToWs,
        )?;
        if proof
            .auth
            .as_ref()
            .is_some_and(|auth| auth.identity.expires_at <= wall_seconds)
        {
            return Err(Error::Unauthorized);
        }
        if matches!(
            decision,
            RouteDecision::Fork { .. }
                | RouteDecision::Redirect { .. }
                | RouteDecision::EditedRelay { .. }
        ) {
            return Err(Error::Unsupported);
        }
        let pin_deadline = now_ms.checked_add(213_000).ok_or(Error::Stale)?;
        let relay = matches!(&decision, RouteDecision::Relay { .. });
        let actions = leg
            .engine
            .complete_route(transaction, revision, decision, now_ms);
        let forwarded = actions.iter().any(|action| matches!(action, Action::Send {peer,bytes} if *peer == self.config.pbx && bytes.starts_with(b"INVITE ")));
        if let Some(mut auth) = leg.pending.remove(&transaction.0)
            && relay
            && forwarded
            && auth.auth.is_some()
        {
            auth.deadline_ms = pin_deadline;
            leg.pinned_auth.insert(transaction.0, auth);
        }
        Self::output(&self.config, leg, direction, actions, now_ms)
    }
    /// Reauthorize the transaction-pinned attested identity and atomically
    /// install one native ACK/retry before returning sensitive send actions.
    pub fn retry_challenge(
        &mut self,
        times: Times,
        flow: NonZeroU64,
        direction: Direction,
        response: &Message,
        credentials: &secrets::Snapshot,
        bindings: &mut Bindings<'_>,
    ) -> Result<Vec<Event>, Error> {
        self.clock(times.monotonic_ms)?;
        if direction != Direction::WsToPbx {
            return Err(Error::Unsupported);
        }
        let leg = self.legs.get_mut(&(flow, direction)).ok_or(Error::Stale)?;
        let snapshot = leg
            .engine
            .digest_snapshot(response, Endpoint::Udp(self.config.pbx), times.monotonic_ms)
            .ok_or(Error::Stale)?;
        let proof = leg
            .pinned_auth
            .get(&snapshot.id.0)
            .ok_or(Error::Unauthorized)?;
        if times.monotonic_ms >= proof.deadline_ms {
            return Err(Error::Stale);
        }
        Self::recheck(
            times.registrar_seconds,
            &leg.flow,
            &proof.event,
            bindings.devices,
            bindings.registrar,
        )?;
        let auth = proof.auth.as_ref().ok_or(Error::Unauthorized)?;
        let actions = digest::challenge(
            &mut leg.engine,
            credentials,
            digest::Binding {
                id: snapshot.id,
                generation: snapshot.generation,
                identity: &auth.identity,
                sip_user: &auth.sip_user,
                realm: &self.config.upstream_realm,
            },
            response,
            Endpoint::Udp(self.config.pbx),
            digest::Timing {
                now: times.monotonic_ms,
                wall: times.wall_seconds,
            },
        )
        .map_err(|_| Error::Unauthorized)?;
        Self::output(&self.config, leg, direction, actions, times.monotonic_ms)
    }
    pub fn tick(&mut self, now_ms: u64) -> Result<Vec<Event>, Error> {
        self.clock(now_ms)?;
        self.legs
            .retain(|_, leg| leg.flow.alive.load(Ordering::Acquire));
        let mut out = Vec::new();
        for ((_, direction), leg) in &mut self.legs {
            leg.pending
                .retain(|_, pending| now_ms < pending.deadline_ms);
            leg.pinned_auth
                .retain(|_, pending| now_ms < pending.deadline_ms);
            let actions = leg.engine.tick(now_ms);
            out.extend(Self::output(
                &self.config,
                leg,
                *direction,
                actions,
                now_ms,
            )?);
        }
        self.legs.retain(|_, leg| {
            !leg.pending.is_empty()
                || !leg.pinned_auth.is_empty()
                || leg.engine.references_endpoint(endpoint(&leg.flow))
        });
        Ok(out)
    }
    /// Return one unique native leg after URI alias restoration. This is only
    /// correlation, not authorization; ambiguous matches fail closed.
    pub fn correlated_leg(
        &self,
        now_ms: u64,
        source: Endpoint,
        message: &Message,
    ) -> Option<(NonZeroU64, Direction)> {
        if now_ms < self.last_ms {
            return None;
        }
        let mut matched = self
            .legs
            .iter()
            .filter(|(_, leg)| {
                leg.flow.alive.load(Ordering::Acquire)
                    && (source == endpoint(&leg.flow) || source == Endpoint::Udp(self.config.pbx))
                    && leg.engine.correlated_at(message, source, now_ms)
            })
            .map(|(key, _)| *key);
        let key = matched.next()?;
        if matched.next().is_some() {
            return None;
        }
        Some(key)
    }
    /// Return only the native pinned target after exact, caller-validated alias
    /// comparison and full endpoint/dialog/CSeq verification. No state is changed.
    pub fn dialog_target(&self, request: DialogTarget<'_>) -> Option<String> {
        if request.now_ms < self.last_ms || request.exposed_uri.len() > 2048 {
            return None;
        }
        let leg = self.legs.get(&(request.flow, request.direction))?;
        if !leg.flow.alive.load(Ordering::Acquire) {
            return None;
        }
        if request.source != endpoint(&leg.flow) && request.source != Endpoint::Udp(self.config.pbx)
        {
            return None;
        }
        leg.engine.resolve_exposed_dialog_target(
            request.message,
            request.source,
            request.exposed_uri,
            request.now_ms,
        )
    }
    /// Stop dispatch to a dead flow. Existing native state is discarded; callers
    /// must treat remote dialog outcome as unknown, not fabricate a BYE.
    pub fn disconnect(&mut self, flow: NonZeroU64) {
        self.legs.retain(|(id, _), _| *id != flow);
        self.transfers.disconnect(flow);
    }
}

#[cfg(test)]
mod tests {
    use super::super::device::Claim;
    use super::*;
    use ksip_registrar::{Changes, ContactMetadata, ContactUpdate, Limits, Registration};
    use ksip_sip::ParseLimits;
    fn setup() -> (Owner, Flow, DeviceEvent, Store, Registrar) {
        let flow = Flow {
            id: NonZeroU64::new(77).unwrap(),
            peer: "127.0.0.1:4000".parse().unwrap(),
            secure: false,
            alive: Arc::new(AtomicBool::new(true)),
        };
        let aor = "sip:alice.blue@lab.invalid";
        let contact = "sip:alice@client.invalid;transport=ws";
        let mut registrar = Registrar::new(Limits::default(), &[aor]).unwrap();
        let update = ContactUpdate {
            uri: contact.into(),
            expires: 300,
            q: 1000,
            flow: Some("77".into()),
        };
        let metadata = BTreeMap::from([(
            contact.into(),
            ContactMetadata {
                flow_id: Some(flow.id),
                ..Default::default()
            },
        )]);
        let (_, event) = registrar
            .register_with_metadata(
                0,
                aor,
                Registration {
                    aor: aor.into(),
                    call_id: "registration".into(),
                    cseq: 1,
                    updates: Changes::Contacts(vec![update]),
                },
                metadata,
                |_| Ok::<_, ()>(()),
            )
            .unwrap();
        let mut devices = Store::new(4).unwrap();
        let event = devices
            .confirm(
                0,
                Claim {
                    tenant: "blue",
                    aor,
                    device_key: "test-device",
                    contact,
                    flow: flow.id,
                },
                event.unwrap().revision,
                &mut registrar,
            )
            .unwrap();
        let owner = Owner::new(Settings {
            advertised: "127.0.0.1:5062".parse().unwrap(),
            pbx: "127.0.0.1:5060".parse().unwrap(),
            ws_domain: "ws.invalid".into(),
            pbx_domain: "pbx.invalid".into(),
            upstream_realm: "lab".into(),
            authorized_users: vec!["bob".into()],
            max_flows: 4,
            max_transactions_per_flow: 8,
        })
        .unwrap();
        (owner, flow, event, devices, registrar)
    }
    fn times(ms: u64) -> Times {
        Times {
            monotonic_ms: ms,
            registrar_seconds: ms / 1000,
            wall_seconds: 1,
        }
    }
    fn ws_invite() -> Message {
        Message::parse_datagram(b"INVITE sip:bob@ws.invalid SIP/2.0\r\nVia: SIP/2.0/WS client.invalid;branch=z9hG4bK-client\r\nFrom: <sip:alice.blue@lab.invalid>;tag=from\r\nTo: <sip:bob@ws.invalid>\r\nCall-ID: call-1\r\nCSeq: 1 INVITE\r\nMax-Forwards: 70\r\nContact: <sip:alice@client.invalid;transport=ws>\r\nContent-Length: 0\r\n\r\n",&ParseLimits::default()).unwrap()
    }
    fn route(events: &[Event]) -> (TransactionId, u64) {
        events
            .iter()
            .find_map(|e| match e {
                Event::Authorize {
                    transaction,
                    revision,
                    ..
                } => Some((*transaction, *revision)),
                _ => None,
            })
            .unwrap()
    }
    fn send_pbx(events: &[Event]) -> Message {
        let bytes = events
            .iter()
            .find_map(|e| match e {
                Event::SendPbx { bytes, .. } => Some(bytes),
                _ => None,
            })
            .unwrap();
        Message::parse_datagram(bytes, &ParseLimits::default()).unwrap()
    }
    fn receive_ws(
        owner: &mut Owner,
        flow: &Flow,
        event: Option<&DeviceEvent>,
        message: Message,
        devices: &mut Store,
        registrar: &mut Registrar,
        ms: u64,
    ) -> Result<Vec<Event>, Error> {
        owner.receive_ws(
            WsIngress {
                times: times(ms),
                flow: flow.clone(),
                message,
                event,
                authentication: Some(AuthenticatedDevice {
                    identity: Identity {
                        subject: "synthetic".into(),
                        user: "alice".into(),
                        tenant: "blue".into(),
                        expires_at: 2000,
                    },
                    sip_user: "alice".into(),
                }),
            },
            &mut Bindings { devices, registrar },
        )
    }
    #[test]
    fn generation_updates_future_work_and_preserves_existing_transaction() {
        let (mut owner, flow, event, mut devices, mut registrar) = setup();
        assert!(owner.set_generation(0).is_err());
        owner.set_generation(7).unwrap();
        let actions = receive_ws(
            &mut owner,
            &flow,
            Some(&event),
            ws_invite(),
            &mut devices,
            &mut registrar,
            1,
        )
        .unwrap();
        let (id, _) = route(&actions);
        assert_eq!(
            owner.legs[&(flow.id, Direction::WsToPbx)]
                .engine
                .transaction_generation(id),
            Some(7)
        );
        owner.set_generation(8).unwrap();
        assert_eq!(
            owner.legs[&(flow.id, Direction::WsToPbx)]
                .engine
                .transaction_generation(id),
            Some(7)
        );
    }
    #[test]
    fn transaction_lifetime_is_scoped_to_exact_flow_incarnation() {
        let (mut owner, flow, event, mut devices, mut registrar) = setup();
        let actions = receive_ws(
            &mut owner,
            &flow,
            Some(&event),
            ws_invite(),
            &mut devices,
            &mut registrar,
            1,
        )
        .unwrap();
        let (id, _) = route(&actions);
        assert!(owner.transaction_live(&flow, Direction::WsToPbx, id));
        assert!(owner.transaction_or_dialog_live(&flow, Direction::WsToPbx, id, 1, 1));
        assert!(!owner.transaction_or_dialog_live(&flow, Direction::WsToPbx, id, 2, 1));
        assert!(!owner.transaction_live(&flow, Direction::PbxToWs, id));
        let mut replacement = flow.clone();
        replacement.alive = Arc::new(AtomicBool::new(true));
        assert!(!owner.transaction_live(&replacement, Direction::WsToPbx, id));
        assert!(!owner.transaction_or_dialog_live(&replacement, Direction::WsToPbx, id, 1, 1));
        let mut other_peer = flow.clone();
        other_peer.peer = "127.0.0.1:5099".parse().unwrap();
        assert!(!owner.transaction_live(&other_peer, Direction::WsToPbx, id));
        owner.disconnect(flow.id);
        assert!(!owner.transaction_live(&flow, Direction::WsToPbx, id));
    }
    fn complete(
        owner: &mut Owner,
        flow: &Flow,
        tx: TransactionId,
        revision: u64,
        devices: &mut Store,
        registrar: &mut Registrar,
        ms: u64,
    ) -> Result<Vec<Event>, Error> {
        owner.complete_route(
            RouteCompletion {
                times: times(ms),
                flow: flow.id,
                direction: Direction::WsToPbx,
                transaction: tx,
                revision,
                decision: RouteDecision::Relay {
                    uri: "sip:bob@pbx.invalid".into(),
                },
            },
            &mut Bindings { devices, registrar },
        )
    }
    #[test]
    fn duplicate_invite_cancel_and_challenge_are_native_scoped() {
        let (mut owner, flow, event, mut devices, mut registrar) = setup();
        let invite = ws_invite();
        assert!(
            owner
                .make_leg(flow.clone(), event.clone(), Direction::WsToPbx)
                .is_ok(),
            "make_leg rejected"
        );
        assert!(matches!(
            receive_ws(
                &mut owner,
                &flow,
                None,
                invite.clone(),
                &mut devices,
                &mut registrar,
                1
            ),
            Err(Error::Unauthorized)
        ));
        let actions = receive_ws(
            &mut owner,
            &flow,
            Some(&event),
            invite.clone(),
            &mut devices,
            &mut registrar,
            1,
        )
        .unwrap();
        let (tx, revision) = route(&actions);
        let duplicate = receive_ws(
            &mut owner,
            &flow,
            None,
            invite.clone(),
            &mut devices,
            &mut registrar,
            2,
        )
        .unwrap();
        assert!(
            !duplicate
                .iter()
                .any(|e| matches!(e, Event::Authorize { .. }))
        );
        let sent = send_pbx(
            &complete(
                &mut owner,
                &flow,
                tx,
                revision,
                &mut devices,
                &mut registrar,
                3,
            )
            .unwrap(),
        );
        let early_challenge = Message::parse_datagram(
            &sent.local_response(401, "Unauthorized").unwrap(),
            &ParseLimits::default(),
        )
        .unwrap();
        let early_actions = owner
            .receive_pbx(
                PbxIngress {
                    times: times(3),
                    peer: "127.0.0.1:5060".parse().unwrap(),
                    message: early_challenge,
                    target: None,
                },
                &mut Bindings {
                    devices: &mut devices,
                    registrar: &mut registrar,
                },
            )
            .unwrap();
        assert!(matches!(
            early_actions.as_slice(),
            [Event::Challenge { .. }]
        ));
        let cancel = invite.derive_cancel().unwrap();
        let cancelled = receive_ws(
            &mut owner,
            &flow,
            None,
            cancel,
            &mut devices,
            &mut registrar,
            4,
        )
        .unwrap();
        assert!(cancelled.iter().any(|e| matches!(e, Event::SendWs { .. })));
        let provisional = Message::parse_datagram(
            &sent.local_response(180, "Ringing").unwrap(),
            &ParseLimits::default(),
        )
        .unwrap();
        let actions = owner
            .receive_pbx(
                PbxIngress {
                    times: times(5),
                    peer: "127.0.0.1:5060".parse().unwrap(),
                    message: provisional,
                    target: None,
                },
                &mut Bindings {
                    devices: &mut devices,
                    registrar: &mut registrar,
                },
            )
            .unwrap();
        assert!(
            actions
                .iter()
                .any(|e| matches!(e,Event::SendPbx{bytes,..} if bytes.starts_with(b"CANCEL ")))
        );
        let challenge = Message::parse_datagram(
            &sent.local_response(401, "Unauthorized").unwrap(),
            &ParseLimits::default(),
        )
        .unwrap();
        let actions = owner
            .receive_pbx(
                PbxIngress {
                    times: times(6),
                    peer: "127.0.0.1:5060".parse().unwrap(),
                    message: challenge,
                    target: None,
                },
                &mut Bindings {
                    devices: &mut devices,
                    registrar: &mut registrar,
                },
            )
            .unwrap();
        assert!(
            !actions
                .iter()
                .any(|a| matches!(a, Event::Challenge { .. } | Event::SendWs { .. }))
        );
    }
    #[test]
    fn route_commit_rechecks_registration_and_connection() {
        let (mut owner, flow, event, mut devices, mut registrar) = setup();
        let actions = receive_ws(
            &mut owner,
            &flow,
            Some(&event),
            ws_invite(),
            &mut devices,
            &mut registrar,
            1,
        )
        .unwrap();
        let (tx, revision) = route(&actions);
        registrar.invalidate_flow(0, flow.id).unwrap();
        assert!(matches!(
            complete(
                &mut owner,
                &flow,
                tx,
                revision,
                &mut devices,
                &mut registrar,
                2
            ),
            Err(Error::Unauthorized)
        ));
    }
    #[test]
    fn pbx_invite_requires_exact_target_and_live_device() {
        let (mut owner, flow, event, mut devices, mut registrar) = setup();
        let pbx = "127.0.0.1:5060".parse().unwrap();
        let raw=b"INVITE sip:alice@pbx.invalid SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK-pbx\r\nFrom: <sip:bob@pbx.invalid>;tag=pbx\r\nTo: <sip:alice@ws.invalid>\r\nCall-ID: inbound\r\nCSeq: 1 INVITE\r\nContact: <sip:bob@pbx.invalid>\r\nContent-Length: 0\r\n\r\n";
        let message = Message::parse_datagram(raw, &ParseLimits::default()).unwrap();
        let actions = owner
            .receive_pbx(
                PbxIngress {
                    times: times(1),
                    peer: pbx,
                    message,
                    target: Some((flow.clone(), &event)),
                },
                &mut Bindings {
                    devices: &mut devices,
                    registrar: &mut registrar,
                },
            )
            .unwrap();
        let (tx, revision) = route(&actions);
        let actions = owner
            .complete_route(
                RouteCompletion {
                    times: times(2),
                    flow: flow.id,
                    direction: Direction::PbxToWs,
                    transaction: tx,
                    revision,
                    decision: RouteDecision::Relay {
                        uri: "sip:alice@ws.invalid".into(),
                    },
                },
                &mut Bindings {
                    devices: &mut devices,
                    registrar: &mut registrar,
                },
            )
            .unwrap();
        assert!(
            actions
                .iter()
                .any(|a| matches!(a,Event::SendWs{bytes,..} if bytes.starts_with(b"INVITE ")))
        );
    }
    fn credentials() -> secrets::Snapshot {
        use ksip_config::{AccessAccount, AccessConfig, IntrospectionConfig};
        use std::{fs, os::unix::fs::PermissionsExt};
        let dir = std::env::temp_dir().join(format!("ksip-calls-test-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("secrets.json");
        fs::write(&path,r#"{"version":1,"created_at_unix":1000,"accounts":[{"username":"alice.blue","password":"synthetic"}]}"#).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let cfg = AccessConfig {
            hide_via_topology: false,
            feature_events: None,
            dial_users: vec![],
            tenant_dial_users: BTreeMap::new(),
            ws_advertised: None,
            wss_advertised: None,
            advertised: "127.0.0.1:5062".parse().unwrap(),
            upstream: "127.0.0.1:5060".parse().unwrap(),
            allowed_sip_domain: "ws.invalid".into(),
            upstream_realm: "lab".into(),
            credential_snapshot: "secrets.json".into(),
            credential_max_age_seconds: 60,
            pending_capacity: 8,
            max_transactions_per_flow: 64,
            registration_timeout_ms: 1000,
            accounts: vec![AccessAccount {
                sip_user: "alice".into(),
                identity_name: "alice".into(),
                tenant_code: "blue".into(),
                upstream_username: "alice.blue".into(),
            }],
            introspection: IntrospectionConfig {
                endpoint: "127.0.0.1:8081".parse().unwrap(),
                path: "/introspect".into(),
                tenant_header: "blue".into(),
                basic_secret_ref: "env:KSIP_BASIC".into(),
                issuer: "https://identity.invalid".into(),
                audience: "lab".into(),
                timeout_ms: 1000,
                trusted_isolated_network: true,
            },
            push: None,
        };
        let snapshot = secrets::Snapshot::load(&dir.join("config.toml"), &cfg, 1000).unwrap();
        fs::remove_file(path).unwrap();
        fs::remove_dir(dir).unwrap();
        snapshot
    }
    #[test]
    fn digest_retry_uses_pinned_identity_and_retransmitted_challenge_ack() {
        let (mut owner, flow, event, mut devices, mut registrar) = setup();
        let actions = receive_ws(
            &mut owner,
            &flow,
            Some(&event),
            ws_invite(),
            &mut devices,
            &mut registrar,
            1,
        )
        .unwrap();
        let (tx, revision) = route(&actions);
        let sent = send_pbx(
            &complete(
                &mut owner,
                &flow,
                tx,
                revision,
                &mut devices,
                &mut registrar,
                2,
            )
            .unwrap(),
        );
        let raw=String::from_utf8(sent.local_response(401,"Unauthorized").unwrap()).unwrap().replace("Content-Length: 0\r\n","WWW-Authenticate: Digest realm=\"lab\", nonce=\"synthetic\", algorithm=MD5, qop=\"auth\"\r\nContent-Length: 0\r\n");
        let challenge = Message::parse_datagram(raw.as_bytes(), &ParseLimits::default()).unwrap();
        let peer = "127.0.0.1:5060".parse().unwrap();
        let action = owner
            .receive_pbx(
                PbxIngress {
                    times: times(3),
                    peer,
                    message: challenge.clone(),
                    target: None,
                },
                &mut Bindings {
                    devices: &mut devices,
                    registrar: &mut registrar,
                },
            )
            .unwrap();
        assert!(matches!(action.as_slice(), [Event::Challenge { .. }]));
        let credentials = credentials();
        let actions = owner
            .retry_challenge(
                Times {
                    wall_seconds: 1001,
                    ..times(4)
                },
                flow.id,
                Direction::WsToPbx,
                &challenge,
                &credentials,
                &mut Bindings {
                    devices: &mut devices,
                    registrar: &mut registrar,
                },
            )
            .unwrap();
        assert!(
            matches!(actions.as_slice(),[Event::SendPbx{bytes:ack,..},Event::SendPbx{bytes:retry,..}] if ack.starts_with(b"ACK ") && retry.starts_with(b"INVITE "))
        );
        let retried = match &actions[1] {
            Event::SendPbx { bytes, .. } => {
                Message::parse_datagram(bytes, &ParseLimits::default()).unwrap()
            }
            _ => unreachable!(),
        };
        let repeated = owner
            .receive_pbx(
                PbxIngress {
                    times: times(5),
                    peer,
                    message: challenge,
                    target: None,
                },
                &mut Bindings {
                    devices: &mut devices,
                    registrar: &mut registrar,
                },
            )
            .unwrap();
        assert!(
            matches!(repeated.as_slice(),[Event::SendPbx{bytes,..}] if bytes.starts_with(b"ACK "))
        );
        let raw = String::from_utf8(retried.local_response(200, "OK").unwrap())
            .unwrap()
            .replace(
                "Content-Length:",
                "Contact: <sip:bob@pbx.invalid>\r\nContent-Length:",
            );
        let final_response =
            Message::parse_datagram(raw.as_bytes(), &ParseLimits::default()).unwrap();
        let tag = final_response
            .transaction_fields()
            .unwrap()
            .to_tag
            .unwrap()
            .to_owned();
        let delivered = owner
            .receive_pbx(
                PbxIngress {
                    times: times(6),
                    peer,
                    message: final_response,
                    target: None,
                },
                &mut Bindings {
                    devices: &mut devices,
                    registrar: &mut registrar,
                },
            )
            .unwrap();
        let client_response = delivered
            .iter()
            .find_map(|a| match a {
                Event::SendWs { bytes, .. } => {
                    Some(Message::parse_datagram(bytes, &ParseLimits::default()).unwrap())
                }
                _ => None,
            })
            .unwrap();
        assert_eq!(client_response.transaction_fields().unwrap().cseq_number, 1);
        let ack = format!(
            "ACK sip:bob@pbx.invalid SIP/2.0\r\nVia: SIP/2.0/WS client.invalid;branch=z9hG4bK-ack-after-auth\r\nFrom: <sip:alice.blue@lab.invalid>;tag=from\r\nTo: <sip:bob@ws.invalid>;tag={tag}\r\nCall-ID: call-1\r\nCSeq: 1 ACK\r\nRoute: <sip:127.0.0.1:5062;lr>\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n"
        );
        let ack = Message::parse_datagram(ack.as_bytes(), &ParseLimits::default()).unwrap();
        let sent = send_pbx(
            &receive_ws(
                &mut owner,
                &flow,
                None,
                ack,
                &mut devices,
                &mut registrar,
                7,
            )
            .unwrap(),
        );
        assert_eq!(sent.transaction_fields().unwrap().cseq_number, 2);
        let refresh = format!(
            "INVITE sip:bob@pbx.invalid SIP/2.0\r\nVia: SIP/2.0/WS client.invalid;branch=z9hG4bK-hold\r\nFrom: <sip:alice.blue@lab.invalid>;tag=from\r\nTo: <sip:bob@ws.invalid>;tag={tag}\r\nCall-ID: call-1\r\nCSeq: 2 INVITE\r\nContact: <sip:alice2@client.invalid;transport=ws>\r\nRoute: <sip:127.0.0.1:5062;lr>\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n"
        );
        let refresh = Message::parse_datagram(refresh.as_bytes(), &ParseLimits::default()).unwrap();
        assert_eq!(
            owner.correlated_leg(8, endpoint(&flow), &refresh),
            Some((flow.id, Direction::WsToPbx))
        );
        let actions = receive_ws(
            &mut owner,
            &flow,
            None,
            refresh,
            &mut devices,
            &mut registrar,
            8,
        )
        .unwrap();
        let (refresh_tx, bytes) = actions
            .iter()
            .find_map(|e| match e {
                Event::SendPbx {
                    flow: id,
                    direction: Direction::WsToPbx,
                    transaction: Some(tx),
                    bytes,
                    ..
                } if *id == flow.id => Some((*tx, bytes)),
                _ => None,
            })
            .unwrap();
        let forwarded = Message::parse_datagram(bytes, &ParseLimits::default()).unwrap();
        assert_eq!(forwarded.transaction_fields().unwrap().cseq_number, 3);
        let raw = String::from_utf8(forwarded.local_response(200, "OK").unwrap())
            .unwrap()
            .replace(
                "Content-Length:",
                "Contact: <sip:bob2@pbx.invalid>\r\nContent-Length:",
            );
        let answer = Message::parse_datagram(raw.as_bytes(), &ParseLimits::default()).unwrap();
        let actions = owner
            .receive_pbx(
                PbxIngress {
                    times: times(9),
                    peer,
                    message: answer,
                    target: None,
                },
                &mut Bindings {
                    devices: &mut devices,
                    registrar: &mut registrar,
                },
            )
            .unwrap();
        let response = actions
            .iter()
            .find_map(|e| match e {
                Event::SendWs {
                    flow: id,
                    direction: Direction::WsToPbx,
                    transaction: Some(tx),
                    bytes,
                } if *id == flow.id && *tx == refresh_tx => {
                    Some(Message::parse_datagram(bytes, &ParseLimits::default()).unwrap())
                }
                _ => None,
            })
            .unwrap();
        assert_eq!(response.transaction_fields().unwrap().cseq_number, 2);
    }
    #[test]
    fn unapproved_user_cannot_relay() {
        let (mut owner, flow, event, mut devices, mut registrar) = setup();
        let text = String::from_utf8(ws_invite().serialize())
            .unwrap()
            .replace("sip:bob@ws.invalid", "sip:mallory@ws.invalid");
        let message = Message::parse_datagram(text.as_bytes(), &ParseLimits::default()).unwrap();
        assert!(matches!(
            receive_ws(
                &mut owner,
                &flow,
                Some(&event),
                message,
                &mut devices,
                &mut registrar,
                1
            ),
            Err(Error::Unauthorized)
        ));
    }
    #[test]
    fn established_dialog_ack_and_reverse_bye_survive_registration_expiry() {
        let (mut owner, flow, event, mut devices, mut registrar) = setup();
        let peer = "127.0.0.1:5060".parse().unwrap();
        let actions = receive_ws(
            &mut owner,
            &flow,
            Some(&event),
            ws_invite(),
            &mut devices,
            &mut registrar,
            1,
        )
        .unwrap();
        let (tx, revision) = route(&actions);
        let sent = send_pbx(
            &complete(
                &mut owner,
                &flow,
                tx,
                revision,
                &mut devices,
                &mut registrar,
                2,
            )
            .unwrap(),
        );
        let raw = String::from_utf8(sent.local_response(200, "OK").unwrap())
            .unwrap()
            .replace(
                "Content-Length:",
                "Contact: <sip:bob@pbx.invalid>\r\nContent-Length:",
            );
        let response = Message::parse_datagram(raw.as_bytes(), &ParseLimits::default()).unwrap();
        let tag = response
            .transaction_fields()
            .unwrap()
            .to_tag
            .unwrap()
            .to_owned();
        let actions = owner
            .receive_pbx(
                PbxIngress {
                    times: times(3),
                    peer,
                    message: response,
                    target: None,
                },
                &mut Bindings {
                    devices: &mut devices,
                    registrar: &mut registrar,
                },
            )
            .unwrap();
        assert!(
            actions
                .iter()
                .any(|a| matches!(a,Event::SendWs{bytes,..} if bytes.starts_with(b"SIP/2.0 200 ")))
        );
        assert!(
            registrar
                .lookup(301, "sip:alice.blue@lab.invalid")
                .unwrap()
                .is_empty()
        );
        owner.tick(301_000).unwrap();
        let ack = format!(
            "ACK sip:bob@pbx.invalid SIP/2.0\r\nVia: SIP/2.0/WS client.invalid;branch=z9hG4bK-ack\r\nFrom: <sip:alice.blue@lab.invalid>;tag=from\r\nTo: <sip:bob@ws.invalid>;tag={tag}\r\nCall-ID: call-1\r\nCSeq: 1 ACK\r\nRoute: <sip:127.0.0.1:5062;lr>\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n"
        );
        let ack = Message::parse_datagram(ack.as_bytes(), &ParseLimits::default()).unwrap();
        let actions = receive_ws(
            &mut owner,
            &flow,
            None,
            ack,
            &mut devices,
            &mut registrar,
            301_001,
        )
        .unwrap();
        assert!(
            actions
                .iter()
                .any(|a| matches!(a,Event::SendPbx{bytes,..} if bytes.starts_with(b"ACK ")))
        );
        let bye = format!(
            "BYE sip:alice@client.invalid;transport=ws SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK-bye\r\nFrom: <sip:bob@ws.invalid>;tag={tag}\r\nTo: <sip:alice.blue@lab.invalid>;tag=from\r\nCall-ID: call-1\r\nCSeq: 2 BYE\r\nRoute: <sip:127.0.0.1:5062;lr>\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n"
        );
        let bye = Message::parse_datagram(bye.as_bytes(), &ParseLimits::default()).unwrap();
        let actions = owner
            .receive_pbx(
                PbxIngress {
                    times: times(301_002),
                    peer,
                    message: bye,
                    target: None,
                },
                &mut Bindings {
                    devices: &mut devices,
                    registrar: &mut registrar,
                },
            )
            .unwrap();
        let bytes = actions
            .iter()
            .find_map(|a| match a {
                Event::SendWs { bytes, .. } => Some(bytes),
                _ => None,
            })
            .unwrap();
        let forwarded = Message::parse_datagram(bytes, &ParseLimits::default()).unwrap();
        assert_eq!(forwarded.transaction_fields().unwrap().via.transport, "WS");
        let ok = Message::parse_datagram(
            &forwarded.local_response(200, "OK").unwrap(),
            &ParseLimits::default(),
        )
        .unwrap();
        let actions = receive_ws(
            &mut owner,
            &flow,
            None,
            ok,
            &mut devices,
            &mut registrar,
            301_003,
        )
        .unwrap();
        assert!(
            actions.iter().any(
                |a| matches!(a,Event::SendPbx{bytes,..} if bytes.starts_with(b"SIP/2.0 200 "))
            )
        );
    }
    #[test]
    fn expired_identity_cannot_commit_guest_decision() {
        let (mut owner, flow, event, mut devices, mut registrar) = setup();
        let actions = receive_ws(
            &mut owner,
            &flow,
            Some(&event),
            ws_invite(),
            &mut devices,
            &mut registrar,
            1,
        )
        .unwrap();
        let (transaction, revision) = route(&actions);
        let result = owner.complete_route(
            RouteCompletion {
                times: Times {
                    monotonic_ms: 2,
                    registrar_seconds: 0,
                    wall_seconds: 2000,
                },
                flow: flow.id,
                direction: Direction::WsToPbx,
                transaction,
                revision,
                decision: RouteDecision::Relay {
                    uri: "sip:bob@pbx.invalid".into(),
                },
            },
            &mut Bindings {
                devices: &mut devices,
                registrar: &mut registrar,
            },
        );
        assert!(matches!(result, Err(Error::Unauthorized)));
    }
    #[test]
    fn closed_flow_cannot_generate_late_retransmissions() {
        let (mut owner, flow, event, mut devices, mut registrar) = setup();
        let actions = receive_ws(
            &mut owner,
            &flow,
            Some(&event),
            ws_invite(),
            &mut devices,
            &mut registrar,
            1,
        )
        .unwrap();
        let (tx, revision) = route(&actions);
        assert!(
            !complete(
                &mut owner,
                &flow,
                tx,
                revision,
                &mut devices,
                &mut registrar,
                2
            )
            .unwrap()
            .is_empty()
        );
        flow.alive.store(false, Ordering::Release);
        assert!(owner.tick(1000).unwrap().is_empty());
        assert!(owner.legs.is_empty());
    }
    #[test]
    fn exposed_alias_resolves_only_exact_live_dialog_endpoint_and_sequence() {
        let (mut owner, flow, event, mut devices, mut registrar) = setup();
        let peer = "127.0.0.1:5060".parse().unwrap();
        let actions = receive_ws(
            &mut owner,
            &flow,
            Some(&event),
            ws_invite(),
            &mut devices,
            &mut registrar,
            1,
        )
        .unwrap();
        let (tx, revision) = route(&actions);
        let forwarded = send_pbx(
            &complete(
                &mut owner,
                &flow,
                tx,
                revision,
                &mut devices,
                &mut registrar,
                2,
            )
            .unwrap(),
        );
        let raw = String::from_utf8(forwarded.local_response(200, "OK").unwrap())
            .unwrap()
            .replace(
                "Content-Length:",
                "Contact: <sip:bob@pbx.invalid>\r\nContent-Length:",
            );
        let response = Message::parse_datagram(raw.as_bytes(), &ParseLimits::default()).unwrap();
        let tag = response
            .transaction_fields()
            .unwrap()
            .to_tag
            .unwrap()
            .to_owned();
        owner
            .receive_pbx(
                PbxIngress {
                    times: times(3),
                    peer,
                    message: response,
                    target: None,
                },
                &mut Bindings {
                    devices: &mut devices,
                    registrar: &mut registrar,
                },
            )
            .unwrap();
        let alias = "sip:bob@127.0.0.1:5062";
        let ack = format!(
            "ACK {alias} SIP/2.0\r\nVia: SIP/2.0/WS client.invalid;branch=z9hG4bK-ack\r\nFrom: <sip:alice.blue@lab.invalid>;tag=from\r\nTo: <sip:bob@ws.invalid>;tag={tag}\r\nCall-ID: call-1\r\nCSeq: 1 ACK\r\nRoute: <sip:127.0.0.1:5062;lr>\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n"
        );
        let request = Message::parse_datagram(ack.as_bytes(), &ParseLimits::default()).unwrap();
        fn lookup<'a>(
            flow: NonZeroU64,
            source: Endpoint,
            request: &'a Message,
            exposed_uri: &'a str,
        ) -> DialogTarget<'a> {
            DialogTarget {
                now_ms: 4,
                flow,
                direction: Direction::WsToPbx,
                source,
                message: request,
                exposed_uri,
            }
        }
        assert_eq!(
            owner
                .dialog_target(lookup(flow.id, endpoint(&flow), &request, alias))
                .as_deref(),
            Some("sip:bob@pbx.invalid")
        );
        assert!(
            owner
                .dialog_target(lookup(
                    flow.id,
                    endpoint(&flow),
                    &request,
                    "sip:other@127.0.0.1:5062"
                ))
                .is_none()
        );
        let wrong = Endpoint::Reliable {
            peer: flow.peer,
            transport: ReliableTransport::Ws,
            id: FlowId::new(78).unwrap(),
        };
        assert!(
            owner
                .dialog_target(lookup(flow.id, wrong, &request, alias))
                .is_none()
        );
        let bad = Message::parse_datagram(
            ack.replace("CSeq: 1 ACK", "CSeq: 2 ACK").as_bytes(),
            &ParseLimits::default(),
        )
        .unwrap();
        assert!(
            owner
                .dialog_target(lookup(flow.id, endpoint(&flow), &bad, alias))
                .is_none()
        );
        let bad = Message::parse_datagram(
            ack.replace("tag=from", "tag=wrong").as_bytes(),
            &ParseLimits::default(),
        )
        .unwrap();
        assert!(
            owner
                .dialog_target(lookup(flow.id, endpoint(&flow), &bad, alias))
                .is_none()
        );
        let rewritten = Message::parse_datagram(
            ack.replacen(alias, "sip:bob@pbx.invalid", 1).as_bytes(),
            &ParseLimits::default(),
        )
        .unwrap();
        let actions = receive_ws(
            &mut owner,
            &flow,
            None,
            rewritten,
            &mut devices,
            &mut registrar,
            4,
        )
        .unwrap();
        assert!(
            actions
                .iter()
                .any(|a| matches!(a,Event::SendPbx{bytes,..} if bytes.starts_with(b"ACK ")))
        );
        let reverse_alias = "sip:alice@127.0.0.1:5062";
        let bye = format!(
            "BYE {reverse_alias} SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK-bye\r\nFrom: <sip:bob@ws.invalid>;tag={tag}\r\nTo: <sip:alice.blue@lab.invalid>;tag=from\r\nCall-ID: call-1\r\nCSeq: 2 BYE\r\nRoute: <sip:127.0.0.1:5062;lr>\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n"
        );
        let reverse = Message::parse_datagram(bye.as_bytes(), &ParseLimits::default()).unwrap();
        let target = owner
            .dialog_target(lookup(
                flow.id,
                Endpoint::Udp(peer),
                &reverse,
                reverse_alias,
            ))
            .unwrap();
        assert_eq!(target, "sip:alice@client.invalid;transport=ws");
        let reverse = Message::parse_datagram(
            bye.replacen(reverse_alias, &target, 1).as_bytes(),
            &ParseLimits::default(),
        )
        .unwrap();
        let actions = owner
            .receive_pbx(
                PbxIngress {
                    times: times(5),
                    peer,
                    message: reverse,
                    target: None,
                },
                &mut Bindings {
                    devices: &mut devices,
                    registrar: &mut registrar,
                },
            )
            .unwrap();
        assert!(
            actions
                .iter()
                .any(|a| matches!(a,Event::SendWs{bytes,..} if bytes.starts_with(b"BYE ")))
        );
    }
    #[test]
    fn secure_flow_accepts_ws_via_without_weakening_flow_identity() {
        let (mut owner, mut flow, event, mut devices, mut registrar) = setup();
        flow.secure = true;
        let invite = ws_invite();
        let actions = receive_ws(
            &mut owner,
            &flow,
            Some(&event),
            invite.clone(),
            &mut devices,
            &mut registrar,
            1,
        )
        .unwrap();
        assert!(actions.iter().any(|a| matches!(a, Event::Authorize { .. })));
        let duplicate = receive_ws(
            &mut owner,
            &flow,
            None,
            invite,
            &mut devices,
            &mut registrar,
            2,
        )
        .unwrap();
        assert!(
            !duplicate
                .iter()
                .any(|a| matches!(a, Event::Authorize { .. }))
        );
        let (mut other, plain, event, mut devices, mut registrar) = setup();
        let raw = String::from_utf8(ws_invite().serialize())
            .unwrap()
            .replace("SIP/2.0/WS client.invalid", "SIP/2.0/WSS client.invalid");
        let message = Message::parse_datagram(raw.as_bytes(), &ParseLimits::default()).unwrap();
        assert!(
            receive_ws(
                &mut other,
                &plain,
                Some(&event),
                message,
                &mut devices,
                &mut registrar,
                1
            )
            .is_err()
        );
    }
    #[test]
    fn reinvite_send_and_response_carry_exact_native_transaction_and_refresh_targets() {
        let (mut owner, flow, event, mut devices, mut registrar) = setup();
        let peer = "127.0.0.1:5060".parse().unwrap();
        let actions = receive_ws(
            &mut owner,
            &flow,
            Some(&event),
            ws_invite(),
            &mut devices,
            &mut registrar,
            1,
        )
        .unwrap();
        let (initial, revision) = route(&actions);
        let sent = send_pbx(
            &complete(
                &mut owner,
                &flow,
                initial,
                revision,
                &mut devices,
                &mut registrar,
                2,
            )
            .unwrap(),
        );
        let raw = String::from_utf8(sent.local_response(200, "OK").unwrap())
            .unwrap()
            .replace(
                "Content-Length:",
                "Contact: <sip:bob@pbx.invalid>\r\nContent-Length:",
            );
        let response = Message::parse_datagram(raw.as_bytes(), &ParseLimits::default()).unwrap();
        let tag = response
            .transaction_fields()
            .unwrap()
            .to_tag
            .unwrap()
            .to_owned();
        owner
            .receive_pbx(
                PbxIngress {
                    times: times(3),
                    peer,
                    message: response,
                    target: None,
                },
                &mut Bindings {
                    devices: &mut devices,
                    registrar: &mut registrar,
                },
            )
            .unwrap();
        let incoming = format!(
            "INVITE sip:alice@client.invalid;transport=ws SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK-refresh\r\nFrom: <sip:bob@ws.invalid>;tag={tag}\r\nTo: <sip:alice.blue@lab.invalid>;tag=from\r\nCall-ID: call-1\r\nCSeq: 2 INVITE\r\nContact: <sip:bob2@pbx.invalid>\r\nRoute: <sip:127.0.0.1:5062;lr>\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n"
        );
        let request =
            Message::parse_datagram(incoming.as_bytes(), &ParseLimits::default()).unwrap();
        assert_eq!(
            owner.correlated_leg(4, Endpoint::Udp(peer), &request),
            Some((flow.id, Direction::WsToPbx))
        );
        let result = owner
            .receive_pbx(
                PbxIngress {
                    times: times(4),
                    peer,
                    message: request,
                    target: None,
                },
                &mut Bindings {
                    devices: &mut devices,
                    registrar: &mut registrar,
                },
            )
            .unwrap();
        let (transaction, bytes) = result
            .iter()
            .find_map(|e| match e {
                Event::SendWs {
                    flow: id,
                    direction: Direction::WsToPbx,
                    transaction: Some(tx),
                    bytes,
                } if *id == flow.id => Some((*tx, bytes)),
                _ => None,
            })
            .unwrap();
        assert_ne!(transaction, initial);
        let sent = Message::parse_datagram(bytes, &ParseLimits::default()).unwrap();
        let raw = String::from_utf8(sent.local_response(200, "OK").unwrap())
            .unwrap()
            .replace(
                "Content-Length:",
                "Contact: <sip:alice2@client.invalid;transport=ws>\r\nContent-Length:",
            );
        let answer = Message::parse_datagram(raw.as_bytes(), &ParseLimits::default()).unwrap();
        let result = receive_ws(
            &mut owner,
            &flow,
            None,
            answer,
            &mut devices,
            &mut registrar,
            5,
        )
        .unwrap();
        assert!(result.iter().any(|e| matches!(e,Event::SendPbx{flow:id,direction:Direction::WsToPbx,transaction:Some(tx),bytes,..} if *id==flow.id && *tx==transaction && bytes.starts_with(b"SIP/2.0 200 "))));
        let alias = "sip:alice@127.0.0.1:5062";
        let ack = format!(
            "ACK {alias} SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK-refresh-ack\r\nFrom: <sip:bob@ws.invalid>;tag={tag}\r\nTo: <sip:alice.blue@lab.invalid>;tag=from\r\nCall-ID: call-1\r\nCSeq: 2 ACK\r\nRoute: <sip:127.0.0.1:5062;lr>\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n"
        );
        let ack = Message::parse_datagram(ack.as_bytes(), &ParseLimits::default()).unwrap();
        let target = owner
            .dialog_target(DialogTarget {
                now_ms: 6,
                flow: flow.id,
                direction: Direction::WsToPbx,
                source: Endpoint::Udp(peer),
                message: &ack,
                exposed_uri: alias,
            })
            .unwrap();
        assert_eq!(target, "sip:alice2@client.invalid;transport=ws");
        let ack_wire = String::from_utf8(ack.serialize())
            .unwrap()
            .replace(alias, &target);
        let ack = Message::parse_datagram(ack_wire.as_bytes(), &ParseLimits::default()).unwrap();
        let actions = owner
            .receive_pbx(
                PbxIngress {
                    times: times(7),
                    peer,
                    message: ack,
                    target: None,
                },
                &mut Bindings {
                    devices: &mut devices,
                    registrar: &mut registrar,
                },
            )
            .unwrap();
        assert!(actions.iter().any(|a| matches!(a, Event::SendWs { bytes, .. } if bytes.starts_with(b"ACK sip:alice2@client.invalid;transport=ws "))));
        let wrong = Endpoint::Reliable {
            peer: flow.peer,
            transport: ReliableTransport::Ws,
            id: FlowId::new(999).unwrap(),
        };
        assert!(owner.correlated_leg(6, wrong, &sent).is_none());
    }
    #[test]
    fn transfer_refer_and_notify_require_a_live_authorized_dialog() {
        let (mut owner, flow, event, mut devices, mut registrar) = setup();
        owner.config.authorized_users.push("123".into());
        owner.config.authorized_users.push("456".into());
        owner
            .set_tenant_dial_users(BTreeMap::from([
                ("blue".into(), vec!["bob".into(), "123".into()]),
                ("red".into(), vec!["456".into()]),
            ]))
            .unwrap();
        let cross_tenant_invite = String::from_utf8(ws_invite().serialize())
            .unwrap()
            .replace("sip:bob@ws.invalid", "sip:456@ws.invalid");
        let cross_tenant_invite =
            Message::parse_datagram(cross_tenant_invite.as_bytes(), &ParseLimits::default())
                .unwrap();
        assert!(matches!(
            receive_ws(
                &mut owner,
                &flow,
                Some(&event),
                cross_tenant_invite,
                &mut devices,
                &mut registrar,
                1
            ),
            Err(Error::Unauthorized)
        ));
        let actions = receive_ws(
            &mut owner,
            &flow,
            Some(&event),
            ws_invite(),
            &mut devices,
            &mut registrar,
            1,
        )
        .unwrap();
        let (tx, revision) = route(&actions);
        let sent = send_pbx(
            &complete(
                &mut owner,
                &flow,
                tx,
                revision,
                &mut devices,
                &mut registrar,
                2,
            )
            .unwrap(),
        );
        let raw = String::from_utf8(sent.local_response(200, "OK").unwrap())
            .unwrap()
            .replace(
                "Content-Length:",
                "Contact: <sip:bob@pbx.invalid>\r\nContent-Length:",
            );
        let response = Message::parse_datagram(raw.as_bytes(), &ParseLimits::default()).unwrap();
        let tag = response
            .transaction_fields()
            .unwrap()
            .to_tag
            .unwrap()
            .to_owned();
        let peer = "127.0.0.1:5060".parse().unwrap();
        owner
            .receive_pbx(
                PbxIngress {
                    times: times(3),
                    peer,
                    message: response,
                    target: None,
                },
                &mut Bindings {
                    devices: &mut devices,
                    registrar: &mut registrar,
                },
            )
            .unwrap();
        let refer = format!(
            "REFER sip:bob@pbx.invalid SIP/2.0\r\nVia: SIP/2.0/WS client.invalid;branch=z9hG4bK-ref\r\nFrom: <sip:alice.blue@lab.invalid>;tag=from\r\nTo: <sip:bob@ws.invalid>;tag={tag}\r\nCall-ID: call-1\r\nCSeq: 2 REFER\r\nRoute: <sip:127.0.0.1:5062;lr>\r\nMax-Forwards: 70\r\nRefer-To: <sip:123@ws.invalid>\r\nContent-Length: 0\r\n\r\n"
        );
        let request = Message::parse_datagram(refer.as_bytes(), &ParseLimits::default()).unwrap();
        let cross_tenant = refer
            .replace("sip:123@ws.invalid", "sip:456@ws.invalid")
            .replace("z9hG4bK-ref", "z9hG4bK-cross");
        let cross_tenant =
            Message::parse_datagram(cross_tenant.as_bytes(), &ParseLimits::default()).unwrap();
        let denied = receive_ws(
            &mut owner,
            &flow,
            None,
            cross_tenant,
            &mut devices,
            &mut registrar,
            4,
        )
        .unwrap();
        assert!(denied.iter().any(
            |a| matches!(a, Event::SendWs { bytes, .. } if bytes.starts_with(b"SIP/2.0 403"))
        ));
        let sent = send_pbx(
            &receive_ws(
                &mut owner,
                &flow,
                None,
                request,
                &mut devices,
                &mut registrar,
                4,
            )
            .unwrap(),
        );
        assert_eq!(sent.transaction_fields().unwrap().cseq_method, "REFER");
        let response = Message::parse_datagram(
            &sent.local_response(202, "Accepted").unwrap(),
            &ParseLimits::default(),
        )
        .unwrap();
        let actions = owner
            .receive_pbx(
                PbxIngress {
                    times: times(5),
                    peer,
                    message: response,
                    target: None,
                },
                &mut Bindings {
                    devices: &mut devices,
                    registrar: &mut registrar,
                },
            )
            .unwrap();
        assert!(actions.iter().any(
            |a| matches!(a, Event::SendWs { bytes, .. } if bytes.starts_with(b"SIP/2.0 202"))
        ));
        let body = "SIP/2.0 200 OK";
        let notify = format!(
            "NOTIFY sip:alice@client.invalid;transport=ws SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK-notify\r\nFrom: <sip:bob@ws.invalid>;tag={tag}\r\nTo: <sip:alice.blue@lab.invalid>;tag=from\r\nCall-ID: call-1\r\nCSeq: 1 NOTIFY\r\nRoute: <sip:127.0.0.1:5062;lr>\r\nMax-Forwards: 70\r\nEvent: refer;id=2\r\nSubscription-State: terminated;reason=noresource\r\nContent-Type: message/sipfrag;version=2.0\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let message = Message::parse_datagram(notify.as_bytes(), &ParseLimits::default()).unwrap();
        let actions = owner
            .receive_pbx(
                PbxIngress {
                    times: times(6),
                    peer,
                    message,
                    target: None,
                },
                &mut Bindings {
                    devices: &mut devices,
                    registrar: &mut registrar,
                },
            )
            .unwrap();
        let sent_notify = actions
            .iter()
            .find_map(|a| match a {
                Event::SendWs { bytes, .. } if bytes.starts_with(b"NOTIFY ") => Some(bytes),
                _ => None,
            })
            .unwrap();
        let sent_notify = Message::parse_datagram(sent_notify, &ParseLimits::default()).unwrap();
        let response = Message::parse_datagram(
            &sent_notify.local_response(200, "OK").unwrap(),
            &ParseLimits::default(),
        )
        .unwrap();
        let actions = receive_ws(
            &mut owner,
            &flow,
            None,
            response,
            &mut devices,
            &mut registrar,
            7,
        )
        .unwrap();
        assert!(actions.iter().any(
            |a| matches!(a, Event::SendPbx { bytes, .. } if bytes.starts_with(b"SIP/2.0 200"))
        ));
        let bad_notify = notify
            .replace("z9hG4bK-notify", "z9hG4bK-other")
            .replace("CSeq: 1 NOTIFY", "CSeq: 2 NOTIFY")
            .replace("refer;id=2", "refer;id=99");
        let message =
            Message::parse_datagram(bad_notify.as_bytes(), &ParseLimits::default()).unwrap();
        let actions = owner
            .receive_pbx(
                PbxIngress {
                    times: times(8),
                    peer,
                    message,
                    target: None,
                },
                &mut Bindings {
                    devices: &mut devices,
                    registrar: &mut registrar,
                },
            )
            .unwrap();
        assert!(actions.iter().any(
            |a| matches!(a, Event::SendPbx { bytes, .. } if bytes.starts_with(b"SIP/2.0 481"))
        ));
        let bad = refer
            .replace("CSeq: 2 REFER", "CSeq: 3 REFER")
            .replace("z9hG4bK-ref", "z9hG4bK-bad")
            .replace("sip:123@ws.invalid", "sip:999@evil.invalid");
        let bad = Message::parse_datagram(bad.as_bytes(), &ParseLimits::default()).unwrap();
        let actions = receive_ws(
            &mut owner,
            &flow,
            None,
            bad,
            &mut devices,
            &mut registrar,
            9,
        )
        .unwrap();
        assert!(actions.iter().any(
            |a| matches!(a, Event::SendWs { bytes, .. } if bytes.starts_with(b"SIP/2.0 403"))
        ));
    }

    #[test]
    fn attended_transfer_replaces_only_owned_live_consultation() {
        let (mut owner, flow, event, mut devices, mut registrar) = setup();
        owner.config.authorized_users.push("123".into());
        owner.enable_transfer("blue").unwrap();
        let peer = "127.0.0.1:5060".parse().unwrap();
        let mut tags = Vec::new();
        for (number, destination) in [(1, "bob"), (2, "123")] {
            let raw = String::from_utf8(ws_invite().serialize())
                .unwrap()
                .replace(
                    "sip:bob@ws.invalid",
                    &format!("sip:{destination}@ws.invalid"),
                )
                .replace("call-1", &format!("call-{number}"))
                .replace("z9hG4bK-client", &format!("z9hG4bK-client-{number}"))
                .replace("tag=from", &format!("tag=from{number}"));
            let message = Message::parse_datagram(raw.as_bytes(), &ParseLimits::default()).unwrap();
            let actions = receive_ws(
                &mut owner,
                &flow,
                Some(&event),
                message,
                &mut devices,
                &mut registrar,
                number * 3 - 2,
            )
            .unwrap();
            let (tx, revision) = route(&actions);
            let sent = send_pbx(
                &owner
                    .complete_route(
                        RouteCompletion {
                            times: times(number * 3 - 1),
                            flow: flow.id,
                            direction: Direction::WsToPbx,
                            transaction: tx,
                            revision,
                            decision: RouteDecision::Relay {
                                uri: format!("sip:{destination}@pbx.invalid"),
                            },
                        },
                        &mut Bindings {
                            devices: &mut devices,
                            registrar: &mut registrar,
                        },
                    )
                    .unwrap(),
            );
            let raw = String::from_utf8(sent.local_response(200, "OK").unwrap())
                .unwrap()
                .replace(
                    "Content-Length:",
                    "Contact: <sip:bob@pbx.invalid>\r\nContent-Length:",
                );
            let response =
                Message::parse_datagram(raw.as_bytes(), &ParseLimits::default()).unwrap();
            tags.push(
                response
                    .transaction_fields()
                    .unwrap()
                    .to_tag
                    .unwrap()
                    .to_owned(),
            );
            owner
                .receive_pbx(
                    PbxIngress {
                        times: times(number * 3),
                        peer,
                        message: response,
                        target: None,
                    },
                    &mut Bindings {
                        devices: &mut devices,
                        registrar: &mut registrar,
                    },
                )
                .unwrap();
        }
        let request = format!(
            "REFER sip:bob@pbx.invalid SIP/2.0\r\nVia: SIP/2.0/WS client.invalid;branch=z9hG4bK-attended\r\nFrom: <sip:alice.blue@lab.invalid>;tag=from1\r\nTo: <sip:bob@ws.invalid>;tag={}\r\nCall-ID: call-1\r\nCSeq: 2 REFER\r\nRoute: <sip:127.0.0.1:5062;lr>\r\nMax-Forwards: 70\r\nRefer-To: <sip:123@ws.invalid?Require=replaces&Replaces=call-2%3Bto-tag%3D{}%3Bfrom-tag%3Dfrom2>\r\nContent-Length: 0\r\n\r\n",
            tags[0], tags[1]
        );
        let bad = request.replace("from-tag%3Dfrom2", "from-tag%3Dwrong");
        let bad = Message::parse_datagram(bad.as_bytes(), &ParseLimits::default()).unwrap();
        let actions = receive_ws(
            &mut owner,
            &flow,
            None,
            bad,
            &mut devices,
            &mut registrar,
            7,
        )
        .unwrap();
        assert!(actions.iter().any(
            |a| matches!(a, Event::SendWs { bytes, .. } if bytes.starts_with(b"SIP/2.0 403"))
        ));
        let good = Message::parse_datagram(request.as_bytes(), &ParseLimits::default()).unwrap();
        let actions = receive_ws(
            &mut owner,
            &flow,
            None,
            good,
            &mut devices,
            &mut registrar,
            8,
        )
        .unwrap();
        assert!(
            actions
                .iter()
                .any(|a| matches!(a, Event::SendPbx { bytes, .. } if bytes.starts_with(b"REFER ")))
        );
    }
    #[test]
    fn inbound_dialog_mobile_hold_after_registration_refresh() {
        let (mut owner, flow, event, mut devices, mut registrar) = setup();
        owner.config.authorized_users.push("123".into());
        owner.enable_transfer("blue").unwrap();
        let peer = "127.0.0.1:5060".parse().unwrap();
        let invite = Message::parse_datagram(b"INVITE sip:alice@pbx.invalid SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK-pbx\r\nFrom: <sip:bob@pbx.invalid>;tag=pbx\r\nTo: <sip:alice@ws.invalid>\r\nCall-ID: inbound-hold\r\nCSeq: 1 INVITE\r\nContact: <sip:bob@pbx.invalid>\r\nContent-Length: 0\r\n\r\n", &ParseLimits::default()).unwrap();
        let actions = owner
            .receive_pbx(
                PbxIngress {
                    times: times(1),
                    peer,
                    message: invite,
                    target: Some((flow.clone(), &event)),
                },
                &mut Bindings {
                    devices: &mut devices,
                    registrar: &mut registrar,
                },
            )
            .unwrap();
        let (tx, revision) = route(&actions);
        let actions = owner
            .complete_route(
                RouteCompletion {
                    times: times(2),
                    flow: flow.id,
                    direction: Direction::PbxToWs,
                    transaction: tx,
                    revision,
                    decision: RouteDecision::Relay {
                        uri: "sip:alice@ws.invalid".into(),
                    },
                },
                &mut Bindings {
                    devices: &mut devices,
                    registrar: &mut registrar,
                },
            )
            .unwrap();
        let bytes = actions
            .iter()
            .find_map(|a| match a {
                Event::SendWs { bytes, .. } if bytes.starts_with(b"INVITE ") => Some(bytes),
                _ => None,
            })
            .unwrap();
        let forwarded = Message::parse_datagram(bytes, &ParseLimits::default()).unwrap();
        let raw = String::from_utf8(forwarded.local_response(200, "OK").unwrap())
            .unwrap()
            .replace(
                "Content-Length:",
                "Contact: <sip:alice@client.invalid;transport=ws>\r\nContent-Length:",
            );
        let answer = Message::parse_datagram(raw.as_bytes(), &ParseLimits::default()).unwrap();
        let tag = answer
            .transaction_fields()
            .unwrap()
            .to_tag
            .unwrap()
            .to_owned();
        let actions = receive_ws(
            &mut owner,
            &flow,
            None,
            answer,
            &mut devices,
            &mut registrar,
            3,
        )
        .unwrap();
        assert!(actions.iter().any(
            |a| matches!(a, Event::SendPbx { bytes, .. } if bytes.starts_with(b"SIP/2.0 200"))
        ));
        let ack = format!(
            "ACK sip:alice@client.invalid;transport=ws SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK-pbx-ack\r\nFrom: <sip:bob@pbx.invalid>;tag=pbx\r\nTo: <sip:alice@ws.invalid>;tag={tag}\r\nCall-ID: inbound-hold\r\nCSeq: 1 ACK\r\nRoute: <sip:127.0.0.1:5062;lr>\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n"
        );
        let ack = Message::parse_datagram(ack.as_bytes(), &ParseLimits::default()).unwrap();
        owner
            .receive_pbx(
                PbxIngress {
                    times: times(4),
                    peer,
                    message: ack,
                    target: None,
                },
                &mut Bindings {
                    devices: &mut devices,
                    registrar: &mut registrar,
                },
            )
            .unwrap();
        let aor = "sip:alice.blue@lab.invalid";
        let contact = "sip:alice@client.invalid;transport=ws";
        let metadata = BTreeMap::from([(
            contact.into(),
            ContactMetadata {
                flow_id: Some(flow.id),
                ..Default::default()
            },
        )]);
        let (_, registration) = registrar
            .register_with_metadata(
                0,
                aor,
                Registration {
                    aor: aor.into(),
                    call_id: "registration".into(),
                    cseq: 2,
                    updates: Changes::Contacts(vec![ContactUpdate {
                        uri: contact.into(),
                        expires: 300,
                        q: 1000,
                        flow: Some("77".into()),
                    }]),
                },
                metadata,
                |_| Ok::<_, ()>(()),
            )
            .unwrap();
        let renewed = devices
            .confirm(
                0,
                Claim {
                    tenant: "blue",
                    aor,
                    device_key: "test-device",
                    contact,
                    flow: flow.id,
                },
                registration.unwrap().revision,
                &mut registrar,
            )
            .unwrap();
        assert_ne!(renewed.revision, event.revision);
        let old = owner
            .legs
            .get(&(flow.id, Direction::PbxToWs))
            .unwrap()
            .proof
            .clone();
        assert!(Owner::recheck(0, &flow, &old, &mut devices, &mut registrar).is_err());
        let mut wrong_tenant = renewed.clone();
        wrong_tenant.tenant = "other".into();
        assert!(owner.refresh_flow_proof(&flow, &wrong_tenant).is_err());
        let other_flow = Flow {
            alive: Arc::new(AtomicBool::new(true)),
            ..flow.clone()
        };
        assert!(owner.refresh_flow_proof(&other_flow, &renewed).is_err());
        owner.refresh_flow_proof(&flow, &renewed).unwrap();
        assert!(owner.refresh_flow_proof(&flow, &event).is_err());
        let current = owner
            .legs
            .get(&(flow.id, Direction::PbxToWs))
            .unwrap()
            .proof
            .clone();
        Owner::recheck(0, &flow, &current, &mut devices, &mut registrar).unwrap();
        let refer = format!(
            "REFER sip:bob@pbx.invalid SIP/2.0\r\nVia: SIP/2.0/WS client.invalid;branch=z9hG4bK-transfer\r\nFrom: <sip:alice@ws.invalid>;tag={tag}\r\nTo: <sip:bob@pbx.invalid>;tag=pbx\r\nCall-ID: inbound-hold\r\nCSeq: 2 REFER\r\nRefer-To: <sip:123@ws.invalid>\r\nRoute: <sip:127.0.0.1:5062;lr>\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n"
        );
        let refer = Message::parse_datagram(refer.as_bytes(), &ParseLimits::default()).unwrap();
        let actions = receive_ws(
            &mut owner,
            &flow,
            Some(&renewed),
            refer,
            &mut devices,
            &mut registrar,
            5,
        )
        .unwrap();
        assert!(
            actions
                .iter()
                .any(|a| matches!(a, Event::SendPbx { bytes, .. } if bytes.starts_with(b"REFER ")))
        );
        let body = "v=0\r\na=sendonly\r\n";
        let hold = format!(
            "INVITE sip:bob@pbx.invalid SIP/2.0\r\nVia: SIP/2.0/WS client.invalid;branch=z9hG4bK-hold\r\nFrom: <sip:alice@ws.invalid>;tag={tag}\r\nTo: <sip:bob@pbx.invalid>;tag=pbx\r\nCall-ID: inbound-hold\r\nCSeq: 3 INVITE\r\nContact: <sip:alice@client.invalid;transport=ws>\r\nRoute: <sip:127.0.0.1:5062;lr>\r\nMax-Forwards: 70\r\nContent-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let hold = Message::parse_datagram(hold.as_bytes(), &ParseLimits::default()).unwrap();
        let actions = receive_ws(
            &mut owner,
            &flow,
            Some(&renewed),
            hold,
            &mut devices,
            &mut registrar,
            5,
        )
        .unwrap();
        let sent = send_pbx(&actions);
        assert_eq!(sent.body(), body.as_bytes());
        let raw = String::from_utf8(sent.local_response(200, "OK").unwrap())
            .unwrap()
            .replace(
                "Content-Length:",
                "Contact: <sip:bob@pbx.invalid>\r\nContent-Length:",
            );
        let answer = Message::parse_datagram(raw.as_bytes(), &ParseLimits::default()).unwrap();
        let actions = owner
            .receive_pbx(
                PbxIngress {
                    times: times(6),
                    peer,
                    message: answer,
                    target: None,
                },
                &mut Bindings {
                    devices: &mut devices,
                    registrar: &mut registrar,
                },
            )
            .unwrap();
        assert!(actions.iter().any(
            |a| matches!(a, Event::SendWs { bytes, .. } if bytes.starts_with(b"SIP/2.0 200"))
        ));
        let ack = format!(
            "ACK sip:bob@pbx.invalid SIP/2.0\r\nVia: SIP/2.0/WS client.invalid;branch=z9hG4bK-hold-ack\r\nFrom: <sip:alice@ws.invalid>;tag={tag}\r\nTo: <sip:bob@pbx.invalid>;tag=pbx\r\nCall-ID: inbound-hold\r\nCSeq: 3 ACK\r\nRoute: <sip:127.0.0.1:5062;lr>\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n"
        );
        let ack = Message::parse_datagram(ack.as_bytes(), &ParseLimits::default()).unwrap();
        let actions = receive_ws(
            &mut owner,
            &flow,
            None,
            ack,
            &mut devices,
            &mut registrar,
            7,
        )
        .unwrap();
        let forwarded = send_pbx(&actions);
        assert!(
            matches!(forwarded.start_line(), StartLine::Request { method, uri } if method == "ACK" && uri == "sip:bob@pbx.invalid")
        );
    }
}
