//! Serialized, host-authorized call adapter. No arbitrary destination is accepted.
use ksip::{
    access::{
        call_wire,
        calls::{self, Direction},
        device, policy,
    },
    introspection::Identity,
    ws_access::Registry,
    ws_upstream::{self, Coordinator},
};
use ksip_registrar::Registrar;
use ksip_sip::{Message, ParseLimits, SipUri, StartLine};
use ksip_transaction::{
    RouteDecision, TransactionId,
    flow::{Endpoint, FlowId, ReliableTransport},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::SocketAddr,
    num::NonZeroU64,
    sync::Arc,
    time::{Duration, Instant},
};

const MAX_PROOFS: usize = 128;
const MAX_ROUTES: usize = 256;
const MAX_ORIGINALS: usize = 512;
const ORIGINAL_TTL_MS: u64 = 213_000;
const DIALOG_TTL_MS: u64 = 3_600_000;

pub struct Context<'a> {
    pub upstream: &'a mut Coordinator,
    pub devices: &'a mut device::Store,
    pub registrar: &'a mut Registrar,
    pub flows: &'a mut Registry,
}

#[derive(Clone)]
struct Proof {
    flow: calls::Flow,
    event: device::DeviceEvent,
    identity: Identity,
    sip_user: String,
}
/// Opaque snapshot of a native committed registration, never a guest attestation.
#[derive(Clone, PartialEq, Eq)]
pub(super) struct FeatureProof {
    pub flow: NonZeroU64,
    pub event: device::DeviceEvent,
    pub sip_user: String,
    pub contact: String,
    pub secure: bool,
}
/// A route is selected only when exactly one current, authorized device proof exists.
fn select_proof(
    proofs: &BTreeMap<NonZeroU64, Proof>,
    sip_user: &str,
    tenant: &str,
    mut current: impl FnMut(&Proof) -> bool,
) -> Result<Proof, &'static str> {
    let mut selected = None;
    for proof in proofs
        .values()
        .filter(|proof| proof.sip_user == sip_user && proof.event.tenant == tenant)
    {
        if !current(proof) {
            continue;
        }
        if selected.replace(proof.clone()).is_some() {
            return Err("ambiguous PBX target");
        }
    }
    selected.ok_or("no eligible PBX target")
}
fn select_expected_proof(
    proofs: &BTreeMap<NonZeroU64, Proof>,
    sip_user: &str,
    tenant: &str,
    expected: NonZeroU64,
    current: impl FnMut(&Proof) -> bool,
) -> Result<Proof, &'static str> {
    let selected = select_proof(proofs, sip_user, tenant, current)?;
    if selected.flow.id != expected {
        return Err("PBX target changed");
    }
    Ok(selected)
}
#[derive(Clone, Eq, PartialEq, Ord, PartialOrd)]
struct Key {
    flow: NonZeroU64,
    direction: Direction,
    call_id: String,
    from_tag: String,
    cseq: u32,
}
struct Original {
    message: Message,
    expires_ms: u64,
}
#[derive(Clone, Eq, PartialEq, Ord, PartialOrd)]
struct RefreshKey {
    flow: NonZeroU64,
    direction: Direction,
    transaction: u64,
}
struct Refresh {
    original: Message,
    ingress: Direction,
    alias: Option<String>,
    expires_ms: u64,
}
#[derive(Clone, Eq, PartialEq, Ord, PartialOrd)]
struct DialogKey {
    flow: NonZeroU64,
    direction: Direction,
    call_id: String,
    from_tag: String,
    to_tag: String,
}
struct DialogAlias {
    uri: String,
    expires_ms: u64,
}
struct PolicyRecord {
    flow: calls::Flow,
    initialization: Arc<ksip_runtime::Initialization>,
    decision: Option<RouteDecision>,
}
struct Pending {
    flow: NonZeroU64,
    direction: Direction,
    transaction: TransactionId,
    revision: u64,
    uri: String,
    pbx_scope: Option<(String, String)>,
    deadline_ms: u64,
}
pub struct CallPath {
    owner: calls::Owner,
    topology: Option<super::topology::State>,
    policy: policy::PolicyWorker,
    proofs: BTreeMap<NonZeroU64, Proof>,
    originals: BTreeMap<Key, Original>,
    dialog_aliases: BTreeMap<DialogKey, DialogAlias>,
    refreshes: BTreeMap<RefreshKey, Refresh>,
    pending: BTreeMap<u64, Pending>,
    policy_records: BTreeMap<(NonZeroU64, Direction, u64), PolicyRecord>,
    next: u64,
    domain: String,
    advertised: SocketAddr,
    pbx: SocketAddr,
    ws_advertised: Option<SocketAddr>,
    wss_advertised: Option<SocketAddr>,
    dial_users: BTreeSet<String>,
    accounts: Vec<(String, String, String)>,
    parking_host: Option<String>,
}

fn times(now_ms: u64, wall: u64) -> calls::Times {
    calls::Times {
        monotonic_ms: now_ms,
        registrar_seconds: now_ms / 1000,
        wall_seconds: wall,
    }
}
fn parse(bytes: &[u8]) -> Result<Message, &'static str> {
    if bytes.len() > 16_384 {
        return Err("invalid call message");
    }
    Message::parse_datagram(bytes, &ParseLimits::default()).map_err(|_| "invalid call message")
}
fn user_uri(message: &Message, domain: &str) -> Option<String> {
    let StartLine::Request { uri, .. } = message.start_line() else {
        return None;
    };
    let uri = SipUri::parse(uri).ok()?;
    let user = uri.user?;
    if uri.scheme != "sip"
        || uri.host != domain
        || uri.port.is_some()
        || uri.query.is_some()
        || uri.parameters().next().is_some()
        || user.is_empty()
        || user.len() > 64
        || !user.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    Some(user.to_owned())
}
fn canonicalize_pbx_target(
    message: &Message,
    user: &str,
    qualified_user: &str,
    advertised: SocketAddr,
    domain: &str,
    parking_host: Option<&str>,
) -> Result<Message, &'static str> {
    let StartLine::Request { method, uri } = message.start_line() else {
        return Err("invalid target");
    };
    // Asterisk can dial the permanent mobile address even when the device
    // has an active registration. Resolve only the exact tenant alias.
    let parked = user.starts_with("m-")
        && parking_host.is_some_and(|host| {
            uri == &format!("sip:{qualified_user}@{host}:{}", advertised.port())
        });
    if method != "INVITE" || (!parked && uri != &format!("sip:{user}@{advertised}")) {
        return Err("invalid target");
    }
    let mut result = format!("INVITE sip:{user}@{domain} SIP/2.0\r\n").into_bytes();
    let mut seen = false;
    for (name, value) in message.headers() {
        let value = if name.eq_ignore_ascii_case("to") || name.eq_ignore_ascii_case("t") {
            if seen {
                return Err("invalid target");
            }
            seen = true;
            let begin = value.find('<').ok_or("invalid target")?;
            let end = value.find('>').ok_or("invalid target")?;
            if begin >= end || value[end + 1..].contains(['<', '>']) {
                return Err("invalid target");
            }
            let to = SipUri::parse(&value[begin + 1..end]).map_err(|_| "invalid target")?;
            if to.scheme != "sip"
                || (to.user != Some(qualified_user) && (parked || to.user != Some(user)))
                || (to.host != domain
                    && to.host != advertised.ip().to_string()
                    && !(parked && Some(to.host) == parking_host))
                || to.port.is_some_and(|p| p != advertised.port())
                || to.query.is_some()
                || to.parameters().next().is_some()
            {
                return Err("invalid target");
            }
            format!(
                "{}<sip:{qualified_user}@{}>{}",
                &value[..begin],
                if parked { domain } else { to.host },
                &value[end + 1..]
            )
        } else {
            value.to_owned()
        };
        result.extend_from_slice(name.as_bytes());
        result.extend_from_slice(b": ");
        result.extend_from_slice(value.as_bytes());
        result.extend_from_slice(b"\r\n");
    }
    if !seen {
        return Err("invalid target");
    }
    result.extend_from_slice(b"\r\n");
    result.extend_from_slice(message.body());
    parse(&result)
}
fn to_user(message: &Message) -> Option<&str> {
    let mut values = message.header_values("to");
    let value = values.next()?;
    if values.next().is_some() {
        return None;
    }
    let (_, tail) = value.split_once('<')?;
    let (uri, _) = tail.split_once('>')?;
    SipUri::parse(uri).ok()?.user
}
fn key(flow: NonZeroU64, direction: Direction, message: &Message) -> Option<Key> {
    let tx = message.transaction_fields().ok()?;
    if tx.cseq_method != "INVITE" {
        return None;
    }
    Some(Key {
        flow,
        direction,
        call_id: tx.call_id.to_owned(),
        from_tag: tx.from_tag?.to_owned(),
        cseq: tx.cseq_number,
    })
}
fn dialog_key(flow: NonZeroU64, direction: Direction, message: &Message) -> Option<DialogKey> {
    let tx = message.transaction_fields().ok()?;
    Some(DialogKey {
        flow,
        direction,
        call_id: tx.call_id.to_owned(),
        from_tag: tx.from_tag?.to_owned(),
        to_tag: tx.to_tag?.to_owned(),
    })
}
// Called only on output from the transaction owner, after endpoint, branch
// and dialog validation. Leave INVITE and BYE retransmission state untouched.
fn retire_dialog_aliases(
    aliases: &mut BTreeMap<DialogKey, DialogAlias>,
    flow: NonZeroU64,
    direction: Direction,
    response: &Message,
) {
    if !matches!(
        response.start_line(),
        StartLine::Response {
            status: 200..=299,
            ..
        }
    ) || !response
        .transaction_fields()
        .is_ok_and(|fields| fields.cseq_method == "BYE")
    {
        return;
    }
    if let Some(mut key) = dialog_key(flow, direction, response) {
        aliases.remove(&key);
        std::mem::swap(&mut key.from_tag, &mut key.to_tag);
        aliases.remove(&key);
    }
}

fn contact_uri(message: &Message) -> Option<String> {
    let mut values = message
        .headers()
        .filter(|(name, _)| name.eq_ignore_ascii_case("contact") || name.eq_ignore_ascii_case("m"))
        .map(|(_, value)| value);
    let value = values.next()?;
    if values.next().is_some() || value.contains(',') {
        return None;
    }
    let (prefix, tail) = value.split_once('<')?;
    if !prefix.trim().is_empty() {
        return None;
    }
    let (uri, _) = tail.split_once('>')?;
    SipUri::parse(uri).ok()?;
    Some(uri.to_owned())
}
fn tagged_early_contact(message: &Message) -> bool {
    matches!(
        message.start_line(),
        StartLine::Response {
            status: 101..=199,
            ..
        }
    ) && message
        .transaction_fields()
        .is_ok_and(|fields| fields.to_tag.is_some())
        && contact_uri(message).is_some()
}

fn commit_refresh_alias(
    aliases: &mut BTreeMap<DialogKey, DialogAlias>,
    key: &RefreshKey,
    alias: Option<&str>,
    response: &Message,
    now_ms: u64,
) -> Result<(), &'static str> {
    if !matches!(
        response.start_line(),
        StartLine::Response {
            status: 200..=299,
            ..
        }
    ) {
        return Ok(());
    }
    let Some(alias) = alias else { return Ok(()) };
    let tx = response
        .transaction_fields()
        .map_err(|_| "invalid refresh response")?;
    let key = DialogKey {
        flow: key.flow,
        direction: key.direction,
        call_id: tx.call_id.to_owned(),
        from_tag: tx.to_tag.ok_or("invalid refresh response")?.to_owned(),
        to_tag: tx.from_tag.ok_or("invalid refresh response")?.to_owned(),
    };
    if !aliases.contains_key(&key) && aliases.len() >= MAX_ORIGINALS {
        return Err("dialog capacity");
    }
    aliases.insert(
        key,
        DialogAlias {
            uri: alias.to_owned(),
            expires_ms: now_ms.saturating_add(DIALOG_TTL_MS),
        },
    );
    Ok(())
}
fn rewrite_target(message: &Message, uri: &str) -> Result<Message, &'static str> {
    let StartLine::Request { method, .. } = message.start_line() else {
        return Err("invalid dialog request");
    };
    let raw = message.serialize();
    let end = raw
        .windows(2)
        .position(|v| v == b"\r\n")
        .ok_or("invalid dialog request")?;
    let mut bytes = format!("{method} {uri} SIP/2.0\r\n").into_bytes();
    bytes.extend_from_slice(&raw[end + 2..]);
    parse(&bytes)
}
fn rewrite_contact(message: &Message, uri: &str) -> Result<Message, &'static str> {
    if SipUri::parse(uri).is_err() {
        return Err("invalid refresh contact");
    }
    let StartLine::Request {
        method,
        uri: target,
    } = message.start_line()
    else {
        return Err("invalid refresh request");
    };
    if method != "INVITE" {
        return Err("invalid refresh request");
    }
    let mut bytes = format!("{method} {target} SIP/2.0\r\n").into_bytes();
    let mut seen = false;
    for (name, value) in message.headers() {
        bytes.extend_from_slice(name.as_bytes());
        bytes.extend_from_slice(b": ");
        if name.eq_ignore_ascii_case("contact") || name.eq_ignore_ascii_case("m") {
            if seen || value.contains(',') {
                return Err("invalid refresh contact");
            }
            seen = true;
            bytes.extend_from_slice(format!("<{uri}>").as_bytes());
        } else {
            bytes.extend_from_slice(value.as_bytes());
        }
        bytes.extend_from_slice(b"\r\n");
    }
    if !seen {
        return Err("missing refresh contact");
    }
    bytes.extend_from_slice(b"\r\n");
    bytes.extend_from_slice(message.body());
    parse(&bytes)
}
/// Keep the already-correlated UPDATE transaction private on the opposite wire.
fn rewrite_update_contact(message: &Message, alias: &str) -> Result<Message, &'static str> {
    if SipUri::parse(alias).is_err()
        || !message
            .transaction_fields()
            .is_ok_and(|fields| fields.cseq_method == "UPDATE")
        || !matches!(message.start_line(), StartLine::Request { method, .. } if method == "UPDATE")
            && !matches!(message.start_line(), StartLine::Response { .. })
        || contact_uri(message).is_none()
    {
        return Err("invalid UPDATE contact");
    }
    let raw = message.serialize();
    let end = raw
        .windows(2)
        .position(|part| part == b"\r\n")
        .ok_or("invalid UPDATE")?;
    let mut bytes = raw[..end + 2].to_vec();
    for (name, value) in message.headers() {
        bytes.extend_from_slice(name.as_bytes());
        bytes.extend_from_slice(b": ");
        if name.eq_ignore_ascii_case("contact") || name.eq_ignore_ascii_case("m") {
            bytes.extend_from_slice(format!("<{alias}>").as_bytes());
        } else {
            bytes.extend_from_slice(value.as_bytes());
        }
        bytes.extend_from_slice(b"\r\n");
    }
    bytes.extend_from_slice(b"\r\n");
    bytes.extend_from_slice(message.body());
    parse(&bytes)
}

fn endpoint(flow: &calls::Flow) -> Endpoint {
    Endpoint::Reliable {
        peer: flow.peer,
        id: FlowId::new(flow.id.get()).expect("nonzero flow"),
        transport: if flow.secure {
            ReliableTransport::Wss
        } else {
            ReliableTransport::Ws
        },
    }
}
fn initial(message: &Message) -> bool {
    matches!(message.start_line(), StartLine::Request { method, .. } if method == "INVITE")
        && message
            .transaction_fields()
            .is_ok_and(|f| f.to_tag.is_none())
}
impl CallPath {
    pub fn new(
        config: &ksip_config::Config,
        runtime: Arc<ksip_runtime::Runtime>,
        initialization: Arc<ksip_runtime::Initialization>,
    ) -> Result<Self, &'static str> {
        let profile = config.access.as_ref().ok_or("missing access profile")?;
        if profile
            .dial_users
            .iter()
            .any(|u| u.is_empty() || u.len() > 64 || !u.bytes().all(|b| b.is_ascii_digit()))
        {
            return Err("invalid dial allowlist");
        }
        let calls = calls::Settings {
            advertised: profile.advertised,
            pbx: profile.upstream,
            ws_domain: config.domain.clone(),
            pbx_domain: config.domain.clone(),
            upstream_realm: profile.upstream_realm.clone(),
            authorized_users: profile.dial_users.clone(),
            max_flows: MAX_PROOFS,
            max_transactions_per_flow: profile.max_transactions_per_flow,
        };
        let initial_generation = initialization.generation;
        let worker = policy::PolicyWorker::new(policy::Config {
            runtime,
            initialization,
            workers: config.workers,
            capacity: config.queue_capacity,
            domain: config.domain.clone(),
            upstream: profile.upstream,
            grant: true,
        })
        .map_err(|_| "call policy unavailable")?;
        let mut owner = calls::Owner::new(calls).map_err(|_| "invalid call settings")?;
        owner
            .set_generation(initial_generation)
            .map_err(|_| "invalid call generation")?;
        let mut scopes = profile.tenant_dial_users.clone();
        if scopes.is_empty()
            && let Some(first) = profile.accounts.first()
            && profile
                .accounts
                .iter()
                .all(|a| a.tenant_code == first.tenant_code)
        {
            scopes.insert(first.tenant_code.clone(), profile.dial_users.clone());
        }
        owner
            .set_tenant_dial_users(scopes)
            .map_err(|_| "invalid transfer scope")?;
        Ok(Self {
            owner,
            topology: if profile.hide_via_topology {
                Some(super::topology::State::new()?)
            } else {
                None
            },
            policy: worker,
            proofs: BTreeMap::new(),
            originals: BTreeMap::new(),
            dialog_aliases: BTreeMap::new(),
            refreshes: BTreeMap::new(),
            pending: BTreeMap::new(),
            policy_records: BTreeMap::new(),
            next: 1,
            domain: config.domain.clone(),
            advertised: profile.advertised,
            pbx: profile.upstream,
            ws_advertised: profile.ws_advertised,
            wss_advertised: profile.wss_advertised,
            dial_users: profile.dial_users.iter().cloned().collect(),
            parking_host: profile.push.as_ref().map(|p| p.parking_host.clone()),
            accounts: profile
                .accounts
                .iter()
                .map(|a| {
                    (
                        a.sip_user.clone(),
                        a.tenant_code.clone(),
                        a.upstream_username.clone(),
                    )
                })
                .collect(),
        })
    }
    /// Atomically use a verified policy generation for future calls only.
    pub fn set_generation(
        &mut self,
        generation: Arc<ksip::generation::Generation>,
    ) -> Result<(), &'static str> {
        if generation.id == 0 {
            return Err("call policy generation rejected");
        }
        self.policy
            .set_generation(Arc::clone(&generation))
            .map_err(|_| "call policy generation rejected")?;
        self.owner
            .set_generation(generation.id)
            .map_err(|_| "call policy generation rejected")
    }
    /// Audit IDs only; committed snapshots do not retain executable runtimes.
    #[allow(dead_code)] // Reserved for access reload status reporting.
    pub fn live_generations(&self) -> Vec<u64> {
        let mut ids: Vec<_> = self
            .retained_policy_decisions()
            .into_iter()
            .map(|(id, _)| id)
            .collect();
        ids.sort_unstable();
        ids.dedup();
        ids
    }
    /// Bounded audit of decisions; None denotes a still-pending policy outcome.
    pub fn retained_policy_decisions(&self) -> Vec<(u64, Option<bool>)> {
        self.policy_records
            .values()
            .map(|record| {
                (
                    record.initialization.generation,
                    record
                        .decision
                        .as_ref()
                        .map(|decision| matches!(decision, RouteDecision::Relay { .. })),
                )
            })
            .collect()
    }
    /// Bind only a host-committed device event and attested identity to a live flow.
    pub fn observe(
        &mut self,
        event: &ws_upstream::Event,
        flows: &Registry,
    ) -> Result<(), &'static str> {
        let ws_upstream::Event::Committed {
            flow,
            sip_user,
            identity,
            device: Some(device),
            ..
        } = event
        else {
            return Ok(());
        };
        if !device.active {
            self.disconnect(*flow);
            return Ok(());
        }
        if device.tenant != identity.tenant
            || !self.accounts.iter().any(|(sip, tenant, upstream)| {
                sip == sip_user
                    && tenant == &identity.tenant
                    && device.aor == format!("sip:{upstream}@{}", self.domain)
            })
        {
            return Err("invalid committed call proof");
        }
        let native_flow = flows.flow(*flow).ok_or("closed call flow")?;
        if !self.proofs.contains_key(flow) && self.proofs.len() >= MAX_PROOFS {
            return Err("call proof capacity");
        }
        self.owner
            .refresh_flow_proof(&native_flow, device)
            .map_err(|_| "conflicting committed call proof")?;
        self.proofs.insert(
            *flow,
            Proof {
                flow: native_flow,
                event: device.clone(),
                identity: identity.clone(),
                sip_user: sip_user.clone(),
            },
        );
        Ok(())
    }
    pub fn disconnect(&mut self, flow: NonZeroU64) {
        self.owner.disconnect(flow);
        if let Some(topology) = &mut self.topology {
            topology.disconnect(flow);
        }
        self.proofs.remove(&flow);
        self.pending.retain(|_, p| p.flow != flow);
        self.policy_records.retain(|(id, _, _), _| *id != flow);
        self.originals.retain(|key, _| key.flow != flow);
        self.dialog_aliases.retain(|key, _| key.flow != flow);
        self.refreshes.retain(|key, _| key.flow != flow);
    }
    fn face(&self, secure: bool) -> Result<String, &'static str> {
        let address = if secure {
            self.wss_advertised
        } else {
            self.ws_advertised
        }
        .ok_or("missing advertised websocket")?;
        Ok(format!(
            "sip:{address};transport={};lr",
            if secure { "wss" } else { "ws" }
        ))
    }
    fn core(&self) -> String {
        format!("sip:{};lr", self.advertised)
    }
    fn track(
        &mut self,
        flow: NonZeroU64,
        direction: Direction,
        original: &Message,
        now: u64,
    ) -> Result<(), &'static str> {
        let key = key(flow, direction, original).ok_or("invalid invite")?;
        if let Some(existing) = self.originals.get(&key) {
            if existing.message != *original {
                return Err("conflicting retransmission");
            }
            return Ok(());
        }
        self.originals.retain(|_, value| value.expires_ms > now);
        self.dialog_aliases
            .retain(|_, value| value.expires_ms > now);
        if self.originals.len() + self.dialog_aliases.len() >= MAX_ORIGINALS {
            return Err("call capacity");
        }
        self.originals.insert(
            key,
            Original {
                message: original.clone(),
                expires_ms: now.saturating_add(ORIGINAL_TTL_MS),
            },
        );
        Ok(())
    }
    fn remember_alias(
        &mut self,
        flow: NonZeroU64,
        direction: Direction,
        message: &Message,
        now_ms: u64,
    ) -> Result<(), &'static str> {
        let lifetime = match message.start_line() {
            StartLine::Response {
                status: 101..=199, ..
            } if tagged_early_contact(message) => ORIGINAL_TTL_MS,
            StartLine::Response {
                status: 200..=299, ..
            } => DIALOG_TTL_MS,
            _ => return Ok(()),
        };
        let key = dialog_key(flow, direction, message).ok_or("invalid dialog response")?;
        let uri = contact_uri(message).ok_or("missing dialog contact")?;
        self.dialog_aliases
            .retain(|_, value| value.expires_ms > now_ms);
        if !self.dialog_aliases.contains_key(&key) && self.dialog_aliases.len() >= MAX_ORIGINALS {
            return Err("dialog capacity");
        }
        self.dialog_aliases.insert(
            key,
            DialogAlias {
                uri,
                expires_ms: now_ms.saturating_add(lifetime),
            },
        );
        Ok(())
    }
    fn remember_initial_caller_alias(
        &mut self,
        flow: NonZeroU64,
        direction: Direction,
        response: &Message,
        now_ms: u64,
    ) -> Result<(), &'static str> {
        let lifetime = match response.start_line() {
            StartLine::Response {
                status: 101..=199, ..
            } if tagged_early_contact(response) => ORIGINAL_TTL_MS,
            StartLine::Response {
                status: 200..=299, ..
            } => DIALOG_TTL_MS,
            _ => return Ok(()),
        };
        let fields = response
            .transaction_fields()
            .map_err(|_| "invalid dialog response")?;
        let key = DialogKey {
            flow,
            direction,
            call_id: fields.call_id.to_owned(),
            from_tag: fields.to_tag.ok_or("invalid dialog response")?.to_owned(),
            to_tag: fields.from_tag.ok_or("invalid dialog response")?.to_owned(),
        };
        if !self.dialog_aliases.contains_key(&key) && self.dialog_aliases.len() >= MAX_ORIGINALS {
            return Err("dialog capacity");
        }
        let user = &self.proofs.get(&flow).ok_or("missing flow")?.sip_user;
        self.dialog_aliases.insert(
            key,
            DialogAlias {
                uri: format!("sip:{user}@{}", self.advertised),
                expires_ms: now_ms.saturating_add(lifetime),
            },
        );
        Ok(())
    }
    fn remember_provisional_aliases(
        &mut self,
        flow: NonZeroU64,
        direction: Direction,
        response: &Message,
        now_ms: u64,
    ) -> Result<(), &'static str> {
        if !tagged_early_contact(response) || !self.proofs.contains_key(&flow) {
            return Err("invalid early dialog");
        }
        let forward = dialog_key(flow, direction, response).ok_or("invalid early dialog")?;
        let reverse = DialogKey {
            flow,
            direction,
            call_id: forward.call_id.clone(),
            from_tag: forward.to_tag.clone(),
            to_tag: forward.from_tag.clone(),
        };
        if forward == reverse {
            return Err("ambiguous early dialog");
        }
        self.dialog_aliases
            .retain(|_, alias| alias.expires_ms > now_ms);
        let needed = usize::from(!self.dialog_aliases.contains_key(&forward))
            + usize::from(!self.dialog_aliases.contains_key(&reverse));
        if self.dialog_aliases.len().saturating_add(needed) > MAX_ORIGINALS {
            return Err("dialog capacity");
        }
        self.remember_alias(flow, direction, response, now_ms)?;
        self.remember_initial_caller_alias(flow, direction, response, now_ms)
    }
    fn restore_target(
        &self,
        flow: NonZeroU64,
        direction: Direction,
        source: Endpoint,
        message: Message,
        now_ms: u64,
    ) -> Result<Message, &'static str> {
        let Some(key) = dialog_key(flow, direction, &message) else {
            return Ok(message);
        };
        let Some(alias) = self
            .dialog_aliases
            .get(&key)
            .filter(|a| a.expires_ms > now_ms)
        else {
            return Ok(message);
        };
        if !matches!(message.start_line(), StartLine::Request { uri, .. } if uri == &alias.uri) {
            return Ok(message);
        }
        let target = self
            .owner
            .dialog_target(calls::DialogTarget {
                now_ms,
                flow,
                direction,
                source,
                message: &message,
                exposed_uri: &alias.uri,
            })
            .ok_or("dialog target denied")?;
        rewrite_target(&message, &target)
    }
    fn restore_for_endpoint(
        &self,
        flow: Option<NonZeroU64>,
        source: Endpoint,
        message: Message,
        now_ms: u64,
    ) -> Result<Message, &'static str> {
        // Non-2xx ACK belongs to the INVITE transaction even after its
        // dialog has ended. Let the exact native endpoint/branch association
        // reach the transaction owner before consulting dialog aliases.
        if matches!(message.start_line(), StartLine::Request { method, .. } if method == "ACK")
            && self
                .owner
                .correlated_leg(now_ms, source, &message)
                .is_some_and(|(matched, _)| flow.is_none_or(|expected| expected == matched))
        {
            return Ok(message);
        }
        let StartLine::Request { uri, .. } = message.start_line() else {
            return Ok(message);
        };
        let Ok(tx) = message.transaction_fields() else {
            return Ok(message);
        };
        let candidates: Vec<_> = self
            .dialog_aliases
            .iter()
            .filter(|(key, alias)| {
                flow.is_none_or(|id| key.flow == id)
                    && key.call_id == tx.call_id
                    && Some(key.from_tag.as_str()) == tx.from_tag
                    && Some(key.to_tag.as_str()) == tx.to_tag
                    && alias.uri == *uri
                    && alias.expires_ms > now_ms
            })
            .map(|(key, _)| (key.flow, key.direction))
            .collect();
        match candidates.as_slice() {
            [] => Ok(message),
            [(flow, direction)] => self.restore_target(*flow, *direction, source, message, now_ms),
            _ => Err("ambiguous dialog target"),
        }
    }
    fn authenticated(proof: &Proof, flows: &Registry, upstream: &Coordinator, wall: u64) -> bool {
        let Some(native) = flows.flow(proof.flow.id) else {
            return false;
        };
        native.peer == proof.flow.peer
            && native.secure == proof.flow.secure
            && Arc::ptr_eq(&native.alive, &proof.flow.alive)
            && upstream
                .credentials()
                .authorize(&proof.identity, &proof.sip_user, wall)
                .is_ok()
    }
    /// The live fork owner separately checks the exact device, Contact,
    /// registrar revision and liveness under the same serialized event.
    pub(super) fn authorizes_leg(
        &self,
        ctx: &super::park_host::Context<'_>,
        leg: &device::DeviceProof,
    ) -> bool {
        self.proofs.get(&leg.flow).is_some_and(|proof| {
            proof.event == leg.event
                && Self::authenticated(proof, ctx.flows, ctx.upstream, ctx.wall)
        })
    }
    fn proof_current(
        proof: &Proof,
        ctx: &mut Context<'_>,
        now_ms: u64,
        wall: u64,
        inbound: bool,
    ) -> bool {
        if !Self::authenticated(proof, ctx.flows, ctx.upstream, wall) {
            return false;
        }
        let live = ctx.flows.is_live(proof.flow.id);
        let matches = |id| id == proof.flow.id && live;
        let current = if inbound {
            ctx.devices
                .recheck_invite(now_ms / 1000, &proof.event, ctx.registrar, matches, true)
        } else {
            ctx.devices
                .recheck_route(now_ms / 1000, &proof.event, ctx.registrar, matches)
        };
        current.is_ok_and(|current| current.flow == proof.flow.id)
    }
    fn current_proof<'a>(
        &'a self,
        flow: NonZeroU64,
        ctx: &mut Context<'_>,
        now_ms: u64,
        wall: u64,
    ) -> Result<&'a Proof, &'static str> {
        let proof = self.proofs.get(&flow).ok_or("unregistered flow")?;
        if !Self::proof_current(proof, ctx, now_ms, wall, false) {
            return Err("stale call proof");
        }
        Ok(proof)
    }
    /// Host command targets are configured identities, never request-supplied URIs.
    pub(super) fn command_proof(
        &self,
        user: &str,
        tenant: &str,
        ctx: &mut Context<'_>,
        now: u64,
        wall: u64,
    ) -> Option<FeatureProof> {
        let selected = select_proof(&self.proofs, user, tenant, |p| {
            Self::proof_current(p, ctx, now, wall, false)
        })
        .ok()?;
        self.feature_proof(selected.flow.id, ctx, now, wall)
    }
    pub(super) fn feature_proof(
        &self,
        flow: NonZeroU64,
        ctx: &mut Context<'_>,
        now_ms: u64,
        wall: u64,
    ) -> Option<FeatureProof> {
        let proof = self.current_proof(flow, ctx, now_ms, wall).ok()?;
        let live = ctx.flows.is_live(flow);
        let device = ctx
            .devices
            .recheck_route(now_ms / 1000, &proof.event, ctx.registrar, |id| {
                id == flow && live
            })
            .ok()?;
        Some(FeatureProof {
            flow,
            event: proof.event.clone(),
            sip_user: proof.sip_user.clone(),
            contact: device.contact,
            secure: proof.flow.secure,
        })
    }
    /// Repeat uniqueness and binding checks at the asynchronous policy commit.
    fn current_unique_pbx_proof(
        &self,
        flow: NonZeroU64,
        sip_user: &str,
        tenant: &str,
        ctx: &mut Context<'_>,
        now_ms: u64,
        wall: u64,
    ) -> Result<Proof, &'static str> {
        select_expected_proof(&self.proofs, sip_user, tenant, flow, |proof| {
            Self::proof_current(proof, ctx, now_ms, wall, true)
        })
    }
    fn capture_refresh(
        &mut self,
        expected_flow: Option<NonZeroU64>,
        ingress: Direction,
        native: (NonZeroU64, Direction),
        original: &Message,
        actions: &[calls::Event],
        now_ms: u64,
    ) -> Result<(), &'static str> {
        if expected_flow.is_some_and(|f| f != native.0) {
            return Err("refresh flow mismatch");
        }
        let mut found = None;
        for action in actions {
            let candidate = match action {
                calls::Event::SendWs {
                    flow,
                    direction,
                    transaction: Some(id),
                    bytes,
                } if ingress == Direction::PbxToWs => Some((*flow, *direction, *id, bytes)),
                calls::Event::SendPbx {
                    flow,
                    direction,
                    transaction: Some(id),
                    bytes,
                    ..
                } if ingress == Direction::WsToPbx => Some((*flow, *direction, *id, bytes)),
                _ => None,
            };
            let Some((flow, direction, id, bytes)) = candidate else {
                continue;
            };
            let message = parse(bytes)?;
            if !matches!(message.start_line(), StartLine::Request { method, .. } if method == "INVITE")
                || message
                    .transaction_fields()
                    .map_err(|_| "invalid refresh")?
                    .to_tag
                    .is_none()
            {
                continue;
            }
            if (flow, direction) != native || found.replace(id).is_some() {
                return Err("ambiguous refresh");
            }
        }
        let Some(transaction) = found else {
            return Ok(());
        };
        let key = RefreshKey {
            flow: native.0,
            direction: native.1,
            transaction: transaction.0,
        };
        if let Some(existing) = self.refreshes.get(&key) {
            if existing.ingress != ingress || existing.original != *original {
                return Err("conflicting refresh");
            }
            return Ok(());
        }
        self.refreshes.retain(|_, item| item.expires_ms > now_ms);
        if self.refreshes.len() >= MAX_ORIGINALS {
            return Err("refresh capacity");
        }
        self.refreshes.insert(
            key,
            Refresh {
                original: original.clone(),
                ingress,
                alias: None,
                expires_ms: now_ms.saturating_add(ORIGINAL_TTL_MS),
            },
        );
        Ok(())
    }
    fn activate_refresh_alias(
        &mut self,
        key: &RefreshKey,
        response: &Message,
        now_ms: u64,
    ) -> Result<(), &'static str> {
        let alias = self.refreshes.get(key).and_then(|r| r.alias.as_deref());
        commit_refresh_alias(&mut self.dialog_aliases, key, alias, response, now_ms)
    }
    /// Receive a flow-affine WS message after registry validation.
    pub fn receive_ws(
        &mut self,
        ctx: &mut Context<'_>,
        flow: calls::Flow,
        message: Message,
        start: Instant,
        now_ms: u64,
        wall: u64,
    ) -> Result<(), &'static str> {
        let message = if let Some(topology) = &self.topology {
            super::topology::State::check_initial(&message)?;
            topology.inbound(endpoint(&flow), &message, now_ms)?
        } else {
            message
        };
        let original_refresh = if matches!(message.start_line(), StartLine::Request { method, .. } if method == "INVITE")
            && message
                .transaction_fields()
                .is_ok_and(|tx| tx.to_tag.is_some())
        {
            Some(message.clone())
        } else {
            None
        };
        let message = if initial(&message) {
            message
        } else {
            self.restore_for_endpoint(Some(flow.id), endpoint(&flow), message, now_ms)?
        };
        let proof = self.proofs.get(&flow.id).cloned();
        if let Some(proof) = &proof
            && (flow.peer != proof.flow.peer
                || flow.secure != proof.flow.secure
                || !Arc::ptr_eq(&flow.alive, &proof.flow.alive))
        {
            return Err("flow changed");
        }
        if matches!(message.start_line(), StartLine::Request { method, .. } if matches!(method.as_str(), "REFER" | "NOTIFY"))
        {
            self.current_proof(flow.id, ctx, now_ms, wall)?;
        }
        let transformed = if initial(&message) {
            let proof = self.current_proof(flow.id, ctx, now_ms, wall)?.clone();
            let target = user_uri(&message, &self.domain).ok_or("invalid destination")?;
            if !self.dial_users.contains(&target) {
                return Err("destination denied");
            }
            let result = call_wire::initial_ws(
                &message,
                &proof.sip_user,
                &proof.event.tenant,
                &self.advertised.to_string(),
            )
            .map_err(|_| "invalid call")?;
            self.track(flow.id, Direction::WsToPbx, &message, now_ms)?;
            let contact = contact_uri(&message).ok_or("invalid initial contact")?;
            rewrite_contact(&result, &contact)?
        } else if message.header_values("route").next().is_some()
            && matches!(message.start_line(), StartLine::Request { .. })
        {
            call_wire::map_proxy_route(&message, &self.face(flow.secure)?, &self.core())
                .map_err(|_| "invalid call route")?
        } else {
            message
        };
        let transformed = if matches!(transformed.start_line(), StartLine::Request { method, .. } if matches!(method.as_str(), "REFER" | "NOTIFY"))
        {
            let user = &proof.as_ref().ok_or("missing flow")?.sip_user;
            let alias = format!("sip:{user}@{}", self.advertised);
            calls::sanitize_browser_transfer(&transformed, &alias, &self.domain)
                .map_err(|_| "invalid transfer")?
        } else {
            transformed
        };
        let authentication = proof.as_ref().map(|p| calls::AuthenticatedDevice {
            identity: p.identity.clone(),
            sip_user: p.sip_user.clone(),
        });
        let native = if original_refresh.is_some() {
            Some(
                self.owner
                    .correlated_leg(now_ms, endpoint(&flow), &transformed)
                    .ok_or("refresh correlation denied")?,
            )
        } else {
            None
        };
        let reservation = if let Some(topology) = &mut self.topology {
            topology.stage(endpoint(&flow), &transformed, now_ms)?
        } else {
            None
        };
        let flow_id = flow.id;
        let output = self
            .owner
            .receive_ws(
                calls::WsIngress {
                    times: times(now_ms, wall),
                    flow,
                    message: transformed,
                    event: proof.as_ref().map(|p| &p.event),
                    authentication,
                },
                &mut calls::Bindings {
                    devices: ctx.devices,
                    registrar: ctx.registrar,
                },
            )
            .map_err(|_| "call ingress denied");
        let output = match output {
            Ok(out) => out,
            Err(e) => {
                if let Some(topology) = &mut self.topology {
                    topology.bind(reservation, &[])?;
                }
                return Err(e);
            }
        };
        if let Some(topology) = &mut self.topology {
            topology.bind(reservation, &output)?;
        }
        if let (Some(original), Some(native)) = (original_refresh.as_ref(), native) {
            self.capture_refresh(
                Some(flow_id),
                Direction::WsToPbx,
                native,
                original,
                &output,
                now_ms,
            )?;
        }
        self.apply(ctx, output, start, now_ms, wall)
    }
    /// Handle one packet selected by the parent from the fixed PBX socket.
    pub fn receive_pbx(
        &mut self,
        ctx: &mut Context<'_>,
        message: Message,
        start: Instant,
        now_ms: u64,
        wall: u64,
    ) -> Result<(), &'static str> {
        if matches!(message.start_line(), StartLine::Request { method, .. } if method == "NOTIFY")
            && message
                .transaction_fields()
                .is_ok_and(|tx| tx.to_tag.is_none())
        {
            let bytes = message
                .local_response(489, "Bad Event")
                .map_err(|_| "invalid notify")?;
            let response = parse(&bytes)?;
            return ctx
                .upstream
                .send_proxy(&response)
                .map_err(|_| "PBX send failed");
        }
        let message = if let Some(topology) = &self.topology {
            super::topology::State::check_initial(&message)?;
            topology.inbound(Endpoint::Udp(self.pbx), &message, now_ms)?
        } else {
            message
        };
        let original_refresh = if matches!(message.start_line(), StartLine::Request { method, .. } if method == "INVITE")
            && message
                .transaction_fields()
                .is_ok_and(|tx| tx.to_tag.is_some())
        {
            Some(message.clone())
        } else {
            None
        };
        let message = if initial(&message) {
            message
        } else {
            self.restore_for_endpoint(None, Endpoint::Udp(self.pbx), message, now_ms)?
        };
        if matches!(message.start_line(), StartLine::Request { method, .. } if matches!(method.as_str(), "REFER" | "NOTIFY"))
        {
            let (flow, _) = self
                .owner
                .correlated_leg(now_ms, Endpoint::Udp(self.pbx), &message)
                .ok_or("transfer correlation denied")?;
            self.current_proof(flow, ctx, now_ms, wall)?;
        }
        let (message, proof) = if initial(&message) {
            let StartLine::Request { uri, .. } = message.start_line() else {
                return Err("invalid PBX destination");
            };
            let parsed = SipUri::parse(uri).map_err(|_| "invalid PBX destination")?;
            let user = parsed.user.ok_or("invalid PBX destination")?.to_owned();
            let to = to_user(&message).ok_or("invalid PBX target")?;
            let account = self
                .accounts
                .iter()
                .find(|(sip, _, upstream)| {
                    (sip == &user && (upstream == to || sip == to))
                        || (self.parking_host.is_some()
                            && sip.starts_with("m-")
                            && upstream == &user
                            && upstream == to)
                })
                .ok_or("unknown PBX target")?;
            let proof = select_proof(&self.proofs, &account.0, &account.1, |proof| {
                Self::proof_current(proof, ctx, now_ms, wall, true)
            })?;
            let qualified_user = account.2.clone();
            let canonical = canonicalize_pbx_target(
                &message,
                &proof.sip_user,
                &qualified_user,
                self.advertised,
                &self.domain,
                self.parking_host.as_deref(),
            )?;
            let mapped = call_wire::initial_pbx(
                &canonical,
                &proof.sip_user,
                &proof.event.tenant,
                &self.advertised.to_string(),
            )
            .map_err(|_| "invalid PBX invite")?;
            self.track(proof.flow.id, Direction::PbxToWs, &message, now_ms)?;
            let contact = contact_uri(&message).ok_or("invalid initial contact")?;
            (rewrite_contact(&mapped, &contact)?, Some(proof))
        } else {
            (message, None)
        };
        let message = if matches!(message.start_line(), StartLine::Request { method, .. } if matches!(method.as_str(), "REFER" | "NOTIFY"))
        {
            calls::sanitize_transfer(&message).map_err(|_| "invalid transfer")?
        } else {
            message
        };
        let target = proof.as_ref().map(|p| (p.flow.clone(), &p.event));
        let native = if original_refresh.is_some() {
            Some(
                self.owner
                    .correlated_leg(now_ms, Endpoint::Udp(self.pbx), &message)
                    .ok_or("refresh correlation denied")?,
            )
        } else {
            None
        };
        let reservation = if let Some(topology) = &mut self.topology {
            topology.stage(Endpoint::Udp(self.pbx), &message, now_ms)?
        } else {
            None
        };
        let output = self
            .owner
            .receive_pbx(
                calls::PbxIngress {
                    times: times(now_ms, wall),
                    peer: self.pbx,
                    message,
                    target,
                },
                &mut calls::Bindings {
                    devices: ctx.devices,
                    registrar: ctx.registrar,
                },
            )
            .map_err(|_| "PBX call denied");
        let output = match output {
            Ok(out) => out,
            Err(e) => {
                if let Some(topology) = &mut self.topology {
                    topology.bind(reservation, &[])?;
                }
                return Err(e);
            }
        };
        if let Some(topology) = &mut self.topology {
            topology.bind(reservation, &output)?;
        }
        if let (Some(original), Some(native)) = (original_refresh.as_ref(), native) {
            self.capture_refresh(None, Direction::PbxToWs, native, original, &output, now_ms)?;
        }
        self.apply(ctx, output, start, now_ms, wall)
    }
    fn apply(
        &mut self,
        ctx: &mut Context<'_>,
        actions: Vec<calls::Event>,
        start: Instant,
        now_ms: u64,
        wall: u64,
    ) -> Result<(), &'static str> {
        let mut first_error = None;
        for action in actions {
            let result = (|| -> Result<(), &'static str> {
                match action {
                    calls::Event::SendWs {
                        flow,
                        direction,
                        transaction,
                        bytes,
                    } => {
                        if !ctx.flows.is_live(flow) {
                            return Err("closed websocket flow");
                        }
                        let mut message = parse(&bytes)?;
                        retire_dialog_aliases(&mut self.dialog_aliases, flow, direction, &message);
                        if matches!(message.start_line(), StartLine::Request { method, .. } if method == "UPDATE")
                            && message.headers().any(|(name, _)| {
                                name.eq_ignore_ascii_case("contact")
                                    || name.eq_ignore_ascii_case("m")
                            })
                        {
                            let user = &self.proofs.get(&flow).ok_or("missing flow")?.sip_user;
                            message = rewrite_update_contact(
                                &message,
                                &format!("sip:{user}@{}", self.advertised),
                            )?;
                        }
                        let refresh_key = transaction.map(|id| RefreshKey {
                            flow,
                            direction,
                            transaction: id.0,
                        });
                        if initial(&message) {
                            let user = &self.proofs.get(&flow).ok_or("missing flow")?.sip_user;
                            message = rewrite_contact(
                                &message,
                                &format!("sip:{user}@{}", self.advertised),
                            )?;
                        }
                        if matches!(message.start_line(), StartLine::Request { method, .. } if method == "INVITE")
                            && message
                                .transaction_fields()
                                .is_ok_and(|f| f.to_tag.is_some())
                        {
                            let refresh_key =
                                refresh_key.as_ref().ok_or("missing refresh transaction")?;
                            let record = self
                                .refreshes
                                .get(refresh_key)
                                .ok_or("missing refresh transaction")?;
                            if record.ingress != Direction::PbxToWs {
                                return Err("invalid refresh direction");
                            }
                            if message.header_values("contact").next().is_some() {
                                let user = &self.proofs.get(&flow).ok_or("missing flow")?.sip_user;
                                let alias = format!("sip:{user}@{}", self.advertised);
                                message = rewrite_contact(&message, &alias)?;
                                self.refreshes
                                    .get_mut(refresh_key)
                                    .ok_or("missing refresh transaction")?
                                    .alias = Some(alias);
                            }
                        }
                        if matches!(message.start_line(), StartLine::Response { .. })
                            && message
                                .transaction_fields()
                                .is_ok_and(|f| f.cseq_method == "INVITE")
                        {
                            let refresh = refresh_key
                                .as_ref()
                                .and_then(|key| self.refreshes.get(key))
                                .filter(|record| record.ingress == Direction::WsToPbx);
                            let original = if let Some(record) = refresh {
                                &record.original
                            } else {
                                &key(flow, Direction::WsToPbx, &message)
                                    .and_then(|key| self.originals.get(&key))
                                    .ok_or("missing original invite")?
                                    .message
                            };
                            message = call_wire::response_ws(
                                &message,
                                original,
                                &self.advertised.to_string(),
                            )
                            .map_err(|_| "invalid response")?;
                            if refresh.is_none() && tagged_early_contact(&message) {
                                self.remember_provisional_aliases(
                                    flow, direction, &message, now_ms,
                                )?;
                            }
                        }
                        if message.header_values("record-route").next().is_some() {
                            let secure = self.proofs.get(&flow).ok_or("missing flow")?.flow.secure;
                            message = call_wire::map_record_route(
                                &message,
                                &self.core(),
                                &self.face(secure)?,
                            )
                            .map_err(|_| "invalid record route")?;
                        }
                        if message
                            .transaction_fields()
                            .is_ok_and(|f| f.cseq_method == "INVITE")
                            && matches!(
                                message.start_line(),
                                StartLine::Response {
                                    status: 200..=299,
                                    ..
                                }
                            )
                        {
                            self.remember_alias(flow, direction, &message, now_ms)?;
                            if refresh_key
                                .as_ref()
                                .is_none_or(|key| !self.refreshes.contains_key(key))
                            {
                                self.remember_initial_caller_alias(
                                    flow, direction, &message, now_ms,
                                )?;
                            }
                            if let Some(key) = &refresh_key {
                                self.activate_refresh_alias(key, &message, now_ms)?;
                            }
                        }
                        let (core, face) = if self.topology.is_some() {
                            let secure = self.proofs.get(&flow).ok_or("missing flow")?.flow.secure;
                            (self.core(), self.face(secure)?)
                        } else {
                            (String::new(), String::new())
                        };
                        if let Some(topology) = &mut self.topology {
                            let dest =
                                endpoint(&self.proofs.get(&flow).ok_or("missing flow")?.flow);
                            message = topology.outbound(
                                super::topology::Egress {
                                    flow,
                                    direction,
                                    transaction,
                                    peer: dest,
                                    sent_by: &self.advertised.to_string(),
                                    core: &core,
                                    face: &face,
                                    now: now_ms,
                                },
                                &message,
                            )?;
                        }
                        ctx.flows
                            .send(flow, message.serialize())
                            .map_err(|_| "websocket send failed")?;
                    }
                    calls::Event::SendPbx {
                        flow,
                        direction,
                        transaction,
                        peer,
                        bytes,
                    } => {
                        if peer != self.pbx {
                            return Err("invalid PBX destination");
                        }
                        let mut message = parse(&bytes)?;
                        retire_dialog_aliases(&mut self.dialog_aliases, flow, direction, &message);
                        if matches!(message.start_line(), StartLine::Response { .. })
                            && message
                                .transaction_fields()
                                .is_ok_and(|fields| fields.cseq_method == "UPDATE")
                            && message.headers().any(|(name, _)| {
                                name.eq_ignore_ascii_case("contact")
                                    || name.eq_ignore_ascii_case("m")
                            })
                        {
                            let user = &self.proofs.get(&flow).ok_or("missing flow")?.sip_user;
                            message = rewrite_update_contact(
                                &message,
                                &format!("sip:{user}@{}", self.advertised),
                            )?;
                        }
                        let refresh_key = transaction.map(|id| RefreshKey {
                            flow,
                            direction,
                            transaction: id.0,
                        });
                        if initial(&message) {
                            let user = &self.proofs.get(&flow).ok_or("missing flow")?.sip_user;
                            message = rewrite_contact(
                                &message,
                                &format!("sip:{user}@{}", self.advertised),
                            )?;
                        }
                        if matches!(message.start_line(), StartLine::Request { method, .. } if method == "INVITE")
                            && message
                                .transaction_fields()
                                .is_ok_and(|f| f.to_tag.is_some())
                        {
                            let refresh_key =
                                refresh_key.as_ref().ok_or("missing refresh transaction")?;
                            let record = self
                                .refreshes
                                .get(refresh_key)
                                .ok_or("missing refresh transaction")?;
                            if record.ingress != Direction::WsToPbx {
                                return Err("invalid refresh direction");
                            }
                            if message.header_values("contact").next().is_some() {
                                let user = &self.proofs.get(&flow).ok_or("missing flow")?.sip_user;
                                let alias = format!("sip:{user}@{}", self.advertised);
                                message = rewrite_contact(&message, &alias)?;
                                self.refreshes
                                    .get_mut(refresh_key)
                                    .ok_or("missing refresh transaction")?
                                    .alias = Some(alias);
                            }
                        }
                        if matches!(message.start_line(), StartLine::Response { .. })
                            && message
                                .transaction_fields()
                                .is_ok_and(|f| f.cseq_method == "INVITE")
                        {
                            let refresh_original = refresh_key
                                .as_ref()
                                .and_then(|key| self.refreshes.get(key))
                                .filter(|record| record.ingress == Direction::PbxToWs)
                                .map(|record| record.original.clone());
                            let response_tx = message
                                .transaction_fields()
                                .map_err(|_| "invalid PBX response")?;
                            let matches: Vec<_> = self
                                .originals
                                .iter()
                                .filter(|(key, _)| {
                                    key.direction == Direction::PbxToWs
                                        && key.call_id == response_tx.call_id
                                        && key.cseq == response_tx.cseq_number
                                        && Some(key.from_tag.as_str()) == response_tx.from_tag
                                })
                                .collect();
                            if refresh_original.is_some() || matches.len() == 1 {
                                let original = if let Some(original) = &refresh_original {
                                    original.clone()
                                } else {
                                    matches[0].1.message.clone()
                                };
                                if message.header_values("record-route").next().is_some() {
                                    let secure =
                                        self.proofs.get(&flow).ok_or("missing flow")?.flow.secure;
                                    message = call_wire::map_record_route(
                                        &message,
                                        &self.face(secure)?,
                                        &self.core(),
                                    )
                                    .map_err(|_| "invalid record route")?;
                                }
                                message = call_wire::response_pbx(
                                    &message,
                                    &original,
                                    &self.advertised.to_string(),
                                )
                                .map_err(|_| "invalid PBX response")?;
                                if refresh_original.is_none() && tagged_early_contact(&message) {
                                    self.remember_provisional_aliases(
                                        flow, direction, &message, now_ms,
                                    )?;
                                }
                                if matches!(
                                    message.start_line(),
                                    StartLine::Response {
                                        status: 200..=299,
                                        ..
                                    }
                                ) {
                                    self.remember_alias(flow, direction, &message, now_ms)?;
                                    if refresh_key
                                        .as_ref()
                                        .is_none_or(|key| !self.refreshes.contains_key(key))
                                    {
                                        self.remember_initial_caller_alias(
                                            flow, direction, &message, now_ms,
                                        )?;
                                    }
                                    if let Some(key) = &refresh_key {
                                        self.activate_refresh_alias(key, &message, now_ms)?;
                                    }
                                }
                            } else {
                                return Err("ambiguous PBX response");
                            }
                        }
                        let (core, face) = if self.topology.is_some() {
                            let secure = self.proofs.get(&flow).ok_or("missing flow")?.flow.secure;
                            (self.core(), self.face(secure)?)
                        } else {
                            (String::new(), String::new())
                        };
                        if let Some(topology) = &mut self.topology {
                            message = topology.outbound(
                                super::topology::Egress {
                                    flow,
                                    direction,
                                    transaction,
                                    peer: Endpoint::Udp(self.pbx),
                                    sent_by: &self.advertised.to_string(),
                                    core: &core,
                                    face: &face,
                                    now: now_ms,
                                },
                                &message,
                            )?;
                        }
                        ctx.upstream
                            .send_proxy(&message)
                            .map_err(|_| "PBX send failed")?;
                    }
                    calls::Event::Authorize {
                        flow,
                        direction,
                        transaction,
                        revision,
                        deadline_ms,
                        message,
                    } => {
                        if self.pending.len() >= MAX_ROUTES
                            || self.policy_records.len() >= MAX_ORIGINALS
                        {
                            let denial = self
                                .owner
                                .complete_route(
                                    calls::RouteCompletion {
                                        times: times(now_ms, wall),
                                        flow,
                                        direction,
                                        transaction,
                                        revision,
                                        decision: RouteDecision::Reply {
                                            status: 503,
                                            reason: "Service Unavailable".into(),
                                        },
                                    },
                                    &mut calls::Bindings {
                                        devices: ctx.devices,
                                        registrar: ctx.registrar,
                                    },
                                )
                                .map_err(|_| "call policy capacity")?;
                            return self.apply(ctx, denial, start, now_ms, wall);
                        }
                        let id = self.next;
                        self.next = id.checked_add(1).ok_or("call policy exhausted")?;
                        let uri = match message.start_line() {
                            StartLine::Request { uri, .. } => uri.clone(),
                            _ => return Err("invalid route"),
                        };
                        let deadline = start
                            .checked_add(Duration::from_millis(deadline_ms))
                            .ok_or("invalid policy deadline")?;
                        let generation = self
                            .policy
                            .generation()
                            .map_err(|_| "call policy unavailable")?;
                        let pin_key = (flow, direction, transaction.0);
                        let flow_handle =
                            self.proofs.get(&flow).ok_or("missing flow")?.flow.clone();
                        if self.policy_records.contains_key(&pin_key) {
                            return Err("duplicate call policy transaction");
                        }
                        self.policy_records.insert(
                            pin_key,
                            PolicyRecord {
                                flow: flow_handle,
                                initialization: Arc::clone(&generation.init),
                                decision: None,
                            },
                        );
                        let submitted = match direction {
                            Direction::WsToPbx => self.policy.submit_with_generation(
                                id,
                                revision,
                                &message,
                                deadline,
                                Arc::clone(&generation),
                            ),
                            Direction::PbxToWs => {
                                let uri = match message.start_line() {
                                    StartLine::Request { uri, .. } => {
                                        SipUri::parse(uri).map_err(|_| "invalid PBX destination")?
                                    }
                                    _ => return Err("invalid PBX destination"),
                                };
                                let user = uri.user.ok_or("invalid PBX destination")?;
                                self.policy.submit_inbound_with_generation(
                                    id,
                                    revision,
                                    &message,
                                    self.pbx,
                                    true,
                                    Some(user),
                                    deadline,
                                    generation,
                                )
                            }
                        };
                        if submitted.is_err() {
                            let denial = self
                                .owner
                                .complete_route(
                                    calls::RouteCompletion {
                                        times: times(now_ms, wall),
                                        flow,
                                        direction,
                                        transaction,
                                        revision,
                                        decision: RouteDecision::Reply {
                                            status: 503,
                                            reason: "Service Unavailable".into(),
                                        },
                                    },
                                    &mut calls::Bindings {
                                        devices: ctx.devices,
                                        registrar: ctx.registrar,
                                    },
                                )
                                .map_err(|_| "call policy denied")?;
                            if let Some(record) = self.policy_records.get_mut(&pin_key) {
                                record.decision = Some(RouteDecision::Reply {
                                    status: 503,
                                    reason: "Service Unavailable".into(),
                                });
                            }
                            self.apply(ctx, denial, start, now_ms, wall)?;
                        } else {
                            let pbx_scope = if direction == Direction::PbxToWs {
                                let proof = self.proofs.get(&flow).ok_or("missing flow")?;
                                Some((proof.sip_user.clone(), proof.event.tenant.clone()))
                            } else {
                                None
                            };
                            self.pending.insert(
                                id,
                                Pending {
                                    flow,
                                    direction,
                                    transaction,
                                    revision,
                                    uri,
                                    pbx_scope,
                                    deadline_ms,
                                },
                            );
                        }
                    }
                    calls::Event::Challenge {
                        flow,
                        direction,
                        message,
                    } => {
                        let result = self
                            .owner
                            .retry_challenge(
                                times(now_ms, wall),
                                flow,
                                direction,
                                &message,
                                ctx.upstream.credentials(),
                                &mut calls::Bindings {
                                    devices: ctx.devices,
                                    registrar: ctx.registrar,
                                },
                            )
                            .map_err(|_| "challenge denied")?;
                        self.apply(ctx, result, start, now_ms, wall)?;
                    }
                }
                Ok(())
            })();
            if first_error.is_none() {
                first_error = result.err();
            }
        }
        first_error.map_or(Ok(()), Err)
    }
    /// Drive policy completions and bounded native timers; the parent demultiplexes PBX packets.
    pub fn service(
        &mut self,
        ctx: &mut Context<'_>,
        start: Instant,
        now_ms: u64,
        wall: u64,
    ) -> Result<(), &'static str> {
        let mut first_error = None;
        self.originals.retain(|_, value| value.expires_ms > now_ms);
        self.dialog_aliases
            .retain(|_, value| value.expires_ms > now_ms);
        self.refreshes.retain(|_, value| value.expires_ms > now_ms);
        self.pending.retain(|_, value| value.deadline_ms > now_ms);
        for _ in 0..MAX_ROUTES {
            let Some(completion) = self.policy.try_recv() else {
                break;
            };
            let Some(pending) = self.pending.remove(&completion.id) else {
                continue;
            };
            if pending.revision != completion.revision || pending.deadline_ms <= now_ms {
                continue;
            }
            let decision = if completion.allow {
                RouteDecision::Relay { uri: pending.uri }
            } else {
                RouteDecision::Reply {
                    status: 403,
                    reason: "Forbidden".into(),
                }
            };
            if completion.allow {
                let result = match pending.direction {
                    Direction::WsToPbx => self
                        .current_proof(pending.flow, ctx, now_ms, wall)
                        .map(|_| ()),
                    Direction::PbxToWs => match pending.pbx_scope.as_ref() {
                        Some((user, tenant)) => self
                            .current_unique_pbx_proof(pending.flow, user, tenant, ctx, now_ms, wall)
                            .map(|_| ()),
                        None => Err("missing PBX target scope"),
                    },
                };
                if let Err(error) = result {
                    if first_error.is_none() {
                        first_error = Some(error);
                    }
                    continue;
                }
            }
            let committed_decision = decision.clone();
            match self.owner.complete_route(
                calls::RouteCompletion {
                    times: times(now_ms, wall),
                    flow: pending.flow,
                    direction: pending.direction,
                    transaction: pending.transaction,
                    revision: pending.revision,
                    decision,
                },
                &mut calls::Bindings {
                    devices: ctx.devices,
                    registrar: ctx.registrar,
                },
            ) {
                Ok(actions) => {
                    if !actions.is_empty()
                        && let Some(record) = self.policy_records.get_mut(&(
                            pending.flow,
                            pending.direction,
                            pending.transaction.0,
                        ))
                    {
                        record.decision = Some(committed_decision);
                    }
                    if let Err(error) = self.apply(ctx, actions, start, now_ms, wall)
                        && first_error.is_none()
                    {
                        first_error = Some(error);
                    }
                }
                Err(_) => {
                    if first_error.is_none() {
                        first_error = Some("call route stale");
                    }
                }
            }
        }
        match self.owner.tick(now_ms) {
            Ok(actions) => {
                if let Err(error) = self.apply(ctx, actions, start, now_ms, wall)
                    && first_error.is_none()
                {
                    first_error = Some(error);
                }
            }
            Err(_) => {
                if first_error.is_none() {
                    first_error = Some("call timer failed");
                }
            }
        }
        self.policy_records
            .retain(|(_, direction, transaction), record| {
                self.owner.transaction_or_dialog_live(
                    &record.flow,
                    *direction,
                    TransactionId(*transaction),
                    record.initialization.generation,
                    now_ms,
                )
            });
        if let Some(topology) = &mut self.topology {
            topology.reap(
                &self.owner,
                |id| self.proofs.get(&id).map(|proof| proof.flow.clone()),
                |(flow, direction, transaction)| {
                    self.policy_records
                        .contains_key(&(flow, direction, transaction.0))
                },
                now_ms,
            );
        }
        first_error.map_or(Ok(()), Err)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn invite(uri: &str, from: &str, to: &str, via: &str) -> Message {
        parse(format!("INVITE {uri} SIP/2.0\r\nVia: SIP/2.0/{via} peer.invalid;branch=z9hG4bK-one\r\nFrom: <sip:{from}@local.sip>;tag=from\r\nTo: <sip:{to}@local.sip>\r\nCall-ID: one\r\nCSeq: 1 INVITE\r\nContact: <sip:{from}@peer.invalid>\r\nContent-Length: 0\r\n\r\n").as_bytes()).unwrap()
    }

    #[test]
    fn inbound_selection_rechecks_live_replaced_and_distinct_device_bindings() {
        use ksip_registrar::{Changes, ContactMetadata, ContactUpdate, Limits, Registration};
        use std::sync::atomic::{AtomicBool, Ordering};
        let aor = "sip:alice.blue@local.sip";
        let mut registrar = Registrar::new(Limits::default(), &[aor]).unwrap();
        let mut devices = device::Store::new(4).unwrap();
        let flow = |id, port| calls::Flow {
            id: NonZeroU64::new(id).unwrap(),
            peer: format!("127.0.0.1:{port}").parse().unwrap(),
            secure: false,
            alive: Arc::new(AtomicBool::new(true)),
        };
        let old = flow(301, 4301);
        let replacement = flow(302, 4302);
        let other = flow(303, 4303);
        let rebound = flow(304, 4304);
        let register = |devices: &mut device::Store,
                        registrar: &mut Registrar,
                        flow: &calls::Flow,
                        contact: &str,
                        key: &str,
                        cseq: u32| {
            let metadata = BTreeMap::from([(
                contact.to_owned(),
                ContactMetadata {
                    flow_id: Some(flow.id),
                    ..Default::default()
                },
            )]);
            let (_, event) = registrar
                .register_with_metadata(
                    1,
                    aor,
                    Registration {
                        aor: aor.into(),
                        call_id: "synthetic".into(),
                        cseq,
                        updates: Changes::Contacts(vec![ContactUpdate {
                            uri: contact.into(),
                            expires: 60,
                            q: 1000,
                            flow: Some(flow.id.to_string()),
                        }]),
                    },
                    metadata,
                    |_| Ok::<_, ()>(()),
                )
                .unwrap();
            devices
                .confirm(
                    1,
                    device::Claim {
                        tenant: "blue",
                        aor,
                        device_key: key,
                        contact,
                        flow: flow.id,
                    },
                    event.unwrap().revision,
                    registrar,
                )
                .unwrap()
        };
        let first_event = register(
            &mut devices,
            &mut registrar,
            &old,
            "sip:alice@one.invalid;transport=ws",
            "one",
            1,
        );
        let replacement_event = register(
            &mut devices,
            &mut registrar,
            &replacement,
            "sip:alice@one.invalid;transport=ws",
            "one",
            2,
        );
        let proof = |flow: calls::Flow, event| Proof {
            flow,
            event,
            sip_user: "alice".into(),
            identity: Identity {
                subject: "synthetic".into(),
                user: "alice".into(),
                tenant: "blue".into(),
                expires_at: 9999,
            },
        };
        let mut proofs = BTreeMap::from([
            (old.id, proof(old.clone(), first_event)),
            (
                replacement.id,
                proof(replacement.clone(), replacement_event),
            ),
        ]);
        let select = |proofs: &BTreeMap<NonZeroU64, Proof>,
                      devices: &mut device::Store,
                      registrar: &mut Registrar| {
            select_proof(proofs, "alice", "blue", |candidate| {
                devices
                    .recheck_route(1, &candidate.event, registrar, |id| {
                        id == candidate.flow.id && candidate.flow.alive.load(Ordering::Acquire)
                    })
                    .is_ok()
            })
        };
        assert_eq!(
            select(&proofs, &mut devices, &mut registrar)
                .unwrap()
                .flow
                .id,
            replacement.id
        );
        assert!(old.alive.load(Ordering::Acquire));
        let other_event = register(
            &mut devices,
            &mut registrar,
            &other,
            "sip:alice@two.invalid;transport=ws",
            "two",
            3,
        );
        proofs.insert(other.id, proof(other.clone(), other_event));
        assert!(matches!(
            select(&proofs, &mut devices, &mut registrar),
            Err("ambiguous PBX target")
        ));
        assert!(matches!(
            select_expected_proof(&proofs, "alice", "blue", replacement.id, |candidate| {
                devices
                    .recheck_route(1, &candidate.event, &mut registrar, |id| {
                        id == candidate.flow.id && candidate.flow.alive.load(Ordering::Acquire)
                    })
                    .is_ok()
            }),
            Err("ambiguous PBX target")
        ));
        other.alive.store(false, Ordering::Release);
        assert_eq!(
            select(&proofs, &mut devices, &mut registrar)
                .unwrap()
                .flow
                .id,
            replacement.id
        );
        let rebound_event = register(
            &mut devices,
            &mut registrar,
            &rebound,
            "sip:alice@one.invalid;transport=ws",
            "one",
            4,
        );
        proofs.insert(rebound.id, proof(rebound.clone(), rebound_event));
        assert!(matches!(
            select_expected_proof(&proofs, "alice", "blue", replacement.id, |candidate| {
                devices
                    .recheck_route(1, &candidate.event, &mut registrar, |id| {
                        id == candidate.flow.id && candidate.flow.alive.load(Ordering::Acquire)
                    })
                    .is_ok()
            }),
            Err("PBX target changed")
        ));
        registrar.invalidate_flow(1, rebound.id).unwrap();
        assert!(matches!(
            select(&proofs, &mut devices, &mut registrar),
            Err("no eligible PBX target")
        ));
    }
    #[test]
    fn outgoing_dial_is_numeric_exact_domain_and_cannot_use_uri_parameters() {
        for uri in ["sip:123@local.sip", "sip:001@local.sip"] {
            assert!(user_uri(&invite(uri, "alice", "123", "WS"), "local.sip").is_some());
        }
        for uri in [
            "sip:alice@local.sip",
            "sip:123@evil.invalid",
            "sip:123@local.sip;transport=udp",
            "sip:123@local.sip:5060",
            "sip:123@local.sip?x=y",
        ] {
            assert!(user_uri(&invite(uri, "alice", "123", "WS"), "local.sip").is_none());
        }
    }
    #[test]
    fn live_mobile_accepts_only_its_configured_permanent_address() {
        let map = |uri: &str, to: &str, host: Option<&str>| {
            let source = invite(uri, "caller", to, "UDP");
            let bytes = String::from_utf8(source.serialize()).unwrap().replace(
                &format!("To: <sip:{to}@local.sip>"),
                &format!("To: <sip:{to}@ksip:5062>"),
            );
            canonicalize_pbx_target(
                &parse(bytes.as_bytes()).unwrap(),
                "m-alice",
                "m-alice.blue",
                "127.0.0.1:5062".parse().unwrap(),
                "local.sip",
                host,
            )
        };
        let uri = "sip:m-alice.blue@ksip:5062";
        let canonical = map(uri, "m-alice.blue", Some("ksip")).unwrap();
        assert!(
            matches!(canonical.start_line(), StartLine::Request { uri, .. } if uri == "sip:m-alice@local.sip")
        );
        assert_eq!(
            canonical.header_values("to").next(),
            Some("<sip:m-alice.blue@local.sip>")
        );
        for invalid in [
            "sip:m-alice.red@ksip:5062",
            "sip:m-alice.blue@ksip:5060",
            "sip:m-alice.blue@evil:5062",
            "sip:m-alice.blue@ksip:5062;lr",
        ] {
            assert!(map(invalid, "m-alice.blue", Some("ksip")).is_err());
        }
        assert!(map(uri, "m-alice.blue", None).is_err());
        assert!(map(uri, "m-alice", Some("ksip")).is_err());
        assert!(map(uri, "m-alice.red", Some("ksip")).is_err());
    }
    #[test]
    fn pbx_target_is_exact_configured_contact_and_alias() {
        let source = invite(
            "sip:m-alice@127.0.0.1:5060",
            "caller",
            "m-alice.blue",
            "UDP",
        );
        let result = canonicalize_pbx_target(
            &source,
            "m-alice",
            "m-alice.blue",
            "127.0.0.1:5060".parse().unwrap(),
            "local.sip",
            None,
        )
        .unwrap();
        assert!(
            matches!(result.start_line(), StartLine::Request { uri, .. } if uri == "sip:m-alice@local.sip")
        );
        assert!(
            canonicalize_pbx_target(
                &source,
                "alice",
                "alice.blue",
                "127.0.0.1:5060".parse().unwrap(),
                "local.sip",
                None
            )
            .is_err()
        );
        assert!(
            canonicalize_pbx_target(
                &source,
                "m-alice",
                "m-alice.blue",
                "127.0.0.1:5061".parse().unwrap(),
                "local.sip",
                None
            )
            .is_err()
        );
        let plain_to = invite("sip:m-alice@127.0.0.1:5060", "caller", "m-alice", "UDP");
        let transformed = canonicalize_pbx_target(
            &plain_to,
            "m-alice",
            "m-alice.blue",
            "127.0.0.1:5060".parse().unwrap(),
            "local.sip",
            None,
        )
        .unwrap();
        assert_eq!(to_user(&transformed), Some("m-alice.blue"));
        let foreign_to = invite("sip:m-alice@127.0.0.1:5060", "caller", "mallory", "UDP");
        assert!(
            canonicalize_pbx_target(
                &foreign_to,
                "m-alice",
                "m-alice.blue",
                "127.0.0.1:5060".parse().unwrap(),
                "local.sip",
                None
            )
            .is_err()
        );
        let id = NonZeroU64::new(1).unwrap();
        assert!(key(id, Direction::WsToPbx, &source) != key(id, Direction::PbxToWs, &source));
        assert!(
            key(id, Direction::WsToPbx, &source)
                != key(NonZeroU64::new(2).unwrap(), Direction::WsToPbx, &source)
        );
    }
    #[test]
    fn dialog_alias_key_keeps_flow_direction_and_both_tags() {
        let msg = parse(b"ACK sip:alice@127.0.0.1:5060 SIP/2.0\r\nVia: SIP/2.0/WS peer.invalid;branch=z9hG4bK-ack\r\nFrom: <sip:alice@local.sip>;tag=caller\r\nTo: <sip:123@local.sip>;tag=callee\r\nCall-ID: one\r\nCSeq: 1 ACK\r\nRoute: <sip:127.0.0.1:8080;transport=ws;lr>\r\nContent-Length: 0\r\n\r\n").unwrap();
        let id = NonZeroU64::new(9).unwrap();
        let expected = dialog_key(id, Direction::WsToPbx, &msg).unwrap();
        let updated = rewrite_target(&msg, "sip:target@pbx.invalid").unwrap();
        assert!(
            matches!(updated.start_line(), StartLine::Request { uri, .. } if uri == "sip:target@pbx.invalid")
        );
        assert!(dialog_key(id, Direction::WsToPbx, &updated) == Some(expected));
        assert!(
            dialog_key(NonZeroU64::new(10).unwrap(), Direction::WsToPbx, &updated)
                != dialog_key(id, Direction::WsToPbx, &msg)
        );
        assert!(updated.header_values("route").next().is_some());
    }
    #[test]
    fn native_forward_keeps_host_issued_initial_contact_in_both_directions() {
        let browser = invite("sip:123@local.sip", "alice", "123", "WS");
        let ws = call_wire::initial_ws(&browser, "alice", "blue", "127.0.0.1:5060").unwrap();
        let forwarded = ws
            .forward_request("127.0.0.1:5060", "z9hG4bK-host", None, None)
            .unwrap();
        assert_eq!(
            ws.header_values("contact").next(),
            forwarded.header_values("contact").next()
        );
        assert_eq!(
            forwarded.header_values("contact").next(),
            Some("<sip:alice@127.0.0.1:5060>")
        );
        let pbx = invite("sip:m-alice@local.sip", "caller", "m-alice.blue", "UDP");
        let inbound = call_wire::initial_pbx(&pbx, "m-alice", "blue", "127.0.0.1:5060").unwrap();
        let forwarded = inbound
            .forward_request("127.0.0.1:5060", "z9hG4bK-host2", None, None)
            .unwrap();
        assert_eq!(
            inbound.header_values("contact").next(),
            forwarded.header_values("contact").next()
        );
        assert_eq!(
            forwarded.header_values("contact").next(),
            Some("<sip:m-alice@127.0.0.1:5060>")
        );
    }

    #[test]
    fn early_alias_requires_tag_and_single_contact() {
        let base = "SIP/2.0 180 Ringing\r\nVia: SIP/2.0/UDP peer.invalid;branch=z9hG4bK-a\r\nFrom: <sip:a@local.sip>;tag=from\r\nTo: <sip:b@local.sip>;tag=to\r\nCall-ID: one\r\nCSeq: 1 INVITE\r\nContact: <sip:b@peer.invalid>\r\nContent-Length: 0\r\n\r\n";
        assert!(tagged_early_contact(&parse(base.as_bytes()).unwrap()));
        for invalid in [
            base.replace(";tag=to", ""),
            base.replace("180 Ringing", "100 Trying"),
            base.replace("Contact: <sip:b@peer.invalid>\r\n", ""),
            base.replace(
                "Content-Length:",
                "Contact: <sip:c@peer.invalid>\r\nContent-Length:",
            ),
        ] {
            assert!(!tagged_early_contact(&parse(invalid.as_bytes()).unwrap()));
        }
    }
    #[test]
    fn native_initial_contacts_remain_private_and_outbound_invites_use_aliases() {
        for (original, native) in [
            {
                let original = invite("sip:123@local.sip", "alice", "123", "WS");
                let transformed =
                    call_wire::initial_ws(&original, "alice", "blue", "127.0.0.1:5060").unwrap();
                (original, transformed)
            },
            {
                let original = invite("sip:m-alice@local.sip", "caller", "m-alice.blue", "UDP");
                let transformed =
                    call_wire::initial_pbx(&original, "m-alice", "blue", "127.0.0.1:5060").unwrap();
                (original, transformed)
            },
        ] {
            let private = contact_uri(&original).unwrap();
            let native = rewrite_contact(&native, &private).unwrap();
            assert_eq!(contact_uri(&native).as_deref(), Some(private.as_str()));
            let forwarded = native
                .forward_request("127.0.0.1:5060", "z9hG4bK-host", None, None)
                .unwrap();
            let wire = rewrite_contact(&forwarded, "sip:alice@127.0.0.1:5060").unwrap();
            assert_eq!(
                contact_uri(&wire).as_deref(),
                Some("sip:alice@127.0.0.1:5060")
            );
            assert!(
                !wire
                    .serialize()
                    .windows(private.len())
                    .any(|part| part == private.as_bytes())
            );
        }
    }
    #[test]
    fn refresh_contact_is_host_fixed_and_preserves_sdp_and_transaction() {
        let raw = b"INVITE sip:alice@127.0.0.1:5060 SIP/2.0\r\nVia: SIP/2.0/UDP peer.invalid;branch=z9hG4bK-refresh\r\nFrom: <sip:bob@local.sip>;tag=callee\r\nTo: <sip:alice@local.sip>;tag=caller\r\nCall-ID: one\r\nCSeq: 2 INVITE\r\nContact: <sip:alice@10.0.0.5:5060>\r\nContent-Length: 3\r\n\r\nsdp";
        let original = parse(raw).unwrap();
        let mapped = rewrite_contact(&original, "sip:alice@127.0.0.1:5060").unwrap();
        assert_eq!(
            mapped.header_values("contact").next(),
            Some("<sip:alice@127.0.0.1:5060>")
        );
        assert_eq!(mapped.transaction_fields().unwrap().cseq_number, 2);
        assert_eq!(mapped.body(), b"sdp");
        assert!(
            !mapped
                .serialize()
                .windows(b"10.0.0.5".len())
                .any(|w| w == b"10.0.0.5")
        );
    }
    #[test]
    fn only_confirmed_bye_retires_both_aliases_on_the_matching_leg() {
        let flow = NonZeroU64::new(7).unwrap();
        let direction = Direction::PbxToWs;
        let response = |status, method: &str| {
            parse(format!("SIP/2.0 {status} Test\r\nVia: SIP/2.0/UDP peer.invalid;branch=z9hG4bK-r\r\nFrom: <sip:bob@local.sip>;tag=callee\r\nTo: <sip:alice@local.sip>;tag=caller\r\nCall-ID: one\r\nCSeq: 2 {method}\r\nContent-Length: 0\r\n\r\n").as_bytes()).unwrap()
        };
        let final_bye = response(200, "BYE");
        let forward = dialog_key(flow, direction, &final_bye).unwrap();
        let mut reverse = forward.clone();
        std::mem::swap(&mut reverse.from_tag, &mut reverse.to_tag);
        let mut other = forward.clone();
        other.from_tag = "another".into();
        let mut aliases = BTreeMap::new();
        for key in [forward, reverse, other.clone()] {
            aliases.insert(
                key,
                DialogAlias {
                    uri: "sip:test@proxy.invalid".into(),
                    expires_ms: 1000,
                },
            );
        }
        for response in [
            response(180, "BYE"),
            response(481, "BYE"),
            response(200, "INVITE"),
        ] {
            retire_dialog_aliases(&mut aliases, flow, direction, &response);
        }
        retire_dialog_aliases(&mut aliases, flow, Direction::WsToPbx, &final_bye);
        retire_dialog_aliases(
            &mut aliases,
            NonZeroU64::new(8).unwrap(),
            direction,
            &final_bye,
        );
        assert_eq!(aliases.len(), 3);
        for _ in 0..2 {
            retire_dialog_aliases(&mut aliases, flow, direction, &final_bye);
            assert_eq!(aliases.len(), 1);
            assert!(aliases.contains_key(&other));
        }
    }

    #[test]
    fn refresh_alias_changes_only_after_success_and_for_the_opposite_endpoint() {
        let flow = NonZeroU64::new(7).unwrap();
        let key = RefreshKey {
            flow,
            direction: Direction::WsToPbx,
            transaction: 42,
        };
        let response = |status| {
            parse(format!("SIP/2.0 {status} Test\r\nVia: SIP/2.0/UDP peer.invalid;branch=z9hG4bK-r\r\nFrom: <sip:bob@local.sip>;tag=callee\r\nTo: <sip:alice@local.sip>;tag=caller\r\nCall-ID: one\r\nCSeq: 2 INVITE\r\nContent-Length: 0\r\n\r\n").as_bytes()).unwrap()
        };
        let opposite = DialogKey {
            flow,
            direction: Direction::WsToPbx,
            call_id: "one".into(),
            from_tag: "caller".into(),
            to_tag: "callee".into(),
        };
        let mut aliases = BTreeMap::new();
        aliases.insert(
            opposite.clone(),
            DialogAlias {
                uri: "sip:old@proxy.invalid".into(),
                expires_ms: 1000,
            },
        );
        for status in [180, 488] {
            commit_refresh_alias(
                &mut aliases,
                &key,
                Some("sip:new@proxy.invalid"),
                &response(status),
                1,
            )
            .unwrap();
            assert_eq!(aliases[&opposite].uri, "sip:old@proxy.invalid");
        }
        commit_refresh_alias(
            &mut aliases,
            &key,
            Some("sip:new@proxy.invalid"),
            &response(200),
            2,
        )
        .unwrap();
        assert_eq!(aliases[&opposite].uri, "sip:new@proxy.invalid");
        assert_eq!(aliases.len(), 1);
    }
}
