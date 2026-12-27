//! Serialized host coordination for a restricted upstream-confirmed WS REGISTER.
use crate::{
    access::{
        client, device,
        registration::{self, Owner, PushBinding, Start},
        secrets,
    },
    generation::Generation,
    introspection,
};
use ksip_observe::ObserveUdp;
use ksip_registrar::Registrar;
use ksip_sip::{Message, ParseLimits, StartLine};
use ring::rand::{SecureRandom, SystemRandom};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, VecDeque},
    net::{IpAddr, SocketAddr, UdpSocket},
    num::NonZeroU64,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

const LIMIT: usize = 4096;
const PROXY_QUEUE: usize = 128;
const PROXY_BATCH: usize = 32;

/// Host-authorized mapping. Passwords must be loaded from a protected source.
pub struct Account {
    pub sip_user: String,
    pub identity_user: String,
    pub tenant: String,
}
/// Fixed target and fixed identity mappings; never derived from a SIP destination.
pub struct Settings {
    pub domain: String,
    pub parking_host: Option<String>,
    pub advertised: SocketAddr,
    pub upstream: SocketAddr,
    pub upstream_realm: String,
    pub accounts: Vec<Account>,
    pub capacity: usize,
    pub registration_timeout_ms: u64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Invalid,
    Busy,
    Stale,
    Unavailable,
    Denied,
}

/// Fixed, non-sensitive failure categories for the native registration owner.
#[derive(Clone, Copy)]
#[repr(usize)]
enum Diagnostic {
    Stage,
    InitialSend,
    RetryCredentials,
    RetryChallenge,
    RetryAck,
    RetryReservation,
    RetryDuplicate,
    RetryPublish,
    RetrySend,
    ConfirmCredentials,
    CommitInvalid,
    CommitBusy,
    CommitStale,
    CommitDenied,
    CommitUpstream,
    CommitFailed,
    Upstream3xx,
    Upstream4xx,
    Upstream5xx,
    Upstream6xx,
    RejectCorrelation,
    RetransmitInvalid,
    RetransmitTarget,
    RetransmitSend,
    UntrustedSource,
    OversizedUpstream,
    MalformedUpstream,
    UnmatchedFinal,
}
const DIAGNOSTIC_NAMES: [&str; 28] = [
    "REGISTER upstream stage failed",
    "REGISTER initial send failed",
    "REGISTER retry credentials unavailable",
    "REGISTER challenge retry rejected",
    "REGISTER unexpected retry ACK",
    "REGISTER retry reservation failed",
    "REGISTER retry duplicate rejected",
    "REGISTER retry publish failed",
    "REGISTER retry send failed",
    "REGISTER commit credentials unavailable",
    "REGISTER commit invalid response",
    "REGISTER commit busy",
    "REGISTER commit stale",
    "REGISTER commit denied",
    "REGISTER commit upstream failure",
    "REGISTER commit failed",
    "REGISTER upstream 3xx final",
    "REGISTER upstream 4xx final",
    "REGISTER upstream 5xx final",
    "REGISTER upstream 6xx final",
    "REGISTER final correlation rejected",
    "REGISTER retransmit authorization expired",
    "REGISTER retransmit target rejected",
    "REGISTER retransmit send failed",
    "REGISTER untrusted UDP source ignored",
    "REGISTER oversized upstream packet ignored",
    "REGISTER malformed upstream packet ignored",
    "REGISTER unmatched upstream final ignored",
];

/// All events are consumed on the same native owner loop.
#[allow(clippy::large_enum_variant)] // Bounded batch; avoid a post-commit allocation.
pub enum Event {
    /// The pinned guest policy must approve before the request is sent.
    Authorize {
        id: u64,
        revision: u64,
        deadline_ms: u64,
        request: Message,
        /// Ingress-time policy lease; production hosts must reject None.
        generation: Option<Arc<Generation>>,
    },
    Response {
        flow: NonZeroU64,
        bytes: Vec<u8>,
    },
    Committed {
        id: u64,
        revision: u64,
        flow: NonZeroU64,
        sip_user: String,
        identity: introspection::Identity,
        tenant: String,
        registration: Option<ksip_registrar::CommittedRegistration>,
        device: Option<device::DeviceEvent>,
        publication: Option<registration::Publication>,
    },
    Disconnected {
        registrations: Vec<ksip_registrar::CommittedRegistration>,
        devices: Vec<device::DeviceEvent>,
    },
}
pub enum Begin {
    Pending(u64),
    Duplicate,
    Cached(Vec<u8>),
}
pub struct Ingress {
    pub flow: NonZeroU64,
    pub peer: SocketAddr,
    pub secure: bool,
    pub alive: Arc<AtomicBool>,
    pub message: Message,
    /// Hash of the original parsed request, computed by trusted host code before redaction.
    pub original_digest: [u8; 32],
    pub push: Option<PushBinding>,
    /// Host-parsed tokenless mobile instance, distinct from browser flows.
    pub mobile_device: Option<String>,
}
#[derive(Clone)]
struct PolicyRecord {
    _generation: Arc<ksip_runtime::Initialization>,
    _allowed: Option<bool>,
}
struct Cached {
    _policy: Option<PolicyRecord>,
    digest: [u8; 32],
    response: Vec<u8>,
    valid_until_ms: u64,
    expired_response: Vec<u8>,
    expires_ms: u64,
}
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct TxKey {
    flow: NonZeroU64,
    branch: String,
    sent_by: String,
    cseq: u32,
    call_id: String,
}
struct Pending {
    flow: NonZeroU64,
    alive: Arc<AtomicBool>,
    original: Message,
    digest: [u8; 32],
    key: TxKey,
    account: usize,
    revision: u64,
    deadline_ms: u64,
    authorized: Option<Message>,
    generation: Option<Arc<Generation>>,
    policy: Option<PolicyRecord>,
    identity: Option<introspection::Identity>,
    mobile_device: Option<String>,
}
pub struct Coordinator {
    settings: Settings,
    socket: UdpSocket,
    adapter: introspection::Adapter,
    credentials: secrets::Snapshot,
    owner: Owner,
    transactions: client::ClientTransactions,
    tx_owner: BTreeMap<client::Id, u64>,
    tx_policies: BTreeMap<client::Id, PolicyRecord>,
    completed: BTreeMap<TxKey, Cached>,
    proxy_inbound: VecDeque<Message>,
    proxy_dropped: u64,
    diagnostics: [u64; DIAGNOSTIC_NAMES.len()],
    pending: BTreeMap<u64, Pending>,
    last_ms: u64,
    last_wall: u64,
}
fn private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => v.is_private() || v.is_loopback(),
        IpAddr::V6(v) => v.is_loopback() || v.is_unique_local(),
    }
}

/// Stable replay fingerprint for the original request; never log it or accept it from a peer.
pub fn request_digest(message: &Message) -> [u8; 32] {
    Sha256::digest(message.serialize()).into()
}
fn atom(value: &str, max: usize) -> bool {
    !value.is_empty()
        && value.len() <= max
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}

fn proxy_message(message: &Message) -> bool {
    let Ok(fields) = message.transaction_fields() else {
        return false;
    };
    !fields.cseq_method.eq_ignore_ascii_case("REGISTER")
        && fields.via.transport.eq_ignore_ascii_case("UDP")
        && message.via_chain().is_ok()
        && message.max_forwards().is_ok()
        && message.serialize().len() <= 16_384
}

fn success_cache_ms(response: &Message) -> Option<u64> {
    let mut contacts = response.header_values("contact");
    let contact = contacts.next()?;
    if contacts.next().is_some() {
        return None;
    }
    let (_, parameters) = contact.split_once('>')?;
    let mut expiry = None;
    for item in parameters.split(';').filter(|v| !v.is_empty()) {
        let (name, value) = item.trim().split_once('=')?;
        if name.eq_ignore_ascii_case("expires") {
            if expiry.is_some() {
                return None;
            }
            expiry = Some(value.parse::<u64>().ok()?);
        }
    }
    match expiry? {
        0 => Some(32_000),
        seconds => Some(seconds.saturating_mul(1_000).min(32_000)),
    }
}
impl Coordinator {
    /// The socket must already be bound to the configured private listener.
    pub fn new(
        settings: Settings,
        socket: UdpSocket,
        adapter: introspection::Adapter,
        credentials: secrets::Snapshot,
    ) -> Result<Self, Error> {
        let local = socket.local_addr().map_err(|_| Error::Invalid)?;
        if !private(settings.upstream.ip())
            || settings.upstream.port() == 0
            || !private(settings.advertised.ip())
            || settings.advertised.port() == 0
            || local.port() != settings.advertised.port()
            || (!local.ip().is_unspecified() && local.ip() != settings.advertised.ip())
            || settings.advertised == settings.upstream
            || !atom(&settings.domain, 253)
            || !atom(&settings.upstream_realm, 128)
            || settings.accounts.is_empty()
            || settings.accounts.len() > LIMIT
            || settings.capacity == 0
            || settings.capacity > LIMIT / 2
            || !(1_000..=120_000).contains(&settings.registration_timeout_ms)
        {
            return Err(Error::Invalid);
        }
        for (i, account) in settings.accounts.iter().enumerate() {
            if !atom(&account.sip_user, 128)
                || !atom(&account.identity_user, 128)
                || (account.sip_user != account.identity_user
                    && account.sip_user != format!("m-{}", account.identity_user)
                    && account.sip_user != format!("d-{}", account.identity_user))
                || !atom(&account.tenant, 128)
                || settings.accounts[..i]
                    .iter()
                    .any(|a| a.sip_user == account.sip_user)
            {
                return Err(Error::Invalid);
            }
        }
        socket
            .set_nonblocking(true)
            .map_err(|_| Error::Unavailable)?;
        let capacity = settings.capacity;
        Ok(Self {
            settings,
            socket,
            adapter,
            credentials,
            owner: Owner::new(capacity).map_err(|_| Error::Invalid)?,
            transactions: client::ClientTransactions::new(capacity * 2)
                .map_err(|_| Error::Invalid)?,
            tx_owner: BTreeMap::new(),
            tx_policies: BTreeMap::new(),
            completed: BTreeMap::new(),
            proxy_inbound: VecDeque::new(),
            proxy_dropped: 0,
            diagnostics: [0; DIAGNOSTIC_NAMES.len()],
            pending: BTreeMap::new(),
            last_ms: 0,
            last_wall: 0,
        })
    }
    fn advance_clock(&mut self, now_ms: u64) -> Result<(), Error> {
        if now_ms < self.last_ms {
            return Err(Error::Stale);
        }
        self.last_ms = now_ms;
        Ok(())
    }
    fn advance_wall(&mut self, wall: u64) -> Result<(), Error> {
        if wall < self.last_wall {
            return Err(Error::Stale);
        }
        self.last_wall = wall;
        Ok(())
    }

    /// Drain at most one bounded batch of verified-source non-REGISTER messages.
    /// The caller must still perform native transaction and dialog authorization.
    pub fn drain_proxy(&mut self) -> Vec<Message> {
        let count = self.proxy_inbound.len().min(PROXY_BATCH);
        self.proxy_inbound.drain(..count).collect()
    }

    pub fn proxy_dropped(&self) -> u64 {
        self.proxy_dropped
    }
    /// Audit IDs only. Snapshots do not require retaining executable runtimes.
    pub fn live_generations(&self) -> Vec<u64> {
        let mut ids = Vec::new();
        for pending in self.pending.values() {
            if let Some(generation) = &pending.generation {
                ids.push(generation.id);
            }
            if let Some(policy) = &pending.policy {
                ids.push(policy._generation.generation);
            }
        }
        for cached in self.completed.values() {
            if let Some(policy) = &cached._policy {
                ids.push(policy._generation.generation);
            }
        }
        ids.extend(
            self.tx_policies
                .values()
                .map(|policy| policy._generation.generation),
        );
        ids.sort_unstable();
        ids.dedup();
        ids
    }
    /// Bounded, non-identifying audit of retained committed policy decisions.
    pub fn retained_policy_decisions(&self) -> Vec<(u64, Option<bool>)> {
        let mut decisions: Vec<_> = self
            .pending
            .values()
            .filter_map(|pending| pending.policy.as_ref())
            .chain(
                self.completed
                    .values()
                    .filter_map(|cached| cached._policy.as_ref()),
            )
            .chain(self.tx_policies.values())
            .map(|policy| (policy._generation.generation, policy._allowed))
            .collect();
        decisions.sort_unstable();
        decisions.dedup();
        decisions
    }
    fn note(&mut self, diagnostic: Diagnostic) {
        let count = &mut self.diagnostics[diagnostic as usize];
        *count = count.saturating_add(1);
    }
    /// Drain only fixed reason categories; no SIP fields or credential data.
    pub fn drain_diagnostics(&mut self) -> Vec<(&'static str, u64)> {
        let counts = std::mem::take(&mut self.diagnostics);
        DIAGNOSTIC_NAMES
            .into_iter()
            .zip(counts)
            .filter(|(_, count)| *count != 0)
            .collect()
    }

    /// Host-only credential snapshot; authorization must be repeated at each use.
    pub fn credentials(&self) -> &secrets::Snapshot {
        &self.credentials
    }

    /// Revalidate and atomically replace the host credential snapshot.
    pub fn replace_credentials(
        &mut self,
        snapshot: secrets::Snapshot,
        wall_seconds: u64,
    ) -> Result<(), secrets::Error> {
        if wall_seconds < self.last_wall {
            return Err(secrets::Error::Stale);
        }
        self.credentials.replace(snapshot, wall_seconds)?;
        self.last_wall = wall_seconds;
        Ok(())
    }

    /// Send only validated non-REGISTER SIP messages to the fixed PBX.
    /// Success is a send attempt, not a delivery guarantee.
    pub fn send_proxy(&self, message: &Message) -> Result<(), Error> {
        if !proxy_message(message) {
            return Err(Error::Invalid);
        }
        let bytes = message.serialize();
        if bytes.len() > 16_384 {
            return Err(Error::Invalid);
        }
        if self.socket.sip_send_to(&bytes, self.settings.upstream).ok() != Some(bytes.len()) {
            return Err(Error::Unavailable);
        }
        Ok(())
    }

    /// Coordinator-only compatibility entry point without a guest policy lease.
    /// The access server uses `begin_pinned` and rejects an unpinned policy event.
    /// Exact same-flow retransmissions never submit another introspection.
    pub fn begin(&mut self, input: Ingress, now_ms: u64) -> Result<Begin, Error> {
        self.begin_inner(input, now_ms, None)
    }
    /// Pin the policy at ingress, before asynchronous identity introspection.
    pub fn begin_pinned(
        &mut self,
        input: Ingress,
        now_ms: u64,
        generation: Arc<Generation>,
    ) -> Result<Begin, Error> {
        if generation.legacy_runtime().is_none() || generation.id != generation.init.generation {
            return Err(Error::Invalid);
        }
        self.begin_inner(input, now_ms, Some(generation))
    }
    fn begin_inner(
        &mut self,
        input: Ingress,
        now_ms: u64,
        generation: Option<Arc<Generation>>,
    ) -> Result<Begin, Error> {
        let Ingress {
            flow,
            peer,
            secure,
            alive,
            message,
            original_digest,
            push,
            mobile_device,
        } = input;
        self.advance_clock(now_ms)?;
        if !alive.load(Ordering::Acquire) {
            return Err(Error::Busy);
        }
        let digest = original_digest;
        let tx = message.transaction_fields().map_err(|_| Error::Invalid)?;
        let key = TxKey {
            flow,
            branch: tx.via.branch.to_owned(),
            sent_by: tx.via.sent_by.to_ascii_lowercase(),
            cseq: tx.cseq_number,
            call_id: tx.call_id.to_owned(),
        };
        self.completed.retain(|_, value| value.expires_ms > now_ms);
        if let Some(cached) = self.completed.get(&key) {
            return if cached.digest == digest {
                Ok(Begin::Cached(if now_ms < cached.valid_until_ms {
                    cached.response.clone()
                } else {
                    cached.expired_response.clone()
                }))
            } else {
                Err(Error::Invalid)
            };
        }
        if let Some(existing) = self.pending.values().find(|p| p.flow == flow) {
            return if existing.key == key && existing.digest == digest {
                Ok(Begin::Duplicate)
            } else {
                Err(Error::Busy)
            };
        }
        if self.pending.len() + self.completed.len() >= self.settings.capacity {
            return Err(Error::Busy);
        }
        if !matches!(message.start_line(), StartLine::Request { method, .. } if method == "REGISTER")
        {
            return Err(Error::Invalid);
        }
        let fields = message
            .register_fields_websocket(&self.settings.domain, secure)
            .map_err(|_| Error::Denied)?;
        let account = self
            .settings
            .accounts
            .iter()
            .position(|a| a.sip_user == fields.user)
            .ok_or(Error::Denied)?;
        let account_settings = &self.settings.accounts[account];
        let mut tokens = message.header_values("x-authorization-jwt");
        let token = tokens.next().ok_or(Error::Denied)?;
        if tokens.next().is_some()
            || token.is_empty()
            || token.len() > 8192
            || !token.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(Error::Denied);
        }
        let token = token.to_owned();
        drop(tokens);
        let revision = 1;
        let deadline_ms = now_ms
            .checked_add(self.settings.registration_timeout_ms)
            .ok_or(Error::Invalid)?;
        let start = Start {
            flow,
            alive: alive.clone(),
            peer,
            request: message.clone(),
            sip_user: account_settings.sip_user.clone(),
            expected_user: account_settings.identity_user.clone(),
            expected_tenant: account_settings.tenant.clone(),
            principal: format!(
                "sip:{}.{}@{}",
                account_settings.sip_user, account_settings.tenant, self.settings.domain
            ),
            advertised_host: self.settings.advertised.to_string(),
            upstream: self.settings.upstream,
            revision,
            deadline: deadline_ms / 1000,
            push,
            mobile_device: mobile_device.clone(),
        };
        let id = self
            .owner
            .begin_with_adapter(now_ms / 1000, start, token, &self.adapter)
            .map_err(|_| Error::Busy)?;
        self.pending.insert(
            id,
            Pending {
                flow,
                alive,
                original: message,
                digest,
                key,
                account,
                revision,
                deadline_ms,
                authorized: None,
                generation,
                policy: None,
                identity: None,
                mobile_device,
            },
        );
        Ok(Begin::Pending(id))
    }

    /// Poll only already-completed authentication work. Call regularly from the owner loop.
    pub fn poll_auth(&mut self, now_ms: u64, wall_seconds: u64) -> Result<Vec<Event>, Error> {
        self.advance_clock(now_ms)?;
        self.advance_wall(wall_seconds)?;
        let mut events = Vec::new();
        let mut denied = Vec::new();
        for _ in 0..LIMIT {
            let Some(output) = self.adapter.try_recv() else {
                break;
            };
            let Some(pending) = self.pending.get_mut(&output.id) else {
                continue;
            };
            let id = output.id;
            if now_ms >= pending.deadline_ms || !pending.alive.load(Ordering::Acquire) {
                continue;
            }
            let identity = output.result.as_ref().ok().cloned();
            let allowed = identity.as_ref().is_some_and(|identity| {
                self.credentials
                    .authorize(
                        identity,
                        &self.settings.accounts[pending.account].sip_user,
                        wall_seconds,
                    )
                    .is_ok()
            });
            if !allowed {
                if let Ok(bytes) = pending.original.local_response(403, "Forbidden") {
                    events.push(Event::Response {
                        flow: pending.flow,
                        bytes,
                    });
                }
                denied.push(id);
                continue;
            }
            match self
                .owner
                .authenticated(now_ms / 1000, wall_seconds, pending.revision, output)
            {
                Ok(request) => {
                    pending.authorized = Some(request.clone());
                    pending.identity = identity;
                    events.push(Event::Authorize {
                        id,
                        revision: pending.revision,
                        deadline_ms: pending.deadline_ms,
                        request,
                        generation: pending.generation.clone(),
                    });
                }
                Err(_) => {
                    if let Ok(bytes) = pending.original.local_response(403, "Forbidden") {
                        events.push(Event::Response {
                            flow: pending.flow,
                            bytes,
                        });
                    }
                    denied.push(id);
                }
            }
        }
        for id in denied {
            // Preserve this terminal denial across exact retransmissions and
            // retain only immutable generation metadata after auth completes.
            let _ = self.failure(id, 403, "Forbidden", now_ms);
        }
        Ok(events)
    }

    /// Commit the approved native transaction before the first nonblocking send.
    pub fn approve(
        &mut self,
        id: u64,
        revision: u64,
        now_ms: u64,
        wall_seconds: u64,
        devices: &device::Store,
        registrar: &Registrar,
    ) -> Result<Option<Event>, Error> {
        self.advance_clock(now_ms)?;
        self.advance_wall(wall_seconds)?;
        let pending = self.pending.get_mut(&id).ok_or(Error::Stale)?;
        if pending.revision != revision
            || now_ms >= pending.deadline_ms
            || !pending.alive.load(Ordering::Acquire)
        {
            return Err(Error::Stale);
        }
        // Record the guest's approved decision even if a later host recheck
        // denies the effect; the final response remains independently cached.
        if pending.policy.is_none() {
            pending.policy = pending.generation.take().map(|generation| PolicyRecord {
                _generation: Arc::clone(&generation.init),
                _allowed: Some(true),
            });
        }
        self.credentials
            .authorize(
                pending.identity.as_ref().ok_or(Error::Denied)?,
                &self.settings.accounts[pending.account].sip_user,
                wall_seconds,
            )
            .map_err(|_| Error::Denied)?;
        if let Some(key) = &pending.mobile_device {
            let account = &self.settings.accounts[pending.account];
            let aor = format!(
                "sip:{}.{}@{}",
                account.sip_user, account.tenant, self.settings.domain
            );
            if !devices.known_mobile(now_ms / 1000, &account.tenant, &aor, key, pending.flow) {
                return Err(Error::Denied);
            }
        }
        if self
            .owner
            .check_replay_capacity(id, now_ms / 1000, revision, registrar)
            .is_err()
        {
            return Ok(self.failure(id, 503, "Service Unavailable", now_ms));
        }
        let request = pending.authorized.take().ok_or(Error::Stale)?;
        let mut random = [0u8; 16];
        if SystemRandom::new().fill(&mut random).is_err() {
            return Ok(self.failure(id, 503, "Service Unavailable", now_ms));
        }
        let branch = format!(
            "z9hG4bK-ksip-{}",
            random
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        );
        let started = match self.transactions.start(
            now_ms,
            self.settings.upstream,
            &request,
            &self.settings.advertised.to_string(),
            &branch,
        ) {
            Ok(started) => started,
            Err(_) => return Ok(self.failure(id, 503, "Service Unavailable", now_ms)),
        };
        if !started.fresh {
            return Err(Error::Stale);
        }
        if self
            .owner
            .stage(id, now_ms / 1000, revision, started.forwarded)
            .is_err()
        {
            let _ = self.transactions.abandon(started.id);
            self.note(Diagnostic::Stage);
            return Ok(self.failure(id, 502, "Bad Gateway", now_ms));
        }
        let (target, bytes) = match self.transactions.publish(now_ms, started.id) {
            Ok(value) => value,
            Err(_) => {
                let _ = self.transactions.abandon(started.id);
                return Ok(self.failure(id, 503, "Service Unavailable", now_ms));
            }
        };
        self.tx_owner.insert(started.id, id);
        if let Some(policy) = self
            .pending
            .get(&id)
            .and_then(|pending| pending.policy.clone())
        {
            self.tx_policies.insert(started.id, policy);
        }
        if self.socket.sip_send_to(&bytes, target).ok() != Some(bytes.len()) {
            let _ = self.transactions.stop(started.id);
            self.note(Diagnostic::InitialSend);
            return Ok(self.failure(id, 502, "Bad Gateway", now_ms));
        }
        Ok(None)
    }

    /// Fail a policy decision without committing any network effect.
    pub fn deny(&mut self, id: u64, revision: u64) -> Option<Event> {
        let pending = self.pending.get(&id)?;
        if pending.revision != revision {
            return None;
        }
        let mut pending = self.pending.remove(&id)?;
        self.owner.cancel(id);
        let bytes = pending.original.local_response(403, "Forbidden").ok()?;
        let policy = pending.policy.take().or_else(|| {
            pending.generation.take().map(|generation| PolicyRecord {
                _generation: Arc::clone(&generation.init),
                _allowed: Some(false),
            })
        });
        self.completed.insert(
            pending.key,
            Cached {
                _policy: policy,
                digest: pending.digest,
                response: bytes.clone(),
                valid_until_ms: self.last_ms.saturating_add(32_000),
                expired_response: bytes.clone(),
                expires_ms: self.last_ms.saturating_add(32_000),
            },
        );
        Some(Event::Response {
            flow: pending.flow,
            bytes,
        })
    }

    fn failure(&mut self, id: u64, code: u16, reason: &str, now_ms: u64) -> Option<Event> {
        let mut pending = self.pending.remove(&id)?;
        self.owner.cancel(id);
        let policy = pending.policy.take().or_else(|| {
            pending.generation.take().map(|generation| PolicyRecord {
                _generation: Arc::clone(&generation.init),
                _allowed: None,
            })
        });
        for (tx, owner) in &self.tx_owner {
            if *owner == id {
                let _ = self.transactions.stop(*tx);
            }
        }
        if !pending.alive.load(Ordering::Acquire) {
            return None;
        }
        let bytes = pending.original.local_response(code, reason).ok()?;
        self.completed.insert(
            pending.key,
            Cached {
                _policy: policy,
                digest: pending.digest,
                response: bytes.clone(),
                valid_until_ms: now_ms.saturating_add(32_000),
                expired_response: bytes.clone(),
                expires_ms: now_ms.saturating_add(32_000),
            },
        );
        Some(Event::Response {
            flow: pending.flow,
            bytes,
        })
    }

    /// Drive the fixed upstream socket and native timers without blocking.
    pub fn poll_network(
        &mut self,
        now_ms: u64,
        wall_seconds: u64,
        registrar: &mut Registrar,
        devices: &mut device::Store,
    ) -> Result<Vec<Event>, Error> {
        self.advance_clock(now_ms)?;
        self.advance_wall(wall_seconds)?;
        let mut events = Vec::new();
        let mut buf = [0u8; 16_385];
        for _ in 0..64 {
            let (length, peer) = match self.socket.sip_recv_from(&mut buf) {
                Ok(value) => value,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(_) => return Err(Error::Unavailable),
            };
            if peer != self.settings.upstream {
                self.note(Diagnostic::UntrustedSource);
                continue;
            }
            if length > 16_384 {
                self.note(Diagnostic::OversizedUpstream);
                continue;
            }
            let Ok(response) = Message::parse_datagram(&buf[..length], &ParseLimits::default())
            else {
                self.note(Diagnostic::MalformedUpstream);
                continue;
            };
            if proxy_message(&response) {
                if self.proxy_inbound.len() == PROXY_QUEUE {
                    self.proxy_dropped = self.proxy_dropped.saturating_add(1);
                } else {
                    self.proxy_inbound.push_back(response);
                }
                continue;
            }
            let result = match self.transactions.response(now_ms, peer, &response) {
                Ok(result) => result,
                Err(_) => {
                    if matches!(
                        response.start_line(),
                        StartLine::Response {
                            status: 200..=699,
                            ..
                        }
                    ) && response
                        .transaction_fields()
                        .is_ok_and(|fields| fields.cseq_method == "REGISTER")
                    {
                        self.note(Diagnostic::UnmatchedFinal);
                    }
                    continue;
                }
            };
            if let client::Response::Provisional(tx) = result {
                if let Some(id) = self.tx_owner.get(&tx).copied()
                    && let Some(pending) = self.pending.get(&id)
                    && now_ms < pending.deadline_ms
                    && pending.alive.load(Ordering::Acquire)
                {
                    let context = registration::Context {
                        id,
                        now: now_ms / 1000,
                        wall: wall_seconds,
                        revision: pending.revision,
                        peer,
                    };
                    if let Ok(message) = self.owner.provisional(context, &response) {
                        events.push(Event::Response {
                            flow: pending.flow,
                            bytes: message.serialize(),
                        });
                    }
                }
                continue;
            }
            let client::Response::Final(tx) = result else {
                continue;
            };
            let Some(id) = self.tx_owner.get(&tx).copied() else {
                continue;
            };
            let Some(pending) = self.pending.get(&id) else {
                continue;
            };
            if now_ms >= pending.deadline_ms || !pending.alive.load(Ordering::Acquire) {
                if let Some(event) = self.failure(id, 504, "Server Time-out", now_ms) {
                    events.push(event);
                }
                continue;
            }
            let revision = pending.revision;
            let account = pending.account;
            let status = match response.start_line() {
                StartLine::Response { status, .. } => *status,
                _ => continue,
            };
            let context = registration::Context {
                id,
                now: now_ms / 1000,
                wall: wall_seconds,
                revision,
                peer,
            };
            if matches!(status, 401 | 407) {
                if let Some(key) = &pending.mobile_device {
                    let account = &self.settings.accounts[account];
                    let aor = format!(
                        "sip:{}.{}@{}",
                        account.sip_user, account.tenant, self.settings.domain
                    );
                    if !devices.known_mobile(
                        now_ms / 1000,
                        &account.tenant,
                        &aor,
                        key,
                        pending.flow,
                    ) {
                        if let Some(event) = self.failure(id, 403, "Forbidden", now_ms) {
                            events.push(event);
                        }
                        continue;
                    }
                }
                let identity = pending.identity.as_ref().ok_or(Error::Denied)?;
                let credentials = match self.credentials.authorize(
                    identity,
                    &self.settings.accounts[account].sip_user,
                    wall_seconds,
                ) {
                    Ok(value) => value,
                    Err(_) => {
                        self.note(Diagnostic::RetryCredentials);
                        if let Some(event) = self.failure(id, 502, "Bad Gateway", now_ms) {
                            events.push(event);
                        }
                        continue;
                    }
                };
                let retry = self.owner.retry(
                    context,
                    &response,
                    registration::Credentials {
                        username: credentials.username,
                        password: credentials.password,
                        realm: &self.settings.upstream_realm,
                    },
                );
                let attempt = retry
                    .map_err(|_| Diagnostic::RetryChallenge)
                    .and_then(|retry| {
                        if retry.ack.is_some() {
                            return Err(Diagnostic::RetryAck);
                        }
                        let started = self
                            .transactions
                            .start_forwarded(
                                now_ms,
                                self.settings.upstream,
                                retry.request,
                                &self.settings.advertised.to_string(),
                            )
                            .map_err(|_| Diagnostic::RetryReservation)?;
                        if !started.fresh {
                            return Err(Diagnostic::RetryDuplicate);
                        }
                        let (target, bytes) = match self.transactions.publish(now_ms, started.id) {
                            Ok(value) => value,
                            Err(_) => {
                                let _ = self.transactions.abandon(started.id);
                                return Err(Diagnostic::RetryPublish);
                            }
                        };
                        self.tx_owner.insert(started.id, id);
                        if let Some(policy) = self
                            .pending
                            .get(&id)
                            .and_then(|pending| pending.policy.clone())
                        {
                            self.tx_policies.insert(started.id, policy);
                        }
                        if self.socket.sip_send_to(&bytes, target).ok() != Some(bytes.len()) {
                            let _ = self.transactions.stop(started.id);
                            return Err(Diagnostic::RetrySend);
                        }
                        Ok(())
                    });
                if let Err(reason) = attempt {
                    self.note(reason);
                    if let Some(event) = self.failure(id, 502, "Bad Gateway", now_ms) {
                        events.push(event);
                    }
                }
            } else if (200..300).contains(&status) {
                if pending.identity.as_ref().is_none_or(|identity| {
                    self.credentials
                        .authorize(
                            identity,
                            &self.settings.accounts[account].sip_user,
                            wall_seconds,
                        )
                        .is_err()
                }) {
                    self.note(Diagnostic::ConfirmCredentials);
                    if let Some(event) = self.failure(id, 502, "Bad Gateway", now_ms) {
                        events.push(event);
                    }
                    continue;
                }
                let confirmed_identity = pending.identity.clone().ok_or(Error::Stale)?;
                let mapping = &self.settings.accounts[account];
                let parking = self
                    .settings
                    .parking_host
                    .as_ref()
                    .filter(|_| {
                        mapping.sip_user.strip_prefix("m-") == Some(mapping.identity_user.as_str())
                    })
                    .map(|host| {
                        format!(
                            "<sip:{}.{}@{}:{}>",
                            mapping.sip_user,
                            mapping.tenant,
                            host,
                            self.settings.advertised.port()
                        )
                    });
                match self.owner.complete_with_parking_contact(
                    context,
                    &response,
                    registrar,
                    devices,
                    parking.as_deref(),
                ) {
                    Ok(committed) => {
                        let Some(pending) = self.pending.remove(&id) else {
                            continue;
                        };
                        if !pending.alive.load(Ordering::Acquire) {
                            continue;
                        }
                        let retention = success_cache_ms(&committed.response).unwrap_or(0);
                        if let Some(d) = &committed.device_event {
                            use ksip_observe::trace::{Binding, Context, Facts};
                            Context::from_message(&pending.original).link(
                                "ksip.registrar.commit",
                                Facts {
                                    transaction: id,
                                    generation: pending
                                        .policy
                                        .as_ref()
                                        .map_or(0, |p| p._generation.generation),
                                    revision: d.registration_revision,
                                    ..Facts::default()
                                },
                                Some(Binding {
                                    tenant: &d.tenant,
                                    device: d.device.get().get(),
                                    revision: d.registration_revision,
                                }),
                            );
                        }
                        let bytes = committed.response.serialize();
                        let expired_response = pending
                            .original
                            .local_response(503, "Service Unavailable")
                            .map_err(|_| Error::Invalid)?;
                        self.completed.insert(
                            pending.key,
                            Cached {
                                _policy: pending.policy,
                                digest: pending.digest,
                                response: bytes.clone(),
                                valid_until_ms: now_ms.saturating_add(retention),
                                expired_response,
                                expires_ms: now_ms.saturating_add(32_000),
                            },
                        );
                        events.push(Event::Response {
                            flow: pending.flow,
                            bytes,
                        });
                        events.push(Event::Committed {
                            id,
                            revision,
                            flow: pending.flow,
                            sip_user: self.settings.accounts[pending.account].sip_user.clone(),
                            identity: confirmed_identity,
                            tenant: self.settings.accounts[pending.account].tenant.clone(),
                            registration: committed.event,
                            device: committed.device_event,
                            publication: committed.publication,
                        });
                    }
                    Err(error) => {
                        self.note(match error {
                            registration::Error::Invalid => Diagnostic::CommitInvalid,
                            registration::Error::Busy => Diagnostic::CommitBusy,
                            registration::Error::Stale => Diagnostic::CommitStale,
                            registration::Error::Denied => Diagnostic::CommitDenied,
                            registration::Error::Upstream => Diagnostic::CommitUpstream,
                            registration::Error::Commit => Diagnostic::CommitFailed,
                        });
                        if let Some(event) = self.failure(id, 502, "Bad Gateway", now_ms) {
                            events.push(event);
                        }
                    }
                }
            } else if let Ok(restored) = self.owner.reject(context, &response) {
                self.note(match status {
                    300..=399 => Diagnostic::Upstream3xx,
                    400..=499 => Diagnostic::Upstream4xx,
                    500..=599 => Diagnostic::Upstream5xx,
                    _ => Diagnostic::Upstream6xx,
                });
                if let Some(pending) = self.pending.remove(&id)
                    && pending.alive.load(Ordering::Acquire)
                {
                    let bytes = restored.serialize();
                    self.completed.insert(
                        pending.key,
                        Cached {
                            _policy: pending.policy,
                            digest: pending.digest,
                            response: bytes.clone(),
                            valid_until_ms: now_ms.saturating_add(32_000),
                            expired_response: bytes.clone(),
                            expires_ms: now_ms.saturating_add(32_000),
                        },
                    );
                    events.push(Event::Response {
                        flow: pending.flow,
                        bytes,
                    });
                }
            } else {
                self.note(Diagnostic::RejectCorrelation);
                if let Some(event) = self.failure(id, 502, "Bad Gateway", now_ms) {
                    events.push(event);
                }
            }
        }
        let actions = self
            .transactions
            .advance(now_ms)
            .map_err(|_| Error::Unavailable)?;
        for action in actions {
            match action {
                client::Action::Retransmit {
                    id: tx,
                    target,
                    bytes,
                } => {
                    let Some(id) = self.tx_owner.get(&tx).copied() else {
                        continue;
                    };
                    let valid = self.pending.get(&id).is_some_and(|p| {
                        p.alive.load(Ordering::Acquire)
                            && p.deadline_ms > now_ms
                            && p.identity.as_ref().is_some_and(|identity| {
                                self.credentials
                                    .authorize(
                                        identity,
                                        &self.settings.accounts[p.account].sip_user,
                                        wall_seconds,
                                    )
                                    .is_ok()
                            })
                    });
                    let reason = if !valid {
                        Some(Diagnostic::RetransmitInvalid)
                    } else if target != self.settings.upstream {
                        Some(Diagnostic::RetransmitTarget)
                    } else if self.socket.sip_send_to(&bytes, target).ok() != Some(bytes.len()) {
                        Some(Diagnostic::RetransmitSend)
                    } else {
                        None
                    };
                    if let Some(reason) = reason {
                        self.note(reason);
                        if let Some(event) = self.failure(id, 502, "Bad Gateway", now_ms) {
                            events.push(event);
                        }
                    }
                }
                client::Action::Timeout { id: tx } => {
                    self.tx_policies.remove(&tx);
                    if let Some(id) = self.tx_owner.remove(&tx)
                        && let Some(event) = self.failure(id, 504, "Server Time-out", now_ms)
                    {
                        events.push(event);
                    }
                }
                client::Action::Reaped { id: tx } => {
                    self.tx_policies.remove(&tx);
                    self.tx_owner.remove(&tx);
                }
            }
        }
        let expired: Vec<_> = self
            .pending
            .iter()
            .filter_map(|(id, p)| {
                (p.deadline_ms <= now_ms || !p.alive.load(Ordering::Acquire)).then_some(*id)
            })
            .collect();
        for id in expired {
            if let Some(event) = self.failure(id, 504, "Server Time-out", now_ms) {
                events.push(event);
            }
        }
        self.completed.retain(|_, value| value.expires_ms > now_ms);
        Ok(events)
    }

    /// Invalidate contacts and device references together after transport loss.
    pub fn disconnect(
        &mut self,
        flow: NonZeroU64,
        now_ms: u64,
        registrar: &mut Registrar,
        devices: &mut device::Store,
    ) -> Result<Event, Error> {
        self.advance_clock(now_ms)?;
        let ids: Vec<_> = self
            .pending
            .iter()
            .filter_map(|(id, p)| (p.flow == flow).then_some(*id))
            .collect();
        for id in ids {
            let _ = self.failure(id, 503, "Service Unavailable", now_ms);
        }
        self.completed.retain(|key, _| key.flow != flow);
        let result = self
            .owner
            .disconnect(now_ms / 1000, flow, registrar, devices)
            .map_err(|_| Error::Unavailable)?;
        Ok(Event::Disconnected {
            registrations: result.registrations,
            devices: result.devices,
        })
    }
}
