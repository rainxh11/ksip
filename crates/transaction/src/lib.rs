//! Bounded, deterministic single-upstream UDP transaction engine for the lab.
//! All clocks and network effects are supplied by the caller.
use ksip_sip::{Message, ParseLimits, StartLine};
use std::hash::{BuildHasher, Hasher};
use std::net::SocketAddr;
mod access_update;
pub mod cluster_hop;
mod consultation;
pub mod deferred;
mod delayed;
pub mod dialog_events;
mod dialog_target;
pub mod digest_retry;
pub mod edited_relay;
mod emission;
pub mod flow;
mod fork;
mod fork_answers;
#[cfg(test)]
mod fork_challenge_tests;
mod fork_media_ownership;
#[cfg(test)]
mod fork_media_tests;
#[cfg(test)]
mod fork_prack_tests;
mod media_update;
pub mod parked_native;
pub mod parking;
mod prack;
mod registered_ws;
mod slot;
mod stream_routes;
#[cfg(test)]
mod timer_scan_tests;
use fork::ForkGroup;

const T1: u64 = 500;
const T2: u64 = 4_000;
const LIFETIME: u64 = 32_000;
// RFC 3261 proxy Timer C must be greater than three minutes.
const TIMER_C: u64 = 181_000;
const DIALOG_LIFETIME: u64 = 3_600_000;

#[derive(Debug, Clone)]
pub struct Config {
    pub advertised: SocketAddr,
    pub trusted_ingress: SocketAddr,
    pub upstream: SocketAddr,
    pub alternate: Option<SocketAddr>,
    pub domain: String,
    pub target_domain: String,
    pub max_transactions: usize,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisteredAdmission {
    pub source_aor: String,
    pub source_contact: String,
    pub recipient_aor: String,
}
/// Native-only snapshot of authenticated source and destination bindings.
/// This value is never sent to a guest and must be constructed by the host
/// registrar only after checking both live bindings under its serialized owner.
#[derive(Clone, PartialEq, Eq)]
pub struct ReceivedUdpProof {
    admission: RegisteredAdmission,
    source: SocketAddr,
    source_revision: u64,
    destination_uri: String,
    destination: SocketAddr,
    destination_revision: u64,
    generation: u64,
}
impl ReceivedUdpProof {
    /// The native host is responsible for verifying every supplied field.
    #[allow(clippy::too_many_arguments)]
    pub fn from_host_verified(
        admission: RegisteredAdmission,
        source: SocketAddr,
        source_revision: u64,
        destination_uri: String,
        destination: SocketAddr,
        destination_revision: u64,
        generation: u64,
    ) -> Self {
        Self {
            admission,
            source,
            source_revision,
            destination_uri,
            destination,
            destination_revision,
            generation,
        }
    }
}
struct EngineConfig {
    advertised: SocketAddr,
    trusted_ingress: Option<SocketAddr>,
    upstream: Option<SocketAddr>,
    alternate: Option<SocketAddr>,
    domain: String,
    target_domain: Option<String>,
    max_transactions: usize,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TransactionId(pub u64);

/// Native ownership counts overlap: media belongs to a transaction and fork
/// groups retain their branch transactions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuiescenceSnapshot {
    pub transactions: usize,
    pub dialogs: usize,
    pub fork_groups: usize,
    pub pending_media: usize,
    pub fork_media_reservations: usize,
}

impl QuiescenceSnapshot {
    pub fn is_quiescent(self) -> bool {
        self.transactions == 0
            && self.dialogs == 0
            && self.fork_groups == 0
            && self.pending_media == 0
            && self.fork_media_reservations == 0
    }
}
impl std::fmt::Display for TransactionId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}
#[derive(Clone)]
pub enum Action {
    Send {
        peer: SocketAddr,
        bytes: Vec<u8>,
    },
    Route {
        id: TransactionId,
        revision: u64,
        message: Message,
        peer: SocketAddr,
        admission: Option<RegisteredAdmission>,
    },
    Media(MediaWork),
    MediaFailure {
        id: TransactionId,
        revision: u64,
        phase: MediaPhase,
    },
}
impl std::fmt::Debug for Action {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Send { peer, bytes } => f
                .debug_struct("Send")
                .field("peer", peer)
                .field("bytes_len", &bytes.len())
                .finish(),
            Self::Route {
                id, revision, peer, ..
            } => f
                .debug_struct("Route")
                .field("id", id)
                .field("revision", revision)
                .field("peer", peer)
                .finish_non_exhaustive(),
            Self::Media(work) => f.debug_tuple("Media").field(work).finish(),
            Self::MediaFailure {
                id,
                revision,
                phase,
            } => f
                .debug_struct("MediaFailure")
                .field("id", id)
                .field("revision", revision)
                .field("phase", phase)
                .finish(),
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MediaPhase {
    Offer,
    Answer,
    Delete,
}
#[derive(Clone)]
pub struct MediaWork {
    pub id: TransactionId,
    pub revision: u64,
    pub generation: u64,
    pub phase: MediaPhase,
    pub call_id: String,
    pub from_tag: String,
    /// Native generated Via branch identifying the relay reservation. The
    /// host chooses whether to use branch-scoped or ordinary media handling.
    pub relay_branch: String,
    /// A fork branch whose INVITE was never emitted can be sealed before its
    /// cleanup; the host must recheck native ownership before honoring this.
    pub seal_branch: bool,
    pub to_tag: Option<String>,
    pub sdp: Vec<u8>,
    pub source_ip: std::net::IpAddr,
}
impl std::fmt::Debug for MediaWork {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MediaWork")
            .field("id", &self.id)
            .field("revision", &self.revision)
            .field("generation", &self.generation)
            .field("phase", &self.phase)
            .finish_non_exhaustive()
    }
}
struct PendingMedia {
    phase: MediaPhase,
    message: Message,
    peer: SocketAddr,
    deadline: u64,
}
#[derive(Debug, Clone)]
pub enum RouteDecision {
    Relay {
        uri: String,
    },
    /// A staged, untrusted message. The native owner revalidates all edits.
    EditedRelay {
        uri: String,
        edited: edited_relay::StagedRequest,
        generation: u64,
    },
    Fork {
        uri: String,
        parallel: bool,
    },
    /// Follow only an authorized 302 to the configured alternate.
    Redirect {
        uri: String,
    },
    Reply {
        status: u16,
        reason: String,
    },
    Failed,
}
#[derive(Debug, Default)]
pub struct Outcome {
    pub handled: bool,
    pub actions: Vec<Action>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Key {
    branch: String,
    sent_by: String,
    transport: String,
    method: String,
    cseq: u32,
    call_id: String,
    from_tag: Option<String>,
}
impl Key {
    fn from(message: &Message) -> Option<Self> {
        let f = message.transaction_fields().ok()?;
        if !["UDP", "TCP", "TLS", "WS", "WSS"]
            .iter()
            .any(|transport| f.via.transport.eq_ignore_ascii_case(transport))
        {
            return None;
        }
        Some(Self {
            branch: f.via.branch.into(),
            sent_by: f.via.sent_by.to_ascii_lowercase(),
            transport: f.via.transport.to_ascii_uppercase(),
            method: f.cseq_method.into(),
            cseq: f.cseq_number,
            call_id: f.call_id.into(),
            from_tag: f.from_tag.map(str::to_owned),
        })
    }
    fn matches_invite(&self, invite: &Key) -> bool {
        self.branch == invite.branch
            && self.sent_by == invite.sent_by
            && self.transport == invite.transport
            && self.cseq == invite.cseq
            && self.call_id == invite.call_id
            && self.from_tag == invite.from_tag
    }
}
#[derive(Clone)]
struct Dialog {
    dispatch_user: Option<Box<str>>,
    received_udp: bool,
    call_id: String,
    initial_uri: String,
    caller_tag: String,
    callee_tag: String,
    caller_target: String,
    callee_target: String,
    target_refresh_id: TransactionId,
    peer: SocketAddr,
    caller: SocketAddr,
    caller_endpoint: flow::Endpoint,
    peer_endpoint: flow::Endpoint,
    expires: u64,
    caller_cseq: u32,
    caller_accepted_cseq: Option<u32>,
    caller_request_cseq: u32,
    caller_cseq_offset: u32,
    callee_cseq: u32,
    callee_accepted_cseq: Option<u32>,
    callee_request_cseq: u32,
    caller_bye: Option<TransactionId>,
    callee_bye: Option<TransactionId>,
    generation: u64,
    media: bool,
    media_ready: bool,
    delayed_media: bool,
    access_update_eligible: bool,
    event: Option<dialog_events::ActiveDialog>,
    media_id: TransactionId,
    media_revision: u64,
    media_branch: String,
}
impl Dialog {
    fn endpoints_from(&self, source: SocketAddr) -> (flow::Endpoint, flow::Endpoint) {
        if source == self.caller {
            (self.caller_endpoint, self.peer_endpoint)
        } else {
            (self.peer_endpoint, self.caller_endpoint)
        }
    }
    fn terminating(&self) -> bool {
        self.caller_bye.is_some() || self.callee_bye.is_some()
    }
    fn owns_bye(&self, id: TransactionId) -> bool {
        self.caller_bye == Some(id) || self.callee_bye == Some(id)
    }
    fn release_bye(&mut self, id: TransactionId) {
        if self.caller_bye == Some(id) {
            self.caller_bye = None;
        } else if self.callee_bye == Some(id) {
            self.callee_bye = None;
        }
    }
}
#[derive(Clone)]
struct Refresh {
    call_id: String,
    caller_tag: String,
    callee_tag: String,
    caller: SocketAddr,
    peer: SocketAddr,
    initiator_is_caller: bool,
    proposed_contact: String,
    awaiting_ack: bool,
}
struct Transaction {
    consultation: consultation::Binding,
    id: TransactionId,
    generation: u64,
    revision: u64,
    key: Key,
    original: Message,
    source: SocketAddr,
    source_endpoint: flow::Endpoint,
    source_reliable: bool,
    destination: Option<SocketAddr>,
    destination_endpoint: Option<flow::Endpoint>,
    admission: Option<RegisteredAdmission>,
    received_proof: Option<ReceivedUdpProof>,
    branch: String,
    forwarded: Option<Message>,
    digest: Option<digest_retry::DigestState>,
    cached: Option<Vec<u8>>,
    downstream_503: Option<Box<[u8]>>,
    last_status: Option<u16>,
    deadline: u64,
    retransmit: Option<u64>,
    interval: u64,
    cancel_pending: bool,
    cancel_sent: bool,
    cancel_message: Option<Message>,
    cancel_retransmit: Option<u64>,
    cancel_deadline: Option<u64>,
    cancel_invite_deadline: Option<u64>,
    cancel_interval: u64,
    server_retransmit: Option<u64>,
    server_interval: u64,
    timed_out: bool,
    timer_c_cancelled: bool,
    reserved: bool,
    refresh: Option<Refresh>,
    access_update: Option<access_update::AccessUpdate>,
    early_access_update_cseq: u32,
    early_access_tag: Option<String>,
    early_access_ambiguous: bool,
    recovery_attempted: bool,
    relay_attempted: bool,
    operation_attempted: bool,
    operation_deadline: Option<u64>,
    media_pending: Option<PendingMedia>,
    media_offered: bool,
    media_failed: bool,
    media_cleanup_at: Option<u64>,
    media_deleted: bool,
    media_to_tag: Option<String>,
    delayed: Option<Box<delayed::Exchange>>,
    fork_answers: Vec<fork_answers::Answer>,
}
impl Transaction {
    fn route_reply(&mut self, status: u16, reason: &str, now: u64) -> Vec<Action> {
        let Some(Action::Send { peer, bytes }) = local(&self.original, self.source, status, reason)
        else {
            return vec![];
        };
        self.cached = Some(bytes.clone());
        self.last_status = Some(status);
        self.deadline = now.saturating_add(LIFETIME);
        self.revision = self.revision.saturating_add(1);
        if status >= 300 && self.key.method == "INVITE" {
            self.server_retransmit = (!self.source_reliable).then_some(now.saturating_add(T1));
        }
        vec![Action::Send { peer, bytes }]
    }
    fn egress_reliable(&self) -> bool {
        matches!(
            self.destination_endpoint,
            Some(flow::Endpoint::Reliable { .. })
        )
    }
    fn egress_via(&self) -> ksip_sip::ViaTransport {
        self.destination_endpoint
            .map_or(ksip_sip::ViaTransport::Udp, flow::Endpoint::via_transport)
    }
}
pub struct Engine {
    config: EngineConfig,
    // Expiration preserves insertion order (fork siblings may share a key).
    // Move pointers, not entire SIP messages, when the oldest entries expire.
    transactions: Vec<slot::Slot>,
    dialogs: Vec<Dialog>,
    next_id: u64,
    branch_prefix: u64,
    forks: Vec<ForkGroup>,
    fork_media_ownership: fork_media_ownership::Book,
    active_generation: u64,
    media_enabled: bool,
    fork_media_enabled: bool,
    serial_failure_retry: bool,
    consultation_affinity: bool,
    delayed_enabled: bool,
    transfer_enabled: bool,
    access_update_pbx: Option<SocketAddr>,
    reserve_dialog_teardown: bool,
    dialog_events: Option<dialog_events::Stream>,
    reliable_endpoints: Vec<flow::Endpoint>,
    disconnected_endpoints: Vec<flow::Endpoint>,
    trusted_uri_users: Vec<String>,
    cluster_hop: Option<cluster_hop::State>,
    stream_routes: Option<stream_routes::Config>,
    prack: prack::State,
    registered_web: Option<registered_ws::Listeners>,
}

fn user_for<'a>(uri: &'a str, domain: &str, aliases: &[String]) -> Option<&'a str> {
    let rest = uri.strip_prefix("sip:")?;
    let (user, host) = rest.split_once('@')?;
    if user.is_empty()
        || host != domain
        || (!user.bytes().all(|b| b.is_ascii_digit()) && !aliases.iter().any(|alias| alias == user))
    {
        return None;
    }
    Some(user)
}
fn contact_target(message: &Message) -> Option<String> {
    let mut contacts = message.header_values("contact");
    let raw = contacts.next()?.trim();
    if contacts.next().is_some() || raw.contains(',') {
        return None;
    }
    let uri = if let Some(rest) = raw.strip_prefix('<') {
        let (uri, suffix) = rest.split_once('>')?;
        if !suffix.is_empty() && !suffix.starts_with(';') {
            return None;
        }
        uri
    } else {
        raw
    };
    if !ksip_sip::valid_uri(uri, "INVITE") {
        return None;
    }
    Some(uri.to_owned())
}
// A refresh can change its user part but cannot select a new authority or transport.
fn refresh_authority(uri: &str) -> Option<(&str, &str)> {
    let rest = uri.strip_prefix("sip:")?;
    if rest.contains('?') {
        return None;
    }
    // SIP.js can put the outbound flag on the initial WS Contact and omit
    // it on a refresh. This marker never authorizes another target or flow.
    let mut parts = rest.split(';');
    let authority = parts.next()?;
    let mut transport = None;
    let mut outbound = false;
    for param in parts {
        if !outbound && param.eq_ignore_ascii_case("ob") {
            outbound = true;
            continue;
        }
        let (name, value) = param.split_once('=')?;
        if transport.is_some()
            || !name.eq_ignore_ascii_case("transport")
            || !["udp", "tcp", "tls", "ws", "wss"]
                .iter()
                .any(|v| value.eq_ignore_ascii_case(v))
        {
            return None;
        }
        transport = Some(value);
    }
    let transport = transport.unwrap_or("udp");
    if outbound && !transport.eq_ignore_ascii_case("ws") && !transport.eq_ignore_ascii_case("wss") {
        return None;
    }
    let hostport = match authority.rsplit_once('@') {
        Some((user, hostport)) if !user.is_empty() => hostport,
        Some(_) => return None,
        None => authority,
    };
    if hostport.is_empty() || !ksip_sip::valid_uri(uri, "INVITE") {
        return None;
    }
    Some((hostport, transport))
}
fn same_refresh_authority(previous: &str, proposed: &str) -> bool {
    refresh_authority(previous)
        .zip(refresh_authority(proposed))
        .is_some_and(|((host_a, transport_a), (host_b, transport_b))| {
            host_a.eq_ignore_ascii_case(host_b) && transport_a.eq_ignore_ascii_case(transport_b)
        })
}
#[test]
fn outbound_ws_refresh_keeps_the_original_authority_and_transport() {
    let original = "sip:alice@browser.invalid;transport=ws;ob";
    for proposed in [
        "sip:alice@browser.invalid;transport=ws",
        "sip:alice@browser.invalid;OB;transport=WS",
        original,
    ] {
        assert!(same_refresh_authority(original, proposed));
        assert!(same_refresh_authority(proposed, original));
    }
    assert!(same_refresh_authority(
        "sip:alice@browser.invalid;transport=wss;ob",
        "sip:alice@browser.invalid;transport=wss"
    ));
    for proposed in [
        "sip:alice@other.invalid;transport=ws;ob",
        "sip:alice@browser.invalid:5060;transport=ws;ob",
        "sip:alice@browser.invalid;transport=wss;ob",
        "sip:alice@browser.invalid;transport=ws;transport=ws",
        "sip:alice@browser.invalid;transport=ws;ob;ob",
        "sip:alice@browser.invalid;transport=ws;ob=1",
        "sip:alice@browser.invalid;transport=ws;lr",
        "sip:alice@browser.invalid;transport=ws;ob?Route=bad",
    ] {
        assert!(!same_refresh_authority(original, proposed));
    }
    for uri in [
        "sip:alice@browser.invalid;ob",
        "sip:alice@browser.invalid;transport=udp;ob",
        "sip:alice@browser.invalid;transport=tcp;ob",
    ] {
        assert!(refresh_authority(uri).is_none());
    }
}
impl Refresh {
    fn matches(&self, dialog: &Dialog) -> bool {
        self.call_id == dialog.call_id
            && self.caller_tag == dialog.caller_tag
            && self.callee_tag == dialog.callee_tag
            && self.caller == dialog.caller
            && self.peer == dialog.peer
    }
}
fn local(message: &Message, peer: SocketAddr, code: u16, reason: &str) -> Option<Action> {
    (if code == 405 {
        message.local_response_with_methods(
            code,
            reason,
            &["INVITE", "ACK", "CANCEL", "BYE", "OPTIONS"],
        )
    } else {
        message.local_response(code, reason)
    })
    .ok()
    .map(|bytes| Action::Send { peer, bytes })
}
fn send(peer: SocketAddr, message: &Message) -> Action {
    Action::Send {
        peer,
        bytes: message.serialize(),
    }
}
fn media_work(
    tx: &Transaction,
    phase: MediaPhase,
    message: &Message,
    source: SocketAddr,
) -> Option<Action> {
    let fields = message.transaction_fields().ok()?;
    Some(Action::Media(MediaWork {
        id: tx.id,
        revision: tx.revision,
        generation: tx.generation,
        phase,
        call_id: tx.key.call_id.clone(),
        from_tag: tx.key.from_tag.clone()?,
        relay_branch: tx.branch.clone(),
        seal_branch: false,
        to_tag: fields.to_tag.map(str::to_owned),
        sdp: if phase == MediaPhase::Delete {
            Vec::new()
        } else {
            message.body().to_vec()
        },
        source_ip: source.ip(),
    }))
}
fn dialog_delete(d: &Dialog) -> Action {
    Action::Media(MediaWork {
        id: d.media_id,
        revision: d.media_revision,
        generation: d.generation,
        phase: MediaPhase::Delete,
        call_id: d.call_id.clone(),
        from_tag: if d.delayed_media {
            d.callee_tag.clone()
        } else {
            d.caller_tag.clone()
        },
        relay_branch: d.media_branch.clone(),
        seal_branch: false,
        to_tag: if d.delayed_media {
            d.media_ready.then(|| d.caller_tag.clone())
        } else {
            Some(d.callee_tag.clone())
        },
        sdp: Vec::new(),
        source_ip: if d.delayed_media {
            d.peer.ip()
        } else {
            d.caller.ip()
        },
    })
}
fn start_cancel(tx: &mut Transaction, now: u64, actions: &mut Vec<Action>) {
    if tx.cancel_sent {
        return;
    }
    if let Some(cancel) = tx.forwarded.as_ref().and_then(|m| m.derive_cancel().ok()) {
        let Some(destination) = tx.destination else {
            return;
        };
        actions.push(send(destination, &cancel));
        tx.cancel_message = Some(cancel);
        tx.cancel_sent = true;
        let cancel_deadline = now.saturating_add(LIFETIME);
        tx.cancel_deadline = Some(cancel_deadline);
        tx.cancel_invite_deadline = Some(tx.deadline.min(cancel_deadline));
        tx.cancel_retransmit = (!tx.egress_reliable()).then_some(now.saturating_add(T1));
    }
}
fn handled(actions: Vec<Action>) -> Outcome {
    Outcome {
        handled: true,
        actions,
    }
}
fn unhandled() -> Outcome {
    Outcome::default()
}

impl Engine {
    pub fn new(config: Config) -> Self {
        Self::from_config(EngineConfig {
            advertised: config.advertised,
            trusted_ingress: Some(config.trusted_ingress),
            upstream: Some(config.upstream),
            alternate: config.alternate,
            domain: config.domain,
            target_domain: Some(config.target_domain),
            max_transactions: config.max_transactions,
        })
    }
    pub fn new_registered(advertised: SocketAddr, domain: String, max_transactions: usize) -> Self {
        Self::from_config(EngineConfig {
            advertised,
            trusted_ingress: None,
            upstream: None,
            alternate: None,
            domain,
            target_domain: None,
            max_transactions,
        })
    }
    fn from_config(config: EngineConfig) -> Self {
        let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
        hasher.write_u64(std::process::id().into());
        let fork_media_ownership = fork_media_ownership::Book::new(config.max_transactions);
        Self {
            config,
            transactions: Vec::new(),
            dialogs: Vec::new(),
            next_id: 1,
            branch_prefix: hasher.finish(),
            forks: Vec::new(),
            fork_media_ownership,
            active_generation: 1,
            media_enabled: false,
            fork_media_enabled: false,
            serial_failure_retry: false,
            consultation_affinity: false,
            delayed_enabled: false,
            transfer_enabled: false,
            access_update_pbx: None,
            reserve_dialog_teardown: false,
            dialog_events: None,
            reliable_endpoints: Vec::new(),
            disconnected_endpoints: Vec::new(),
            trusted_uri_users: Vec::new(),
            cluster_hop: None,
            stream_routes: None,
            prack: prack::State::default(),
            registered_web: None,
        }
    }
    /// Enable host-admitted REFER and refer-event NOTIFY on established dialogs.
    pub fn enable_dialog_transfer(&mut self) {
        self.transfer_enabled = true;
    }
    /// On a single-branch access leg, stop admitting new INVITEs before they
    /// consume the transaction slots needed for one BYE per existing call.
    pub fn reserve_dialog_teardown(&mut self) {
        self.reserve_dialog_teardown = true;
    }
    fn teardown_would_overflow(&self) -> bool {
        // A new call needs two slots. Pending initial INVITEs may each
        // establish one more dialog. Avoid scanning until close to the cap.
        let used = self.transactions.len() + self.dialogs.len() + 2;
        let limit = self.config.max_transactions;
        used > limit
            || (used + self.transactions.len() > limit
                && used
                    + self
                        .transactions
                        .iter()
                        .filter(|tx| {
                            tx.key.method == "INVITE"
                                && tx.refresh.is_none()
                                && tx.last_status.is_none_or(|s| s < 200)
                        })
                        .count()
                    > limit)
    }
    /// Enable only bodyless, non-refreshing UPDATE from this fixed UDP PBX on
    /// an admitted WS/WSS access leg. The host must validate dialog aliases and
    /// flow liveness; this must be configured before native state is created.
    pub fn enable_access_bodyless_update(&mut self, pbx: SocketAddr) -> bool {
        if pbx.port() == 0
            || pbx.ip().is_unspecified()
            || pbx.ip().is_multicast()
            || pbx == self.config.advertised
            || self.media_enabled
            || self.config.alternate.is_some()
            || !self.transactions.is_empty()
            || !self.dialogs.is_empty()
            || (Some(pbx) != self.config.trusted_ingress && Some(pbx) != self.config.upstream)
            || self
                .access_update_pbx
                .is_some_and(|existing| existing != pbx)
        {
            return false;
        }
        self.access_update_pbx = Some(pbx);
        true
    }
    /// Authorize an operator-approved URI user for this engine's fixed domains.
    /// This is host configuration, not an identity check or a guest capability.
    pub fn authorize_uri_user(&mut self, user: &str) -> bool {
        let bytes = user.as_bytes();
        if bytes.is_empty()
            || bytes.len() > 64
            || !bytes[0].is_ascii_alphanumeric()
            || !bytes[bytes.len() - 1].is_ascii_alphanumeric()
            || !bytes
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(b))
        {
            return false;
        }
        if self.trusted_uri_users.iter().any(|alias| alias == user) {
            return true;
        }
        if self.trusted_uri_users.len() >= 1024 {
            return false;
        }
        self.trusted_uri_users.push(user.to_owned());
        true
    }
    fn branch(&self, id: TransactionId) -> String {
        format!("z9hG4bK-ksip-{:016x}-{:016x}", self.branch_prefix, id.0)
    }
    fn proxy_uri(&self) -> String {
        format!("sip:{};lr", self.config.advertised)
    }
    fn expire_dialogs(&mut self, now: u64) -> Vec<Action> {
        let mut actions = Vec::new();
        let stream = &mut self.dialog_events;
        self.dialogs.retain(|d| {
            if now < d.expires {
                return true;
            }
            if let (Some(stream), Some(event)) = (stream.as_mut(), d.event) {
                stream.record(
                    event,
                    dialog_events::Kind::Ended(dialog_events::EndReason::Expired),
                    now,
                );
            }
            if d.media {
                actions.push(dialog_delete(d));
            }
            false
        });
        actions
    }
    /// Admit one initial INVITE only after the host verifies its current source binding.
    pub fn receive_registered(
        &mut self,
        message: Message,
        peer: SocketAddr,
        admission: RegisteredAdmission,
        now: u64,
    ) -> Outcome {
        self.receive_registered_inner(message, peer, admission, None, now)
    }
    /// Admit the NAT profile only with a native registrar's current proof.
    pub fn receive_registered_received(
        &mut self,
        message: Message,
        proof: ReceivedUdpProof,
        now: u64,
    ) -> Outcome {
        if proof.generation != self.active_generation {
            return handled(vec![]);
        }
        self.receive_registered_inner(
            message,
            proof.source,
            proof.admission.clone(),
            Some(proof),
            now,
        )
    }
    fn receive_registered_inner(
        &mut self,
        message: Message,
        peer: SocketAddr,
        admission: RegisteredAdmission,
        proof: Option<ReceivedUdpProof>,
        now: u64,
    ) -> Outcome {
        if self.endpoint_for_peer(peer) != flow::Endpoint::Udp(peer) {
            return handled(vec![]);
        }
        if self
            .cluster_hop
            .as_ref()
            .is_some_and(|state| state.reject_raw(peer))
        {
            return handled(vec![]);
        }
        if self.media_enabled {
            return handled(vec![]);
        }
        let valid = (if proof.is_some() {
            message.location_invite_received(&self.config.domain, peer)
        } else {
            message.location_invite(&self.config.domain, peer)
        })
        .ok()
        .is_some_and(|fields| {
            fields.source_aor == admission.source_aor
                && fields.caller_contact_uri == admission.source_contact
                && fields.recipient_aor == admission.recipient_aor
        });
        if !valid || peer.port() == 0 || peer == self.config.advertised {
            return handled(vec![]);
        }
        let Some(key) = Key::from(&message) else {
            return handled(vec![]);
        };
        let uri = match message.start_line() {
            StartLine::Request { uri, .. } => uri.clone(),
            _ => return handled(vec![]),
        };
        self.request(
            message,
            key,
            peer,
            now,
            "INVITE",
            &uri,
            Some(admission),
            proof,
        )
    }
    /// Abandon pending guest work silently when a previously verified binding is no longer valid.
    pub fn abandon_pending(&mut self, id: TransactionId, revision: u64) {
        if let Some(index) = self.transactions.iter().position(|t| {
            t.id == id
                && t.revision == revision
                && t.admission.is_some()
                && t.forwarded.is_none()
                && t.last_status.is_none()
        }) {
            self.transactions.remove(index);
        }
    }
    /// Commit a freshly resolved contact after host-side binding revalidation.
    #[allow(clippy::too_many_arguments)] // Explicitly separates guest intent, fresh admission, and native resolution.
    pub fn complete_registered(
        &mut self,
        id: TransactionId,
        revision: u64,
        guest_uri: &str,
        current_admission: &RegisteredAdmission,
        destination_uri: &str,
        destination_peer: SocketAddr,
        now: u64,
    ) -> Vec<Action> {
        self.complete_registered_inner(
            id,
            revision,
            guest_uri,
            current_admission,
            destination_uri,
            destination_peer,
            None,
            now,
        )
    }
    /// Commit only if a fresh registrar snapshot equals the admission proof.
    pub fn complete_registered_received(
        &mut self,
        id: TransactionId,
        revision: u64,
        guest_uri: &str,
        proof: &ReceivedUdpProof,
        now: u64,
    ) -> Vec<Action> {
        self.complete_registered_inner(
            id,
            revision,
            guest_uri,
            &proof.admission,
            &proof.destination_uri,
            proof.destination,
            Some(proof),
            now,
        )
    }
    #[allow(clippy::too_many_arguments)]
    fn complete_registered_inner(
        &mut self,
        id: TransactionId,
        revision: u64,
        guest_uri: &str,
        current_admission: &RegisteredAdmission,
        destination_uri: &str,
        destination_peer: SocketAddr,
        proof: Option<&ReceivedUdpProof>,
        now: u64,
    ) -> Vec<Action> {
        let Some(index) = self.transactions.iter().position(|t| {
            t.id == id
                && t.revision == revision
                && t.admission.is_some()
                && t.forwarded.is_none()
                && t.last_status.is_none()
        }) else {
            return vec![];
        };
        if self.transactions[index].source_endpoint
            != flow::Endpoint::Udp(self.transactions[index].source)
            || self.endpoint_for_peer(destination_peer) != flow::Endpoint::Udp(destination_peer)
        {
            return vec![];
        }
        if self.transactions[index].admission.as_ref() != Some(current_admission)
            || self.transactions[index].received_proof.as_ref() != proof
            || proof.is_some_and(|proof| {
                proof.generation != self.transactions[index].generation
                    || proof.source != self.transactions[index].source
            })
        {
            self.transactions.remove(index);
            return vec![];
        }
        if now >= self.transactions[index].deadline {
            return self.complete_route(id, revision, RouteDecision::Failed, now);
        }
        let tx = &self.transactions[index];
        let valid = (if proof.is_some() {
            tx.original
                .location_invite_received(&self.config.domain, tx.source)
        } else {
            tx.original.location_invite(&self.config.domain, tx.source)
        })
        .ok()
        .is_some_and(|fields| {
            if !ksip_sip::valid_location_target(guest_uri, fields.recipient_user) {
                return false;
            }
            let Some(rest) = destination_uri.strip_prefix("sip:") else {
                return false;
            };
            let (authority, transport) = rest
                .split_once(';')
                .map_or((rest, None), |(a, p)| (a, Some(p)));
            if transport.is_some_and(|p| !p.eq_ignore_ascii_case("transport=udp")) {
                return false;
            }
            let Some((user, host)) = authority.split_once('@') else {
                return false;
            };
            let Some(contact_peer) = host.parse::<SocketAddr>().ok() else {
                return false;
            };
            let unicast = |p: SocketAddr| {
                p.port() != 0
                    && match p.ip() {
                        std::net::IpAddr::V4(ip) => {
                            !ip.is_unspecified() && !ip.is_multicast() && !ip.is_broadcast()
                        }
                        std::net::IpAddr::V6(ip) => !ip.is_unspecified() && !ip.is_multicast(),
                    }
            };
            user == fields.recipient_user
                && unicast(contact_peer)
                && unicast(destination_peer)
                && (proof.is_some() || contact_peer == destination_peer)
        });
        if !valid || destination_peer.port() == 0 || destination_peer == self.config.advertised {
            return self.complete_route(
                id,
                revision,
                RouteDecision::Reply {
                    status: 403,
                    reason: "Forbidden".into(),
                },
                now,
            );
        }
        let route = self.proxy_uri();
        let tx = &mut self.transactions[index];
        let Ok(forwarded) = tx.original.forward_request(
            &self.config.advertised.to_string(),
            &tx.branch,
            Some(destination_uri),
            Some(&route),
        ) else {
            return self.complete_route(id, revision, RouteDecision::Failed, now);
        };
        tx.destination = Some(destination_peer);
        tx.destination_endpoint = Some(flow::Endpoint::Udp(destination_peer));
        tx.forwarded = Some(forwarded.clone());
        tx.revision = tx.revision.saturating_add(1);
        tx.retransmit = Some(now.saturating_add(T1));
        vec![send(destination_peer, &forwarded)]
    }
    /// Select the generation pinned by subsequently admitted initial transactions.
    pub fn set_active_generation(&mut self, id: u64) {
        self.active_generation = id;
    }
    /// Permit a serial fork to try its fixed alternate after a matched 408 or 500.
    /// Silent timeouts remain ineligible because the upstream outcome is ambiguous.
    pub fn enable_serial_failure_retry(&mut self) -> bool {
        if self.consultation_affinity
            || self.media_enabled
            || !self.transactions.is_empty()
            || !self.dialogs.is_empty()
            || !self.forks.is_empty()
            || self.config.max_transactions < 2
            || self.config.trusted_ingress.is_none()
            || self.config.upstream.is_none()
            || !self.config.alternate.is_some_and(|alternate| {
                Some(alternate) != self.config.upstream
                    && Some(alternate) != self.config.trusted_ingress
                    && alternate != self.config.advertised
                    && alternate.port() != 0
            })
            || self.registered_web.is_some()
            || self.cluster_hop.is_some()
            || !self.reliable_endpoints.is_empty()
        {
            return false;
        }
        self.serial_failure_retry = true;
        true
    }
    /// Enable the narrow media path before any transaction or dialog exists.
    pub fn enable_media(&mut self) -> bool {
        if !self.transactions.is_empty()
            || !self.dialogs.is_empty()
            || self.config.alternate.is_some()
            || self.config.trusted_ingress.is_none()
            || self.config.upstream.is_none()
        {
            return false;
        }
        self.media_enabled = true;
        true
    }
    /// Only for an operator-approved pair of direct UDP endpoints. Ordinary
    /// media admission cannot authorize a fork or a downstream proxy.
    pub fn enable_fork_media(&mut self) -> bool {
        if self.serial_failure_retry
            || self.media_enabled
            || !self.transactions.is_empty()
            || !self.dialogs.is_empty()
            || !self.forks.is_empty()
            || self.config.max_transactions < 2
            || self.config.trusted_ingress.is_none()
            || self.config.upstream.is_none()
            || self.config.alternate.is_none()
            || self.cluster_hop.is_some()
            || !self.reliable_endpoints.is_empty()
        {
            return false;
        }
        self.media_enabled = true;
        self.fork_media_enabled = true;
        true
    }

    /// Classify work by native ownership, independently of whether the
    /// specific effect is still current. The host must check both.
    pub fn fork_media_work(&self, work: &MediaWork) -> bool {
        // A stale cleanup or answer must not be reclassified as ordinary
        // work after the parent slot has been released. Plain effects use
        // the transaction ID which generated their own Via branch.
        work.seal_branch
            || self
                .fork_media_ownership
                .owns_operation(work.id, work.generation)
            || (self.fork_media_enabled && work.relay_branch != self.branch(work.id))
    }

    /// The branch transaction that owns this work. A reused SIP identifier
    /// alone cannot authorize any action on a previous transaction.
    pub fn fork_media_parent(&self, work: &MediaWork) -> Option<TransactionId> {
        if work.phase == MediaPhase::Delete {
            return self.fork_media_cleanup_parent(work);
        }
        let tx = self.transactions.iter().find(|tx| {
            tx.generation == work.generation
                && tx.branch == work.relay_branch
                && tx.key.call_id == work.call_id
                && tx.key.from_tag.as_ref() == Some(&work.from_tag)
                && self.fork_media_ownership.contains(tx.id, tx.generation)
        })?;
        match work.phase {
            MediaPhase::Offer if work.id == tx.id && work.to_tag.is_none() => Some(tx.id),
            MediaPhase::Answer
                if tx.fork_answers.iter().any(|answer| {
                    answer.id == work.id && Some(&answer.tag) == work.to_tag.as_ref()
                }) =>
            {
                Some(tx.id)
            }
            _ => None,
        }
    }
    /// Return the distinct generations still referenced by transactions or dialogs.
    pub fn live_generations(&self) -> Vec<u64> {
        let mut generations: Vec<_> = self
            .transactions
            .iter()
            .map(|t| t.generation)
            .chain(self.dialogs.iter().map(|d| d.generation))
            .collect();
        generations.sort_unstable();
        generations.dedup();
        generations
    }
    /// Read the immutable generation of a live transaction.
    pub fn transaction_generation(&self, id: TransactionId) -> Option<u64> {
        self.transactions
            .iter()
            .rfind(|t| t.id == id)
            .map(|t| t.generation)
    }

    /// Time still authorized for this revision's trusted initial INVITE policy.
    /// Both active calls and queued work lose authority at a native transition.
    pub fn external_route_remaining(
        &self,
        id: TransactionId,
        revision: u64,
        generation: u64,
        now: u64,
    ) -> Option<u64> {
        self.transactions
            .iter()
            .find(|t| {
                t.id == id
                    && t.revision == revision
                    && t.generation == generation
                    && Some(t.source) == self.config.trusted_ingress
                    && t.key.method == "INVITE"
                    && t.admission.is_none()
                    && t.refresh.is_none()
                    && !t.reserved
                    && t.forwarded.is_none()
                    && t.last_status.is_none()
                    && !t.cancel_pending
                    && t.operation_deadline.is_none()
                    && !t.relay_attempted
                    && now < t.deadline
            })
            .map(|t| t.deadline - now)
    }

    /// Check one native transaction and the dialogs it originated. Callers
    /// must select the owning engine/flow and advance its timers first.
    pub fn transaction_or_dialog_live(&self, id: TransactionId, generation: u64, now: u64) -> bool {
        self.transactions
            .iter()
            .any(|tx| tx.id == id && tx.generation == generation)
            || self.dialogs.iter().any(|dialog| {
                dialog.media_id == id && dialog.generation == generation && now < dialog.expires
            })
    }

    /// Snapshot retained native ownership after the caller advances timers.
    /// Worker queues and other engines must be checked separately by the host.
    pub fn quiescence_snapshot(&self) -> QuiescenceSnapshot {
        QuiescenceSnapshot {
            transactions: self.transactions.len(),
            dialogs: self.dialogs.len(),
            fork_groups: self.forks.len(),
            fork_media_reservations: self.fork_media_ownership.len(),
            pending_media: self
                .transactions
                .iter()
                .map(|tx| {
                    usize::from(tx.media_pending.is_some())
                        + tx.fork_answers
                            .iter()
                            .filter(|a| a.deadline().is_some())
                            .count()
                })
                .sum(),
        }
    }
    /// Select an explicitly configured next hop for an unchanged pending initial
    /// transaction. The caller owns any reservation and must release it if the
    /// subsequent completion does not start a branch.
    pub fn select_dispatch_destination(
        &mut self,
        id: TransactionId,
        revision: u64,
        destination: SocketAddr,
        now: u64,
    ) -> bool {
        if self.config.upstream != Some(destination) && self.config.alternate != Some(destination) {
            return false;
        }
        let Some(tx) = self.transactions.iter_mut().find(|tx| {
            tx.id == id
                && tx.revision == revision
                && Some(tx.source) == self.config.trusted_ingress
                && tx.admission.is_none()
                && tx.forwarded.is_none()
                && tx.last_status.is_none()
                && tx.operation_deadline.is_none()
                && !tx.cancel_pending
                && !tx.reserved
                && now < tx.deadline
        }) else {
            return false;
        };
        tx.destination = Some(destination);
        tx.destination_endpoint = Some(flow::Endpoint::Udp(destination));
        true
    }
    /// A branch remains charged while its forwarded request has no final reply.
    pub fn dispatch_branch_active(&self, id: TransactionId) -> bool {
        self.transactions.iter().any(|tx| {
            tx.id == id && tx.forwarded.is_some() && tx.last_status.is_none_or(|s| s < 200)
        })
    }
    /// Fail the first locally rejected send. Do not use after any successful
    /// send: delivery is then uncertain and normal transaction timers apply.
    /// Grouped branches require their own final-response aggregation.
    pub fn dispatch_first_send_failed(&mut self, id: TransactionId, now: u64) -> Vec<Action> {
        if self.forks.iter().any(|group| group.contains(id)) {
            return Vec::new();
        }
        let Some(tx) = self
            .transactions
            .iter_mut()
            .find(|tx| tx.id == id && tx.forwarded.is_some() && tx.last_status.is_none())
        else {
            return Vec::new();
        };
        let Some(Action::Send { peer, bytes }) =
            local(&tx.original, tx.source, 503, "Service Unavailable")
        else {
            return Vec::new();
        };
        tx.cached = Some(bytes.clone());
        tx.last_status = Some(503);
        tx.deadline = now.saturating_add(LIFETIME);
        if tx.media_offered && tx.media_to_tag.is_none() {
            // The relay offer already allocated even though the first SIP
            // send was rejected. Retain its identity through the late window.
            tx.media_cleanup_at = Some(tx.deadline);
        }
        tx.retransmit = None;
        tx.revision = tx.revision.saturating_add(1);
        if tx.key.method == "INVITE" && !tx.source_reliable {
            tx.server_retransmit = Some(now.saturating_add(T1));
        }
        vec![Action::Send { peer, bytes }]
    }
    /// Read the immutable original request URI for host-side capability checks.
    pub fn transaction_request_uri(&self, id: TransactionId) -> Option<&str> {
        match self
            .transactions
            .iter()
            .find(|t| t.id == id)?
            .original
            .start_line()
        {
            StartLine::Request { uri, .. } => Some(uri),
            StartLine::Response { .. } => None,
        }
    }
    /// Complete an offer or answer only for the still-current staged media event.
    /// The trusted host must pass SDP validated by the fixed-peer media client.
    pub fn complete_media(
        &mut self,
        id: TransactionId,
        revision: u64,
        generation: u64,
        phase: MediaPhase,
        result: Result<Vec<u8>, ()>,
        now: u64,
    ) -> Vec<Action> {
        if phase == MediaPhase::Delete {
            if let Some(parent) =
                self.fork_media_ownership
                    .finish(id, revision, generation, result.is_ok())
                && result.is_ok()
                && !self.fork_media_ownership.release(parent, generation)
                && let Some(base) = self
                    .fork_media_ownership
                    .issue_base_if_ready(parent, generation)
            {
                return vec![Action::Media(base)];
            }
            return Vec::new();
        }
        if phase == MediaPhase::Answer && self.fork_media_ownership.owns_operation(id, generation) {
            return self.finish_fork_answer(id, revision, generation, result, now, false);
        }
        let fork_offer =
            phase == MediaPhase::Offer && self.forks.iter().any(|group| group.contains(id));
        let Some(tx) = self
            .transactions
            .iter_mut()
            .find(|t| t.id == id && t.revision == revision && t.generation == generation)
        else {
            return vec![];
        };
        let Some(pending) = tx.media_pending.as_ref() else {
            return vec![];
        };
        if pending.phase != phase || now >= pending.deadline {
            return vec![];
        }
        if tx.delayed.is_some() {
            return delayed::finish(tx, &mut self.dialogs, &mut self.dialog_events, result, now);
        }
        let pending = tx.media_pending.take().expect("checked pending media");
        let response_status = match pending.message.start_line() {
            StartLine::Response { status, .. } => Some(*status),
            _ => None,
        };
        tx.revision = tx.revision.saturating_add(1);
        let rewritten = result
            .ok()
            .and_then(|body| pending.message.with_sdp_body(&body).ok());
        if let Some(message) = rewritten {
            if phase == MediaPhase::Offer {
                tx.media_offered = true;
                tx.forwarded = Some(message.clone());
                tx.retransmit = (!tx.egress_reliable()).then_some(now.saturating_add(T1));
            } else if phase == MediaPhase::Answer {
                tx.cached = Some(message.serialize());
                if let Some(dialog) = self.dialogs.iter_mut().find(|d| {
                    d.media_id == id
                        && d.generation == generation
                        && Some(d.callee_tag.as_str()) == tx.media_to_tag.as_deref()
                }) {
                    dialog.media_ready = true;
                    if let Some(stream) = self.dialog_events.as_mut() {
                        dialog.event = stream.confirm(
                            tx.id,
                            tx.generation,
                            now,
                            &dialog.call_id,
                            &dialog.caller_tag,
                            &dialog.callee_tag,
                        );
                    }
                }
            } else {
                return vec![];
            }
            let actions = vec![send(pending.peer, &message)];
            if phase == MediaPhase::Answer
                && let Some(status) = response_status
                && self.forks.iter().any(|group| group.contains(id))
            {
                let mut actions = self
                    .fork_response(id, status, handled(actions), now, false)
                    .actions;
                self.ticket_fork_cleanups(&mut actions);
                return actions;
            }
            return actions;
        }
        tx.media_failed = true;
        if fork_offer {
            // The staged INVITE was never emitted, even if the relay result is
            // indeterminate. Its exact branch can be sealed before deletion.
            tx.forwarded = None;
        }
        let mut actions = vec![Action::MediaFailure {
            id,
            revision: tx.revision,
            phase,
        }];
        if phase == MediaPhase::Offer {
            if let Some(Action::Send { peer, bytes }) =
                local(&tx.original, tx.source, 500, "Server Internal Error")
            {
                tx.cached = Some(bytes.clone());
                tx.last_status = Some(500);
                tx.deadline = now.saturating_add(LIFETIME);
                tx.server_retransmit = (!tx.source_reliable).then_some(now.saturating_add(T1));
                actions.push(Action::Send { peer, bytes });
            }
            if !tx.media_deleted
                && let Some(Action::Media(mut delete)) =
                    media_work(tx, MediaPhase::Delete, &tx.original, tx.source)
            {
                tx.media_deleted = true;
                delete.seal_branch = fork_offer;
                actions.push(Action::Media(delete));
            }
        } else {
            tx.cached = None;
        }
        if fork_offer
            && let Some(position) = actions
                .iter()
                .position(|action| matches!(action, Action::Send { .. }))
        {
            let response = actions.remove(position);
            actions.extend(
                self.fork_response(id, 500, handled(vec![response]), now, false)
                    .actions,
            );
        }
        self.ticket_fork_cleanups(&mut actions);
        actions
    }
    /// State-only fence for queued media jobs; advance the clock with `tick` first.
    pub fn media_pending(
        &self,
        id: TransactionId,
        revision: u64,
        generation: u64,
        phase: MediaPhase,
    ) -> bool {
        self.transactions.iter().any(|tx| {
            (phase == MediaPhase::Answer
                && tx.generation == generation
                && revision == 1
                && tx
                    .fork_answers
                    .iter()
                    .any(|a| a.id == id && a.deadline().is_some()))
                || tx.id == id
                    && tx.revision == revision
                    && tx.generation == generation
                    && tx.media_pending.as_ref().is_some_and(|p| p.phase == phase)
        })
    }

    /// Verify the complete native work item before a host admits an effect.
    /// Call `tick` before this check; the deadline is checked again here.
    pub fn media_work_current(&self, work: &MediaWork, now: u64) -> bool {
        self.transactions.iter().any(|tx| {
            if work.phase == MediaPhase::Answer
                && tx.generation == work.generation
                && tx.fork_answers.iter().any(|a| a.current(tx, work, now))
            {
                return true;
            }
            if tx.id != work.id || tx.revision != work.revision || tx.generation != work.generation
            {
                return false;
            }
            let Some(pending) = tx.media_pending.as_ref() else {
                return false;
            };
            if pending.phase != work.phase || now >= pending.deadline {
                return false;
            }
            if tx.delayed.is_some() {
                return now < tx.deadline
                    && fork_media_ownership::same_work(work, &delayed::work(tx, pending));
            }
            let expected = match work.phase {
                MediaPhase::Offer => media_work(tx, work.phase, &tx.original, tx.source),
                MediaPhase::Answer => tx
                    .destination
                    .and_then(|peer| media_work(tx, work.phase, &pending.message, peer)),
                MediaPhase::Delete => None,
            };
            matches!(expected, Some(Action::Media(expected))
                if expected.id == work.id && expected.revision == work.revision
                    && expected.generation == work.generation && expected.phase == work.phase
                    && expected.call_id == work.call_id && expected.from_tag == work.from_tag
                    && expected.relay_branch == work.relay_branch && expected.to_tag == work.to_tag
                    && expected.seal_branch == work.seal_branch
                    && expected.sdp == work.sdp && expected.source_ip == work.source_ip)
        })
    }

    /// Recheck a sealed ticket, or the narrowly scoped unsent marker, before
    /// host-side cleanup. Sent branches seal only after native retention.
    pub fn media_unsent_fork_cleanup_current(&self, work: &MediaWork) -> bool {
        if work.phase != MediaPhase::Delete || !work.seal_branch {
            return false;
        }
        if self.fork_media_ownership.current(work) {
            return true;
        }
        self.forks.iter().any(|group| group.contains(work.id))
            && self.transactions.iter().any(|tx| {
                tx.id == work.id && tx.revision == work.revision && tx.generation == work.generation
                    && tx.forwarded.is_none() && tx.media_pending.is_none() && tx.media_deleted
                    && matches!(media_work(tx, MediaPhase::Delete, &tx.original, tx.source), Some(Action::Media(expected))
                        if expected.id == work.id && expected.revision == work.revision
                            && expected.generation == work.generation && expected.call_id == work.call_id
                            && expected.from_tag == work.from_tag && expected.to_tag == work.to_tag
                            && expected.relay_branch == work.relay_branch && expected.sdp == work.sdp
                            && expected.source_ip == work.source_ip)
            })
    }

    /// Parent transaction associated with an exact pending cleanup ticket.
    pub fn fork_media_cleanup_parent(&self, work: &MediaWork) -> Option<TransactionId> {
        self.fork_media_ownership.parent(work)
    }

    /// Verify a tagged or branch-wide pending cleanup ticket exactly.
    pub fn fork_media_cleanup_current(&self, work: &MediaWork) -> bool {
        self.fork_media_ownership.current(work)
    }

    fn ticket_fork_cleanups(&mut self, actions: &mut [Action]) {
        for action in actions.iter_mut() {
            let Action::Media(work) = action else {
                continue;
            };
            if work.phase != MediaPhase::Delete || self.fork_media_ownership.current(work) {
                continue;
            }
            let parent = work.id;
            let revision = work.revision;
            let generation = work.generation;
            if !work.seal_branch {
                if !self.fork_media_ownership.contains(parent, generation) {
                    continue;
                }
                let Some(id) = self.fork_media_ownership.cleanup_id(
                    parent,
                    generation,
                    work.to_tag.as_deref(),
                ) else {
                    *action = Action::MediaFailure {
                        id: parent,
                        revision,
                        phase: MediaPhase::Delete,
                    };
                    continue;
                };
                let mut ticket = work.clone();
                ticket.id = id;
                ticket.revision = 1;
                if self.fork_media_ownership.issue(parent, ticket.clone()) {
                    *action = Action::Media(ticket);
                } else {
                    *action = Action::MediaFailure {
                        id: parent,
                        revision,
                        phase: MediaPhase::Delete,
                    };
                }
                continue;
            }
            if !self.media_unsent_fork_cleanup_current(work)
                || !self.fork_media_ownership.seal(parent, generation)
            {
                *action = Action::MediaFailure {
                    id: parent,
                    revision,
                    phase: MediaPhase::Delete,
                };
                continue;
            }
            let Some(id) = self
                .fork_media_ownership
                .cleanup_id(parent, generation, None)
            else {
                *action = Action::MediaFailure {
                    id: parent,
                    revision,
                    phase: MediaPhase::Delete,
                };
                continue;
            };
            let mut ticket = work.clone();
            ticket.id = id;
            ticket.revision = 1;
            if self.fork_media_ownership.issue(parent, ticket.clone()) {
                *action = Action::Media(ticket);
            } else {
                *action = Action::MediaFailure {
                    id: parent,
                    revision,
                    phase: MediaPhase::Delete,
                };
            }
        }
    }
    /// Reserve the sole recovery dispatch after the host classifies an eligible
    /// runtime failure and confirms an equivalent security policy. This method
    /// does not itself classify guest failures or approve a fallback component.
    pub fn begin_recovery(
        &mut self,
        id: TransactionId,
        revision: u64,
        generation: u64,
        now: u64,
    ) -> Option<Action> {
        if self.config.alternate.is_some() || self.forks.iter().any(|g| g.contains(id)) {
            return None;
        }
        let tx = self.transactions.iter_mut().find(|t| t.id == id)?;
        if tx.revision != revision
            || tx.generation != generation
            || now >= tx.deadline
            || Some(tx.source) != self.config.trusted_ingress
            || tx.key.method != "INVITE"
            || tx.admission.is_some()
            || tx.refresh.is_some()
            || tx.reserved
            || tx.forwarded.is_some()
            || tx.last_status.is_some()
            || tx.cancel_pending
            || tx.recovery_attempted
            || tx.relay_attempted
            || tx.operation_attempted
        {
            return None;
        }
        let next_revision = tx.revision.checked_add(1)?;
        tx.recovery_attempted = true;
        tx.revision = next_revision;
        Some(Action::Route {
            id,
            revision: next_revision,
            message: tx.original.clone(),
            peer: tx.source,
            admission: None,
        })
    }
    /// Reserve one bounded pre-effect operation. The host owns I/O, quotas and cancellation.
    pub fn begin_operation(
        &mut self,
        id: TransactionId,
        revision: u64,
        generation: u64,
        now: u64,
        timeout_ms: u64,
    ) -> Option<u64> {
        if timeout_ms == 0
            || self.config.alternate.is_some()
            || self.forks.iter().any(|g| g.contains(id))
        {
            return None;
        }
        let tx = self.transactions.iter_mut().find(|t| t.id == id)?;
        if tx.revision != revision
            || tx.generation != generation
            || now >= tx.deadline
            || Some(tx.source) != self.config.trusted_ingress
            || tx.key.method != "INVITE"
            || tx.admission.is_some()
            || tx.refresh.is_some()
            || tx.reserved
            || tx.forwarded.is_some()
            || tx.last_status.is_some()
            || tx.cancel_pending
            || tx.recovery_attempted
            || tx.relay_attempted
            || tx.operation_attempted
        {
            return None;
        }
        let next = tx.revision.checked_add(1)?;
        tx.operation_attempted = true;
        tx.operation_deadline = Some(now.saturating_add(timeout_ms.min(2000)).min(tx.deadline));
        tx.revision = next;
        Some(next)
    }
    /// Consume the pending operation once and resume its original pinned request.
    pub fn finish_operation(
        &mut self,
        id: TransactionId,
        revision: u64,
        generation: u64,
        now: u64,
    ) -> Option<Action> {
        let tx = self.transactions.iter_mut().find(|t| t.id == id)?;
        if tx.revision != revision
            || tx.generation != generation
            || tx.operation_deadline.is_none_or(|deadline| now >= deadline)
            || now >= tx.deadline
            || tx.cancel_pending
            || tx.last_status.is_some()
        {
            return None;
        }
        let next = tx.revision.checked_add(1)?;
        tx.operation_deadline = None;
        tx.revision = next;
        Some(Action::Route {
            id,
            revision: next,
            message: tx.original.clone(),
            peer: tx.source,
            admission: None,
        })
    }
    /// State-only check; callers must advance the engine clock with `tick` before polling.
    pub fn operation_pending(&self, id: TransactionId, revision: u64, generation: u64) -> bool {
        self.transactions.iter().any(|tx| {
            tx.id == id
                && tx.revision == revision
                && tx.generation == generation
                && tx.operation_deadline.is_some()
        })
    }
    fn dialog_destination(
        &self,
        key: &Key,
        to_tag: Option<&str>,
        source: SocketAddr,
        uri: &str,
        now: u64,
    ) -> Option<(SocketAddr, u64)> {
        self.dialog_for_request(key, to_tag, source, uri, now)
            .map(|dialog| (dialog.endpoints_from(source).1.peer(), dialog.generation))
    }
    fn successful_dialog_ack_target(
        &self,
        dialog: &Dialog,
        key: &Key,
        source: SocketAddr,
        now: u64,
    ) -> Option<String> {
        let from_caller = source == dialog.caller;
        let accepted = if from_caller {
            dialog.caller_accepted_cseq
        } else {
            dialog.callee_accepted_cseq
        };
        // Keep the latest success for the dialog lifetime. Older successes are
        // eligible only while their bounded native transaction is retained.
        let retained = self.transactions.iter().find(|tx| {
            (tx.has_refresh() || (from_caller && tx.cached_id() == dialog.media_id))
                && tx.source_endpoint == dialog.endpoints_from(source).0
                && tx.key.cseq == key.cseq
                && now < tx.deadline
                && tx.last_status.is_some_and(|s| (200..300).contains(&s))
                && (tx.refresh.as_ref().is_some_and(|refresh| {
                    refresh.matches(dialog) && refresh.initiator_is_caller == from_caller
                }) || (from_caller && tx.id == dialog.media_id && tx.refresh.is_none()))
        });
        if let Some(tx) = retained {
            let response = tx
                .cached
                .as_ref()
                .and_then(|bytes| Message::parse_datagram(bytes, &ParseLimits::default()).ok());
            if let Some(response) = response
                && response.transaction_fields().is_ok_and(|fields| {
                    if from_caller {
                        fields.from_tag == Some(dialog.caller_tag.as_str())
                            && fields.to_tag == Some(dialog.callee_tag.as_str())
                    } else {
                        fields.from_tag == Some(dialog.callee_tag.as_str())
                            && fields.to_tag == Some(dialog.caller_tag.as_str())
                    }
                })
            {
                return contact_target(&response);
            }
        }
        (accepted == Some(key.cseq)).then(|| {
            if from_caller {
                dialog.callee_target.clone()
            } else {
                dialog.caller_target.clone()
            }
        })
    }
    fn non2xx_ack_matches(
        &self,
        key: &Key,
        to_tag: Option<&str>,
        endpoint: flow::Endpoint,
        now: u64,
    ) -> bool {
        let Some(to_tag) = to_tag else {
            return false;
        };
        let call = slot::fingerprint(&key.call_id);
        self.transactions.iter().any(|tx| {
            if !tx.may_match(call)
                || tx.source_endpoint != endpoint
                || tx.key.method != "INVITE"
                || !key.matches_invite(&tx.key)
                || now >= tx.deadline
            {
                return false;
            }
            let cached = if let Some(group) = self.forks.iter().find(|g| g.primary == tx.id) {
                if !group.complete || group.accepted {
                    return false;
                }
                group.cached.as_ref()
            } else {
                if !tx.last_status.is_some_and(|s| s >= 300) {
                    return false;
                }
                tx.cached.as_ref()
            };
            cached
                .and_then(|bytes| Message::parse_datagram(bytes, &ParseLimits::default()).ok())
                .is_some_and(|m| m.transaction_fields().ok().and_then(|f| f.to_tag) == Some(to_tag))
        })
    }
    fn dialog_for_request(
        &self,
        key: &Key,
        to_tag: Option<&str>,
        source: SocketAddr,
        uri: &str,
        now: u64,
    ) -> Option<&Dialog> {
        self.dialogs.iter().find(|d| {
            d.call_id == key.call_id
                && !(d.media && !d.media_ready)
                && ((source == d.caller
                    && key.from_tag.as_deref() == Some(&d.caller_tag)
                    && to_tag == Some(&d.callee_tag)
                    && (key.method == "ACK" || uri == d.callee_target))
                    || (source == d.peer
                        && key.from_tag.as_deref() == Some(&d.callee_tag)
                        && to_tag == Some(&d.caller_tag)
                        && (key.method == "ACK" || uri == d.caller_target)))
                && (key.method != "ACK"
                    || self
                        .successful_dialog_ack_target(d, key, source, now)
                        .is_some_and(|target| target == uri))
        })
    }
    /// Identify traffic associated with existing native state for ingress admission.
    /// This is not an authorization decision; receive still validates every packet.
    pub fn is_correlated(&self, message: &Message, peer: SocketAddr) -> bool {
        self.is_correlated_endpoint(message, flow::Endpoint::Udp(peer))
    }
    /// Correlation is scoped to the exact previously admitted connection incarnation.
    pub fn is_correlated_endpoint(&self, message: &Message, endpoint: flow::Endpoint) -> bool {
        let peer = endpoint.peer();
        if self.endpoint_for_peer(peer) != endpoint {
            return false;
        }
        let Some(key) = Key::from(message) else {
            return false;
        };
        if !endpoint.accepts_via(&key.transport) {
            return false;
        }
        let call = slot::fingerprint(&key.call_id);
        match message.start_line() {
            StartLine::Response { .. } => self.transactions.iter().rev().any(|t| {
                (t.may_match(call) || t.has_digest())
                    && t.destination_endpoint == Some(endpoint)
                    && (t.digest.as_ref().is_some_and(|d| d.challenge == *message)
                        || (t.branch == key.branch
                            && t.key.call_id == key.call_id
                            && t.forwarded
                                .as_ref()
                                .and_then(|m| m.transaction_fields().ok())
                                .is_some_and(|f| f.cseq_number == key.cseq)
                            && t.key.from_tag == key.from_tag))
            }),
            StartLine::Request { method, uri } => {
                self.transactions.iter().rev().any(|t| {
                    t.may_match(call)
                        && t.source == peer
                        && (t.key == key
                            || (matches!(method.as_str(), "ACK" | "CANCEL")
                                && t.key.method == "INVITE"
                                && key.matches_invite(&t.key)))
                }) || (method == "ACK"
                    && self.delayed_enabled
                    && self.delayed_dialog(&key, message, peer, uri).is_some())
                    || (method == "UPDATE"
                        && self
                            .access_update_route(message, &key, peer, 0)
                            .is_some_and(|route| route.target == *uri))
                    || (method == "PRACK" && self.prack_route(message, &key, peer, 0).is_some())
                    || ((matches!(method.as_str(), "ACK" | "BYE" | "INVITE")
                        || (self.transfer_enabled
                            && matches!(method.as_str(), "REFER" | "NOTIFY")))
                        && self
                            .dialog_destination(
                                &key,
                                message.transaction_fields().ok().and_then(|f| f.to_tag),
                                peer,
                                uri,
                                0,
                            )
                            .is_some())
            }
        }
    }

    /// Accept a parsed datagram at a monotonic time in milliseconds.
    pub fn receive(&mut self, message: Message, peer: SocketAddr, now: u64) -> Outcome {
        if self.endpoint_for_peer(peer) != flow::Endpoint::Udp(peer) {
            return unhandled();
        }
        if !message
            .transaction_fields()
            .is_ok_and(|fields| fields.via.transport.eq_ignore_ascii_case("UDP"))
        {
            return unhandled();
        }
        self.receive_transport(message, peer, now)
    }
    /// Receive on a reliable flow whose ownership and peer admission are checked by the host.
    pub fn receive_stream(
        &mut self,
        message: Message,
        peer: SocketAddr,
        now: u64,
        tls: bool,
    ) -> Outcome {
        if self.endpoint_for_peer(peer) != flow::Endpoint::Udp(peer) {
            return unhandled();
        }
        let expected = if tls { "TLS" } else { "TCP" };
        if !message
            .transaction_fields()
            .is_ok_and(|fields| fields.via.transport.eq_ignore_ascii_case(expected))
        {
            return unhandled();
        }
        self.receive_transport(message, peer, now)
    }
    /// Bind an established, host-authorized reliable flow to one configured peer.
    /// A peer or flow ID cannot be replaced while native state refers to it.
    pub fn bind_reliable_endpoint(&mut self, endpoint: flow::Endpoint) -> bool {
        let flow::Endpoint::Reliable { peer, id, .. } = endpoint else {
            return false;
        };
        if self.delayed_enabled
            || self.disconnected_endpoints.contains(&endpoint)
            || self.config.alternate.is_some()
            || (Some(peer) != self.config.trusted_ingress && Some(peer) != self.config.upstream)
            || self.reliable_endpoints.len() >= 128
        {
            return false;
        }
        if let Some(existing) = self.reliable_endpoints.iter().find(|e| e.peer() == peer) {
            return *existing == endpoint;
        }
        if self.references_peer(peer)
            || self.reliable_endpoints.iter().any(|e| e.flow() == Some(id))
        {
            return false;
        }
        self.reliable_endpoints.push(endpoint);
        true
    }
    /// Drop a lease only after all transactions and dialogs have released it.
    pub fn release_reliable_endpoint(&mut self, endpoint: flow::Endpoint) -> bool {
        if self.references_endpoint(endpoint) {
            return false;
        }
        let Some(index) = self.reliable_endpoints.iter().position(|e| *e == endpoint) else {
            return false;
        };
        self.reliable_endpoints.swap_remove(index);
        self.disconnected_endpoints
            .retain(|closed| *closed != endpoint);
        true
    }
    pub fn endpoint_for_peer(&self, peer: SocketAddr) -> flow::Endpoint {
        self.reliable_endpoints
            .iter()
            .copied()
            .find(|e| e.peer() == peer)
            .unwrap_or(flow::Endpoint::Udp(peer))
    }
    /// Resolve a native send without ever replacing a pinned reliable flow.
    pub fn resolve_send(&self, peer: SocketAddr, bytes: Vec<u8>) -> flow::Send {
        match self.endpoint_for_peer(peer) {
            flow::Endpoint::Udp(peer) => flow::Send::Datagram { peer, bytes },
            endpoint @ flow::Endpoint::Reliable { .. } => flow::Send::Reliable { endpoint, bytes },
        }
    }
    pub fn references_endpoint(&self, endpoint: flow::Endpoint) -> bool {
        self.transactions
            .iter()
            .any(|tx| tx.source_endpoint == endpoint || tx.destination_endpoint == Some(endpoint))
            || self.dialogs.iter().any(|dialog| {
                dialog.caller_endpoint == endpoint || dialog.peer_endpoint == endpoint
            })
    }
    /// Receive only on the currently pinned connection incarnation and protocol.
    pub fn receive_endpoint(
        &mut self,
        message: Message,
        endpoint: flow::Endpoint,
        now: u64,
    ) -> Outcome {
        let peer = endpoint.peer();
        if self.endpoint_for_peer(peer) != endpoint
            || self.disconnected_endpoints.contains(&endpoint)
        {
            return unhandled();
        }
        if !message
            .transaction_fields()
            .is_ok_and(|fields| endpoint.accepts_via(fields.via.transport))
        {
            return unhandled();
        }
        self.receive_transport(message, peer, now)
    }
    fn receive_transport(&mut self, message: Message, peer: SocketAddr, now: u64) -> Outcome {
        if self
            .cluster_hop
            .as_ref()
            .is_some_and(|state| state.reject_raw(peer))
        {
            return unhandled();
        }
        let mut due = self.expire_dialogs(now);
        let mut outcome = self.receive_inner(message, peer, now);
        due.append(&mut outcome.actions);
        self.ticket_fork_cleanups(&mut due);
        outcome.actions = due;
        outcome
    }
    /// A host must retain a disconnected stream's lease while native state references its peer.
    pub fn references_peer(&self, peer: SocketAddr) -> bool {
        self.transactions
            .iter()
            .any(|tx| tx.source == peer || tx.destination == Some(peer))
            || self
                .dialogs
                .iter()
                .any(|dialog| dialog.caller == peer || dialog.peer == peer)
    }
    fn receive_inner(&mut self, mut message: Message, peer: SocketAddr, now: u64) -> Outcome {
        if Some(peer) != self.config.trusted_ingress
            && Some(peer) != self.config.upstream
            && Some(peer) != self.config.alternate
            && !self
                .transactions
                .iter()
                .any(|t| t.source == peer || t.destination == Some(peer))
            && !self
                .dialogs
                .iter()
                .any(|d| d.caller == peer || d.peer == peer)
        {
            return unhandled();
        }
        let Some(key) = Key::from(&message) else {
            return unhandled();
        };
        if self.consultation_affinity
            && !(matches!(message.start_line(), StartLine::Request { method, .. } if method == "INVITE")
                && message
                    .transaction_fields()
                    .is_ok_and(|fields| fields.to_tag.is_none()))
        {
            // In-dialog requests, ACK, CANCEL and replies never select a peer.
            let _ = message.take_consultation();
        }
        match message.start_line() {
            StartLine::Response { status, .. } => {
                let status = *status;
                if let Some(tx) = self.transactions.iter().find(|t| {
                    t.has_digest()
                        && t.destination == Some(peer)
                        && now < t.deadline
                        && t.digest.as_ref().is_some_and(|d| d.challenge == message)
                }) {
                    let digest = tx.digest.as_ref().expect("checked above");
                    return handled(vec![send(peer, &digest.ack)]);
                }
                if self.forks.is_empty() {
                    return self.response(message, key, peer, now);
                }
                let branch_id = self
                    .transactions
                    .iter()
                    .find(|t| {
                        t.destination == Some(peer)
                            && t.branch == key.branch
                            && t.key.call_id == key.call_id
                            && t.forwarded
                                .as_ref()
                                .and_then(|m| m.transaction_fields().ok())
                                .is_some_and(|f| f.cseq_number == key.cseq)
                            && t.key.from_tag == key.from_tag
                    })
                    .map(|t| t.id);
                let is_cancel = key.method == "CANCEL";
                let redirect_authorized = status == 302
                    && key.method == "INVITE"
                    && branch_id.is_some_and(|id| {
                        self.forks
                            .iter()
                            .find(|group| group.primary == id)
                            .is_some_and(|group| {
                                group.redirect_user.as_ref().is_some_and(|user| {
                                    self.transactions
                                        .iter()
                                        .find(|tx| tx.id == group.alternate)
                                        .and_then(|tx| tx.destination)
                                        .is_some_and(|alternate| {
                                            message.authorizes_redirect(user, alternate)
                                        })
                                })
                            })
                    });
                let outcome = self.response(message, key, peer, now);
                if is_cancel {
                    outcome
                } else if let Some(id) = branch_id {
                    self.fork_response_matched(id, status, outcome, now, redirect_authorized)
                } else {
                    outcome
                }
            }
            StartLine::Request { method, uri } => {
                let method = method.clone();
                let uri = uri.clone();
                let fork_id = if method == "CANCEL" && !self.forks.is_empty() {
                    self.transactions
                        .iter()
                        .find(|t| {
                            t.source == peer
                                && t.key.method == "INVITE"
                                && key.matches_invite(&t.key)
                        })
                        .map(|t| t.id)
                } else {
                    None
                };
                let mut outcome = self.request(message, key, peer, now, &method, &uri, None, None);
                if let Some(id) = fork_id {
                    self.fork_cancel(id, now, &mut outcome.actions);
                }
                outcome
            }
        }
    }
    #[allow(clippy::too_many_arguments)] // Explicit routing inputs keep admission separate from parsed wire data.
    fn request(
        &mut self,
        mut message: Message,
        key: Key,
        peer: SocketAddr,
        now: u64,
        method: &str,
        uri: &str,
        admission: Option<RegisteredAdmission>,
        received_proof: Option<ReceivedUdpProof>,
    ) -> Outcome {
        let prack_route = if method == "PRACK" {
            if let Some(existing) = self
                .transactions
                .iter()
                .find(|tx| tx.source == peer && tx.key == key)
            {
                return handled(if existing.original == message && now < existing.deadline {
                    existing
                        .cached
                        .as_ref()
                        .map(|bytes| Action::Send {
                            peer,
                            bytes: bytes.clone(),
                        })
                        .into_iter()
                        .collect()
                } else {
                    vec![]
                });
            }
            let Some(route) = self.prack_route(&message, &key, peer, now) else {
                return handled(vec![]);
            };
            Some(route)
        } else {
            None
        };
        if self.delayed_enabled
            && method == "ACK"
            && let Some(index) = self.delayed_dialog(&key, &message, peer, uri)
        {
            return self.delayed_ack(index, message, key, peer, now);
        }
        if self.media_enabled && method == "UPDATE" {
            return self.reject_media_update(&message, &key, peer, uri, now);
        }
        if self.media_enabled
            && method != "INVITE"
            && !(self.transfer_enabled && method == "NOTIFY")
            && !message.body().is_empty()
        {
            return handled(vec![]);
        }
        let access_route = if method == "UPDATE" {
            if self.access_update_pbx != Some(peer)
                || self.endpoint_for_peer(peer) != flow::Endpoint::Udp(peer)
                || !access_update::bodyless(&message)
            {
                return unhandled();
            }
            if let Some(existing) = self
                .transactions
                .iter()
                .find(|tx| tx.source == peer && tx.key == key)
            {
                if existing.access_update.is_none()
                    || existing.original != message
                    || now >= existing.deadline
                {
                    return handled(vec![]);
                }
                return handled(
                    existing
                        .cached
                        .as_ref()
                        .map(|bytes| Action::Send {
                            peer,
                            bytes: bytes.clone(),
                        })
                        .into_iter()
                        .collect(),
                );
            }
            let Some(route) = self.access_update_route(&message, &key, peer, now) else {
                return handled(vec![]);
            };
            if route.target != uri {
                return handled(vec![]);
            }
            Some(route)
        } else {
            None
        };
        // Duplicate server transaction: replay only the most recent cached response.
        let call = slot::fingerprint(&key.call_id);
        let duplicate = self
            .transactions
            .iter()
            .find(|t| t.may_match(call) && t.source == peer && t.key == key);
        if let Some(tx) = duplicate
            && let Some(group) = self.forks.iter().find(|g| g.primary == tx.id)
        {
            return handled(
                group
                    .cached
                    .as_ref()
                    .map(|b| Action::Send {
                        peer,
                        bytes: b.clone(),
                    })
                    .into_iter()
                    .collect(),
            );
        }
        if let Some(tx) = duplicate {
            return handled(
                tx.cached
                    .as_ref()
                    .map(|b| Action::Send {
                        peer,
                        bytes: b.clone(),
                    })
                    .into_iter()
                    .collect(),
            );
        }
        if method == "CANCEL" {
            if let Some(tx) = self.transactions.iter_mut().find(|t| {
                t.may_match(call)
                    && t.source == peer
                    && t.key.method == "INVITE"
                    && key.matches_invite(&t.key)
            }) {
                let mut actions: Vec<_> = local(&message, peer, 200, "OK").into_iter().collect();
                if tx.last_status.is_none_or(|s| s < 200) {
                    tx.revision = tx.revision.saturating_add(1);
                    tx.operation_deadline = None;
                    if tx
                        .media_pending
                        .as_ref()
                        .is_some_and(|p| p.phase == MediaPhase::Offer)
                    {
                        tx.media_pending = None;
                        tx.forwarded = None;
                        if !tx.media_deleted
                            && let Some(delete) =
                                media_work(tx, MediaPhase::Delete, &tx.original, tx.source)
                        {
                            tx.media_deleted = true;
                            actions.push(delete);
                        }
                    }
                    if tx.forwarded.is_none() {
                        if let Some(Action::Send { bytes, .. }) =
                            local(&tx.original, peer, 487, "Request Terminated")
                        {
                            tx.cached = Some(bytes.clone());
                            tx.last_status = Some(487);
                            tx.deadline = now.saturating_add(LIFETIME);
                            tx.retransmit = None;
                            tx.server_retransmit =
                                (!tx.source_reliable).then_some(now.saturating_add(T1));
                            actions.push(Action::Send { peer, bytes });
                        }
                    } else {
                        tx.cancel_pending = true;
                        if tx.last_status.is_some_and(|s| (100..200).contains(&s))
                            && !tx.cancel_sent
                        {
                            start_cancel(tx, now, &mut actions);
                        }
                    }
                }
                return handled(actions);
            }
            return handled(
                local(&message, peer, 481, "Call/Transaction Does Not Exist")
                    .into_iter()
                    .collect(),
            );
        }
        if method == "ACK" {
            let incoming_tag = message.transaction_fields().ok().and_then(|f| f.to_tag);
            if let Some(group) = self.forks.iter().find(|g| {
                g.complete
                    && !g.accepted
                    && self.transactions.iter().any(|t| {
                        t.id == g.primary && t.source == peer && key.matches_invite(&t.key)
                    })
            }) {
                let cached_tag = group
                    .cached
                    .as_ref()
                    .and_then(|bytes| Message::parse_datagram(bytes, &ParseLimits::default()).ok())
                    .and_then(|m| {
                        m.transaction_fields()
                            .ok()
                            .and_then(|f| f.to_tag.map(str::to_owned))
                    });
                if incoming_tag.is_some()
                    && cached_tag.as_deref() == incoming_tag
                    && let Some(tx) = self.transactions.iter_mut().find(|t| t.id == group.primary)
                {
                    tx.server_retransmit = None;
                }
                return handled(vec![]);
            }
            if let Some(tx) = self.transactions.iter_mut().find(|tx| {
                tx.may_match(call)
                    && tx.source == peer
                    && tx.key.method == "INVITE"
                    && key.matches_invite(&tx.key)
                    && tx.last_status.is_some_and(|s| s >= 300)
                    && incoming_tag.is_some()
                    && tx
                        .cached
                        .as_ref()
                        .and_then(|bytes| {
                            Message::parse_datagram(bytes, &ParseLimits::default()).ok()
                        })
                        .and_then(|m| {
                            m.transaction_fields()
                                .ok()
                                .and_then(|f| f.to_tag.map(str::to_owned))
                        })
                        .as_deref()
                        == incoming_tag
            }) {
                tx.server_retransmit = None;
                if let Some(refresh) = &mut tx.refresh {
                    refresh.awaiting_ack = false;
                }
                return handled(vec![]);
            }
            let tag = message.transaction_fields().ok().and_then(|f| f.to_tag);
            if let Some(dialog) = self.dialog_for_request(&key, tag, peer, uri, now) {
                let endpoints = dialog.endpoints_from(peer);
                let destination = endpoints.1.peer();
                let routes = self
                    .stream_routes
                    .and_then(|config| config.for_endpoints(endpoints.0, endpoints.1));
                let route = self.consume_native_dialog_routes(&message, endpoints, routes);
                let Some(route) = route else {
                    return handled(vec![]);
                };
                let offset = if dialog.caller == peer {
                    dialog.caller_cseq_offset
                } else {
                    0
                };
                let route = if offset == 0 {
                    route
                } else {
                    let Some(route) = key
                        .cseq
                        .checked_add(offset)
                        .and_then(|n| digest_retry::cseq(&route, n))
                    else {
                        return handled(vec![]);
                    };
                    route
                };
                let matching_refresh = self.transactions.iter().position(|tx| {
                    tx.has_refresh()
                        && tx.source == peer
                        && tx.key.cseq == key.cseq
                        && tx.refresh.as_ref().is_some_and(|r| {
                            r.call_id == key.call_id
                                && if r.initiator_is_caller {
                                    key.from_tag.as_deref() == Some(r.caller_tag.as_str())
                                        && tag == Some(r.callee_tag.as_str())
                                } else {
                                    key.from_tag.as_deref() == Some(r.callee_tag.as_str())
                                        && tag == Some(r.caller_tag.as_str())
                                }
                        })
                });
                if self.next_id == u64::MAX {
                    return handled(vec![]);
                }
                let branch = self.branch(TransactionId(self.next_id));
                self.next_id += 1;
                let Ok(forwarded) = route.forward_request_on(
                    &registered_ws::via_address(
                        self.registered_web,
                        self.config.advertised,
                        Some(endpoints.1),
                    )
                    .to_string(),
                    &branch,
                    None,
                    None,
                    self.endpoint_for_peer(destination).via_transport(),
                ) else {
                    return handled(vec![]);
                };
                if let Some(i) = matching_refresh
                    && let Some(refresh) = &mut self.transactions[i].refresh
                {
                    refresh.awaiting_ack = false;
                }
                return handled(vec![send(destination, &forwarded)]);
            }
            return handled(vec![]);
        }
        let consultation = if self.consultation_affinity && method == "INVITE" {
            self.bind_consultation(&mut message, peer, self.active_generation, now)
        } else {
            consultation::Binding::Ordinary
        };
        let tag = message.transaction_fields().ok().and_then(|f| f.to_tag);
        let is_initial = tag.is_none()
            && (Some(peer) == self.config.trusted_ingress || admission.is_some())
            && method == "INVITE"
            && (admission.is_some()
                || user_for(uri, &self.config.domain, &self.trusted_uri_users).is_some());
        let dialog_destination = access_route
            .as_ref()
            .map(|route| (route.destination, route.generation))
            .or_else(|| {
                prack_route
                    .as_ref()
                    .map(|route| (route.destination, route.generation))
            })
            .or_else(|| self.dialog_destination(&key, tag, peer, uri, now));
        let in_dialog = (matches!(method, "BYE" | "INVITE")
            || (self.transfer_enabled && matches!(method, "REFER" | "NOTIFY"))
            || (method == "UPDATE"
                && access_route
                    .as_ref()
                    .is_some_and(|route| route.initial.is_none())))
            && dialog_destination.is_some()
            && !is_initial;
        let early_request = access_route
            .as_ref()
            .is_some_and(|route| route.initial.is_some())
            || prack_route.is_some();
        if !is_initial && !in_dialog && !early_request {
            if method == "INVITE" && tag.is_some() {
                return handled(vec![]);
            }
            return unhandled();
        }
        let mut dialog_route = None;
        if in_dialog {
            let Some(dialog) = self.dialogs.iter().find(|d| {
                d.call_id == key.call_id
                    && ((d.caller == peer
                        && key.from_tag.as_deref() == Some(d.caller_tag.as_str())
                        && tag == Some(d.callee_tag.as_str()))
                        || (d.peer == peer
                            && key.from_tag.as_deref() == Some(d.callee_tag.as_str())
                            && tag == Some(d.caller_tag.as_str())))
            }) else {
                return handled(vec![]);
            };
            let endpoints = dialog.endpoints_from(peer);
            let routes = self
                .stream_routes
                .and_then(|config| config.for_endpoints(endpoints.0, endpoints.1));
            if routes.is_some() || self.registered_web_dialog(endpoints) {
                // Reject the complete route set before IDs, CSeq or refresh
                // state can change. No partial route fallback is permitted.
                let Some(route) = self.consume_native_dialog_routes(&message, endpoints, routes)
                else {
                    return handled(vec![]);
                };
                dialog_route = Some(route);
            }
            let last = if peer == dialog.caller {
                dialog.caller_request_cseq
            } else {
                dialog.callee_request_cseq
            };
            if key.cseq <= last {
                return handled(
                    local(&message, peer, 500, "Server Internal Error")
                        .into_iter()
                        .collect(),
                );
            }
            if dialog.terminating() && matches!(method, "REFER" | "NOTIFY") {
                return handled(
                    local(&message, peer, 481, "Call/Transaction Does Not Exist")
                        .into_iter()
                        .collect(),
                );
            }
            // The peers can hang up independently. Only an overlapping
            // request from the same side conflicts with its pending BYE.
            if method == "BYE"
                && (if peer == dialog.caller {
                    dialog.caller_bye
                } else {
                    dialog.callee_bye
                })
                .is_some()
            {
                return handled(
                    local(&message, peer, 491, "Request Pending")
                        .into_iter()
                        .collect(),
                );
            }
        }
        let mut refresh = None;
        if in_dialog && method == "INVITE" {
            if self.media_enabled {
                return handled(
                    local(&message, peer, 488, "Not Acceptable Here")
                        .into_iter()
                        .collect(),
                );
            }
            let Some(dialog) = self.dialogs.iter().find(|d| {
                d.call_id == key.call_id
                    && ((peer == d.caller
                        && key.from_tag.as_deref() == Some(&d.caller_tag)
                        && tag == Some(d.callee_tag.as_str()))
                        || (peer == d.peer
                            && key.from_tag.as_deref() == Some(&d.callee_tag)
                            && tag == Some(d.caller_tag.as_str())))
            }) else {
                return handled(vec![]);
            };
            if dialog.terminating() {
                return handled(
                    local(&message, peer, 491, "Request Pending")
                        .into_iter()
                        .collect(),
                );
            }
            if self.transactions.iter().any(|t| {
                t.refresh.as_ref().is_some_and(|r| {
                    r.matches(dialog) && (t.last_status.is_none_or(|s| s < 200) || r.awaiting_ack)
                })
            }) {
                return handled(
                    local(&message, peer, 491, "Request Pending")
                        .into_iter()
                        .collect(),
                );
            }
            let from_caller = peer == dialog.caller;
            if key.cseq
                <= if from_caller {
                    dialog.caller_cseq
                } else {
                    dialog.callee_cseq
                }
            {
                return handled(
                    local(&message, peer, 500, "Server Internal Error")
                        .into_iter()
                        .collect(),
                );
            }
            let previous = if from_caller {
                &dialog.caller_target
            } else {
                &dialog.callee_target
            };
            let Some(contact) = contact_target(&message).filter(|c| {
                same_refresh_authority(previous, c) && (!dialog.received_udp || c == previous)
            }) else {
                return handled(
                    local(&message, peer, 488, "Not Acceptable Here")
                        .into_iter()
                        .collect(),
                );
            };
            if message.local_response(100, "Trying").is_err() {
                return handled(vec![]);
            }
            match message.max_forwards() {
                Ok(Some(0)) => {
                    return handled(
                        local(&message, peer, 483, "Too Many Hops")
                            .into_iter()
                            .collect(),
                    );
                }
                Err(_) => return handled(vec![]),
                _ => {}
            }
            refresh = Some(Refresh {
                call_id: dialog.call_id.clone(),
                caller_tag: dialog.caller_tag.clone(),
                callee_tag: dialog.callee_tag.clone(),
                caller: dialog.caller,
                peer: dialog.peer,
                initiator_is_caller: from_caller,
                proposed_contact: contact,
                awaiting_ack: false,
            });
        }
        if is_initial {
            if message.local_response(100, "Trying").is_err() {
                return handled(vec![]);
            }
            if key.from_tag.is_none()
                || tag.is_some()
                || message.header_values("route").next().is_some()
            {
                return handled(
                    local(&message, peer, 400, "Bad Request")
                        .into_iter()
                        .collect(),
                );
            }
            if self.transactions.iter().any(|tx| {
                tx.may_match(call)
                    && tx.source == peer
                    && tx.key.method == "INVITE"
                    && tx.key.call_id == key.call_id
                    && tx.key.from_tag == key.from_tag
                    && tx.key.cseq == key.cseq
            }) {
                return handled(
                    local(&message, peer, 482, "Loop Detected")
                        .into_iter()
                        .collect(),
                );
            }
            match message.max_forwards() {
                Ok(Some(0)) => {
                    return handled(
                        local(&message, peer, 483, "Too Many Hops")
                            .into_iter()
                            .collect(),
                    );
                }
                Err(_) => return handled(vec![]),
                _ => {}
            }
            let own_via = self.config.advertised.to_string();
            if message
                .header_values("via")
                .flat_map(|v| v.split(','))
                .any(|v| {
                    v.split_ascii_whitespace()
                        .nth(1)
                        .and_then(|s| s.split(';').next())
                        .is_some_and(|s| {
                            s.eq_ignore_ascii_case(&own_via)
                                || self.registered_web.is_some_and(|listeners| {
                                    listeners.owns(self.config.advertised, s)
                                })
                        })
                })
            {
                return handled(
                    local(&message, peer, 482, "Loop Detected")
                        .into_iter()
                        .collect(),
                );
            }
        }
        if is_initial && let Some(stream) = self.dialog_events.as_mut() {
            stream.prune(&self.transactions, &self.dialogs);
        }
        // Each transaction reserves at most one dialog. Only count the
        // individual reservations when the upper bound reaches capacity.
        let dialogs_full = is_initial
            && self.dialogs.len() + self.transactions.len() >= self.config.max_transactions
            && self.dialogs.len()
                + self
                    .transactions
                    .iter()
                    .filter(|t| t.key.method == "INVITE" && t.last_status.is_none_or(|s| s < 200))
                    .count()
                >= self.config.max_transactions;
        if (is_initial
            && self
                .dialog_events
                .as_ref()
                .is_some_and(dialog_events::Stream::blocked))
            || self.transactions.len() >= self.config.max_transactions
            || self.next_id == u64::MAX
            || dialogs_full
            || (is_initial && self.reserve_dialog_teardown && self.teardown_would_overflow())
        {
            return handled(
                local(&message, peer, 503, "Service Unavailable")
                    .into_iter()
                    .collect(),
            );
        }
        let id = TransactionId(self.next_id);
        self.next_id += 1;
        let branch = self.branch(id);
        let generation =
            dialog_destination.map_or(self.active_generation, |(_, generation)| generation);
        let destination = dialog_destination
            .map(|(destination, _)| destination)
            .or_else(|| {
                if admission.is_none() {
                    self.config.upstream
                } else {
                    None
                }
            });
        let source_endpoint = self.endpoint_for_peer(peer);
        let destination_endpoint = destination.map(|address| self.endpoint_for_peer(address));
        let caller_cseq_offset = if in_dialog {
            self.dialogs
                .iter()
                .find(|d| {
                    d.call_id == key.call_id
                        && d.caller == peer
                        && key.from_tag.as_deref() == Some(d.caller_tag.as_str())
                        && tag == Some(d.callee_tag.as_str())
                })
                .map_or(0, |d| d.caller_cseq_offset)
        } else {
            0
        };
        let access_update = match access_route.as_ref() {
            Some(route) => {
                let Some(to_tag) = tag else {
                    return handled(vec![]);
                };
                Some(access_update::AccessUpdate {
                    response_contact: route.response_contact.clone(),
                    to_tag: to_tag.to_owned(),
                })
            }
            None => None,
        };
        let mut tx = Transaction {
            consultation,
            id,
            generation,
            revision: 1,
            source_reliable: key.transport != "UDP",
            key,
            original: message.clone(),
            source: peer,
            source_endpoint,
            destination,
            destination_endpoint,
            admission: admission.clone(),
            received_proof,
            branch,
            forwarded: None,
            digest: None,
            cached: None,
            downstream_503: None,
            last_status: None,
            deadline: now.saturating_add(LIFETIME),
            retransmit: None,
            interval: T1,
            cancel_pending: false,
            cancel_sent: false,
            cancel_message: None,
            cancel_retransmit: None,
            cancel_deadline: None,
            cancel_invite_deadline: None,
            cancel_interval: T1,
            server_retransmit: None,
            server_interval: T1,
            timed_out: false,
            timer_c_cancelled: false,
            reserved: false,
            refresh,
            access_update,
            early_access_update_cseq: 0,
            early_access_tag: None,
            early_access_ambiguous: false,
            recovery_attempted: false,
            relay_attempted: false,
            operation_attempted: false,
            operation_deadline: None,
            media_pending: None,
            media_offered: false,
            media_failed: false,
            media_cleanup_at: None,
            media_deleted: false,
            media_to_tag: None,
            delayed: None,
            fork_answers: Vec::new(),
        };
        let actions = if is_initial {
            let mut out = Vec::new();
            if let Some(Action::Send { bytes, .. }) = local(&message, peer, 100, "Trying") {
                tx.cached = Some(bytes.clone());
                out.push(Action::Send { peer, bytes });
            }
            out.push(Action::Route {
                id,
                revision: tx.revision,
                message,
                peer,
                admission,
            });
            out
        } else {
            let request = dialog_route
                .or_else(|| {
                    self.consume_native_dialog_routes(
                        &message,
                        (tx.source_endpoint, tx.destination_endpoint?),
                        None,
                    )
                })
                .and_then(|m| {
                    let m = if caller_cseq_offset == 0 {
                        m
                    } else {
                        digest_retry::cseq(&m, tx.key.cseq.checked_add(caller_cseq_offset)?)?
                    };
                    m.forward_request_on(
                        &registered_ws::via_address(
                            self.registered_web,
                            self.config.advertised,
                            tx.destination_endpoint,
                        )
                        .to_string(),
                        &tx.branch,
                        None,
                        None,
                        tx.egress_via(),
                    )
                    .ok()
                });
            if let Some(request) = request {
                if let Some(initial) = access_route.as_ref().and_then(|route| route.initial)
                    && let Some(invite) = self
                        .transactions
                        .iter_mut()
                        .find(|invite| invite.id == initial)
                {
                    invite.early_access_update_cseq = tx.key.cseq;
                }
                if in_dialog
                    && let Some(dialog) = self.dialogs.iter_mut().find(|d| {
                        d.call_id == tx.key.call_id
                            && ((d.caller == peer
                                && tx.key.from_tag.as_deref() == Some(d.caller_tag.as_str())
                                && tag == Some(d.callee_tag.as_str()))
                                || (d.peer == peer
                                    && tx.key.from_tag.as_deref() == Some(d.callee_tag.as_str())
                                    && tag == Some(d.caller_tag.as_str())))
                    })
                {
                    if dialog.caller == peer {
                        dialog.caller_request_cseq = tx.key.cseq;
                    } else {
                        dialog.callee_request_cseq = tx.key.cseq;
                    }
                }
                if let Some(refresh) = &tx.refresh
                    && let Some(dialog) = self.dialogs.iter_mut().find(|d| refresh.matches(d))
                {
                    if refresh.initiator_is_caller {
                        dialog.caller_cseq = tx.key.cseq;
                    } else {
                        dialog.callee_cseq = tx.key.cseq;
                    }
                }
                if method == "BYE"
                    && let Some(dialog) = self.dialogs.iter_mut().find(|d| {
                        d.call_id == tx.key.call_id
                            && ((d.caller == peer
                                && Some(d.peer) == destination
                                && tx.key.from_tag.as_deref() == Some(d.caller_tag.as_str())
                                && tag == Some(d.callee_tag.as_str()))
                                || (d.peer == peer
                                    && Some(d.caller) == destination
                                    && tx.key.from_tag.as_deref() == Some(d.callee_tag.as_str())
                                    && tag == Some(d.caller_tag.as_str())))
                    })
                {
                    if dialog.caller == peer {
                        dialog.caller_bye = Some(tx.id);
                    } else {
                        dialog.callee_bye = Some(tx.id);
                    }
                }
                tx.forwarded = Some(request.clone());
                tx.retransmit = (!tx.egress_reliable()).then_some(now.saturating_add(T1));
                let mut actions = Vec::new();
                if tx.refresh.is_some()
                    && let Some(Action::Send { peer, bytes }) = local(&message, peer, 100, "Trying")
                {
                    tx.cached = Some(bytes.clone());
                    actions.push(Action::Send { peer, bytes });
                }
                if let Some(destination) = destination {
                    actions.push(send(destination, &request));
                }
                actions
            } else {
                return handled(vec![]);
            }
        };
        if let Some(route) = prack_route {
            self.prack.commit(route.invite, tx.key.cseq);
            for dialog in self
                .dialogs
                .iter_mut()
                .filter(|dialog| dialog.media_id == route.invite)
            {
                if let Some(high_water) = self.prack.high_water(route.invite, &dialog.callee_tag) {
                    dialog.caller_request_cseq = dialog.caller_request_cseq.max(high_water);
                }
            }
        }
        self.transactions.push(slot::Slot::new(tx));
        handled(actions)
    }
    /// Apply a guest result only to the still-current pending revision.
    pub fn complete_route(
        &mut self,
        id: TransactionId,
        revision: u64,
        decision: RouteDecision,
        now: u64,
    ) -> Vec<Action> {
        // IDs are unique and most completions belong to a recent request.
        if self
            .transactions
            .iter()
            .rev()
            .find(|t| t.id == id)
            .is_some_and(|t| t.reserved)
        {
            return vec![];
        }
        let (decision, staged) = match decision {
            RouteDecision::EditedRelay {
                uri,
                edited,
                generation,
            } => (RouteDecision::Relay { uri }, Some((edited, generation))),
            other => (other, None),
        };
        let decision = match decision {
            RouteDecision::Fork { .. } | RouteDecision::Redirect { .. }
                if self.consultation_affinity =>
            {
                RouteDecision::Failed
            }
            RouteDecision::Fork { uri, parallel } => {
                return self.fork_start(id, revision, uri, parallel, now);
            }
            RouteDecision::Redirect { uri } => {
                return self.redirect_start(id, revision, uri, now);
            }
            other => other,
        };
        let Some(tx) = self.transactions.iter_mut().rev().find(|t| {
            t.id == id
                && t.revision == revision
                && t.forwarded.is_none()
                && t.last_status.is_none()
                && t.operation_deadline.is_none()
        }) else {
            return vec![];
        };
        if staged
            .as_ref()
            .is_some_and(|(_, generation)| *generation != tx.generation)
        {
            return vec![];
        }
        let reply =
            |tx: &mut Transaction, status, reason: &str| tx.route_reply(status, reason, now);
        if now >= tx.deadline {
            tx.timed_out = true;
            return reply(tx, 408, "Request Timeout");
        }
        match decision {
            RouteDecision::Reply { status, reason }
                if matches!(status, 403 | 404 | 405 | 480 | 486 | 500 | 503 | 603) =>
            {
                reply(tx, status, &reason)
            }
            RouteDecision::Relay { uri } => {
                tx.relay_attempted = true;
                if self.consultation_affinity {
                    match tx.consultation_target(&self.dialogs, now) {
                        Err((status, reason)) => return reply(tx, status, reason),
                        Ok(Some(peer)) if tx.destination != Some(peer) => {
                            return reply(tx, 503, "Service Unavailable");
                        }
                        _ => {}
                    }
                }
                let initial_user = match tx.original.start_line() {
                    StartLine::Request { uri, .. } => {
                        user_for(uri, &self.config.domain, &self.trusted_uri_users)
                    }
                    _ => None,
                };
                if tx.admission.is_some()
                    || initial_user.is_none()
                    || self
                        .config
                        .target_domain
                        .as_ref()
                        .and_then(|domain| user_for(&uri, domain, &self.trusted_uri_users))
                        != initial_user
                {
                    return reply(tx, 403, "Forbidden");
                }
                let (source, outgoing_uri) = match staged.as_ref() {
                    None => (&tx.original, uri.as_str()),
                    Some((edited, _)) => {
                        let original_uri = match tx.original.start_line() {
                            StartLine::Request { uri, .. } => uri,
                            _ => return reply(tx, 403, "Forbidden"),
                        };
                        let edited_uri = match edited.0.start_line() {
                            StartLine::Request { uri, .. } => uri,
                            _ => return reply(tx, 403, "Forbidden"),
                        };
                        let source_user =
                            user_for(edited_uri, &self.config.domain, &self.trusted_uri_users);
                        let target_user = self.config.target_domain.as_ref().and_then(|domain| {
                            user_for(edited_uri, domain, &self.trusted_uri_users)
                        });
                        if tx.admission.is_some()
                            || Some(tx.source) != self.config.trusted_ingress
                            || !edited_relay::valid(&tx.original, &edited.0)
                            || (source_user != initial_user && target_user != initial_user)
                        {
                            return reply(tx, 403, "Forbidden");
                        }
                        (
                            &edited.0,
                            if edited_uri == original_uri {
                                uri.as_str()
                            } else {
                                edited_uri.as_str()
                            },
                        )
                    }
                };
                let routes = self.stream_routes.and_then(|config| {
                    config.for_endpoints(tx.source_endpoint, tx.destination_endpoint?)
                });
                let legacy_route;
                let record_route = if let Some(routes) = &routes {
                    routes.ingress.as_str()
                } else {
                    legacy_route = format!("sip:{};lr", self.config.advertised);
                    &legacy_route
                };
                match source
                    .forward_request_on(
                        &self.config.advertised.to_string(),
                        &tx.branch,
                        Some(outgoing_uri),
                        Some(record_route),
                        tx.egress_via(),
                    )
                    .and_then(|message| {
                        if let Some(egress) =
                            routes.as_ref().and_then(|routes| routes.egress.as_deref())
                        {
                            message.prepend_record_route(egress)
                        } else {
                            Ok(message)
                        }
                    }) {
                    Ok(message) => {
                        let delayed = self.delayed_enabled
                            && tx.original.body().is_empty()
                            && tx.original.header_values("content-type").next().is_none()
                            && tx.source_endpoint == flow::Endpoint::Udp(tx.source)
                            && matches!(tx.destination_endpoint, Some(flow::Endpoint::Udp(_)));
                        if self.media_enabled
                            && !delayed
                            && tx.original.with_sdp_body(tx.original.body()).is_err()
                        {
                            return reply(tx, 488, "Not Acceptable Here");
                        }
                        tx.revision = tx.revision.saturating_add(1);
                        tx.forwarded = Some(message.clone());
                        if delayed {
                            tx.delayed = Some(Box::default());
                        } else if self.media_enabled {
                            let Some(destination) = tx.destination else {
                                return reply(tx, 500, "Server Internal Error");
                            };
                            tx.media_pending = Some(PendingMedia {
                                phase: MediaPhase::Offer,
                                message,
                                peer: destination,
                                deadline: now.saturating_add(2000).min(tx.deadline),
                            });
                            return media_work(tx, MediaPhase::Offer, &tx.original, tx.source)
                                .into_iter()
                                .collect();
                        }
                        tx.retransmit = (!tx.egress_reliable()).then_some(now.saturating_add(T1));
                        tx.destination
                            .map(|p| vec![send(p, &message)])
                            .unwrap_or_default()
                    }
                    Err(_) => reply(tx, 500, "Server Internal Error"),
                }
            }
            _ => reply(tx, 500, "Server Internal Error"),
        }
    }
    fn response(&mut self, message: Message, key: Key, peer: SocketAddr, now: u64) -> Outcome {
        let registered_web = self.registered_web;
        let status = match message.start_line() {
            StartLine::Response { status, .. } => *status,
            _ => return unhandled(),
        };
        if key.method == "UPDATE"
            && let Some(update) = self.transactions.iter().find(|tx| {
                tx.access_update.is_some() && tx.destination == Some(peer)
                    && tx.branch == key.branch && tx.key.call_id == key.call_id
                    && tx.key.from_tag == key.from_tag
                    && tx.forwarded.as_ref().and_then(|request| request.transaction_fields().ok())
                        .is_some_and(|fields| fields.cseq_number == key.cseq && fields.cseq_method == key.method)
            })
            && !self.access_update_route(&update.original, &update.key, update.source, now)
                .is_some_and(|route| route.destination == peer && matches!(update.original.start_line(), StartLine::Request { uri, .. } if *uri == route.target))
        { return handled(vec![]); }
        // Native Via branches include the unique transaction ID.
        let Some(tx) = self.transactions.iter_mut().rev().find(|t| {
            t.destination == Some(peer)
                && t.branch == key.branch
                && key.sent_by
                    == registered_ws::via_address(
                        registered_web,
                        self.config.advertised,
                        t.destination_endpoint,
                    )
                    .to_string()
                    .to_ascii_lowercase()
                && t.key.call_id == key.call_id
                && t.forwarded
                    .as_ref()
                    .and_then(|m| m.transaction_fields().ok())
                    .is_some_and(|f| f.cseq_number == key.cseq)
                && t.key.from_tag == key.from_tag
                && (t.key.method == key.method
                    || (t.key.method == "INVITE" && key.method == "CANCEL"))
        }) else {
            return handled(vec![]);
        };
        let tx: &mut Transaction = tx;
        if !registered_ws::response_allowed(registered_web, tx, &message, status) {
            return handled(vec![]);
        }
        // Only a matched redirect transaction can consume a 3xx body locally.
        if self.media_enabled
            && !message.body().is_empty()
            && status != 503
            && !(key.method == "INVITE"
                && ((180..190).contains(&status)
                    || (200..300).contains(&status)
                    || ((300..400).contains(&status)
                        && self
                            .forks
                            .iter()
                            .any(|group| group.redirect_user.is_some() && group.contains(tx.id)))))
        {
            return handled(vec![]);
        }
        if self.media_enabled
            && !message.body().is_empty()
            && (180..190).contains(&status)
            && !(tx.media_offered && self.fork_media_ownership.contains(tx.id, tx.generation))
        {
            return handled(vec![]);
        }
        if self.media_enabled
            && (180..190).contains(&status)
            && !message.body().is_empty()
            && message.with_sdp_body(message.body()).is_err()
        {
            return handled(vec![]);
        }
        let expected = if key.method == "CANCEL" {
            tx.cancel_message.as_ref()
        } else {
            tx.forwarded.as_ref()
        };
        let Some(expected) = expected else {
            return handled(vec![]);
        };
        let (Ok(response_vias), Ok(expected_vias)) = (message.via_chain(), expected.via_chain())
        else {
            return handled(vec![]);
        };
        if response_vias.len() != expected_vias.len()
            || !response_vias
                .iter()
                .zip(&expected_vias)
                .all(|(actual, expected)| actual.same_transaction_hop(expected))
        {
            return handled(vec![]);
        }
        if key.method == "CANCEL" {
            if status >= 200 {
                tx.cancel_retransmit = None;
            }
            return handled(vec![]);
        }
        if tx.forwarded.is_none() {
            return handled(vec![]);
        }
        if tx.key.method == "PRACK"
            && (!prack::response_matches(tx, &message, status)
                || (self.media_enabled && !access_update::bodyless(&message)))
        {
            return handled(vec![]);
        }
        if let Some(update) = &tx.access_update {
            let response_tag = message
                .transaction_fields()
                .ok()
                .and_then(|fields| fields.to_tag);
            if !access_update::bodyless(&message)
                || (status != 100 && response_tag != Some(update.to_tag.as_str()))
                || !access_update::unchanged_contact(&message, &update.response_contact)
            {
                return handled(vec![]);
            }
        }
        if self.media_enabled
            && tx.key.method == "INVITE"
            && tx.refresh.is_none()
            && !tx.media_offered
            && tx.delayed.is_none()
        {
            return handled(vec![]);
        }
        if tx
            .media_pending
            .as_ref()
            .is_some_and(|p| p.phase == MediaPhase::Offer)
        {
            return handled(vec![]);
        }
        if let Some(refresh) = &tx.refresh {
            let expected_tag = if refresh.initiator_is_caller {
                &refresh.callee_tag
            } else {
                &refresh.caller_tag
            };
            if message.transaction_fields().ok().and_then(|f| f.to_tag)
                != Some(expected_tag.as_str())
            {
                return handled(vec![]);
            }
            if (200..300).contains(&status) {
                let Some(dialog) = self.dialogs.iter().find(|d| refresh.matches(d)) else {
                    return handled(vec![]);
                };
                let previous = if refresh.initiator_is_caller {
                    &dialog.callee_target
                } else {
                    &dialog.caller_target
                };
                if contact_target(&message).is_none_or(|c| {
                    !same_refresh_authority(previous, &c) || (dialog.received_udp && c != *previous)
                }) {
                    return handled(vec![]);
                }
                if !tx.timed_out && tx.last_status.is_some_and(|s| s >= 300) {
                    return handled(vec![]);
                }
            }
        }
        let late_success = tx.timed_out;
        if tx.timed_out {
            if tx.key.method == "INVITE" && status >= 300 {
                return handled(
                    tx.forwarded
                        .as_ref()
                        .and_then(|m| m.derive_non2xx_ack(&message).ok())
                        .and_then(|m| tx.destination.map(|p| send(p, &m)))
                        .into_iter()
                        .collect(),
                );
            }
            if tx.key.method == "INVITE"
                && (200..300).contains(&status)
                && message
                    .transaction_fields()
                    .ok()
                    .and_then(|f| f.to_tag)
                    .is_some()
                && message.remove_top_via().is_ok()
            {
                // A late successful INVITE response is end-to-end even after a
                // local timeout; retain it as the accepted response.
                tx.timed_out = false;
                tx.last_status = None;
                tx.cached = None;
                tx.server_retransmit = None;
            } else {
                return handled(vec![]);
            }
        }
        let previous_final = tx.last_status.filter(|s| *s >= 200);
        if tx.access_update.is_some() && previous_final.is_some() {
            return handled(vec![]);
        }
        if previous_final.is_some_and(|previous| {
            previous != status && !(tx.key.method == "INVITE" && (200..300).contains(&status))
        }) {
            return handled(vec![]);
        }
        let ack = if tx.key.method == "INVITE" && status >= 300 {
            let Some(ack) = tx
                .forwarded
                .as_ref()
                .and_then(|m| m.derive_non2xx_ack(&message).ok())
            else {
                return handled(vec![]);
            };
            Some(ack)
        } else {
            None
        };
        if tx.key.method == "INVITE"
            && ((200..300).contains(&status)
                || ((180..190).contains(&status)
                    && !message.body().is_empty()
                    && self.fork_media_ownership.contains(tx.id, tx.generation)))
            && message
                .transaction_fields()
                .ok()
                .and_then(|f| f.to_tag)
                .is_none()
        {
            return handled(vec![]);
        }
        if status == 100 {
            tx.retransmit = None;
            if tx.last_status.is_none() {
                tx.last_status = Some(100);
                if tx.key.method == "INVITE" {
                    tx.deadline = now.saturating_add(TIMER_C);
                }
            }
            let mut actions = Vec::new();
            if tx.cancel_pending {
                start_cancel(tx, now, &mut actions);
            }
            return handled(actions);
        }
        let Some(forwarded_response) = message.remove_top_via().ok() else {
            return handled(vec![]);
        };
        let forwarded_response = if key.cseq == tx.key.cseq {
            forwarded_response
        } else {
            let Some(message) = digest_retry::cseq(&forwarded_response, tx.key.cseq) else {
                return handled(vec![]);
            };
            message
        };
        if self.media_enabled
            && (tx.media_offered || tx.delayed.is_some())
            && tx.key.method == "INVITE"
            && tx.refresh.is_none()
            && ((200..300).contains(&status)
                || ((180..190).contains(&status)
                    && !message.body().is_empty()
                    && self.fork_media_ownership.contains(tx.id, tx.generation)))
        {
            let Some(fields) = message.transaction_fields().ok() else {
                return handled(vec![]);
            };
            let Some(to_tag) = fields.to_tag else {
                return handled(vec![]);
            };
            let fork_owned = self.fork_media_ownership.contains(tx.id, tx.generation);
            if fork_owned {
                if let Some(answer) = tx.fork_answers.iter_mut().find(|a| a.tag == to_tag) {
                    if status < 200 {
                        let Some(bytes) = answer.provisional(&forwarded_response) else {
                            return handled(vec![]);
                        };
                        let id = tx.id;
                        let actions = vec![Action::Send {
                            peer: tx.source,
                            bytes: bytes.clone(),
                        }];
                        self.observe_media_prack(id, &forwarded_response, &bytes, &actions, now);
                        return handled(actions);
                    }
                    if contact_target(&message).is_none() {
                        return handled(vec![]);
                    }
                    match answer.final_response(forwarded_response.clone()) {
                        fork_answers::Final::Pending => {
                            tx.last_status = Some(status);
                            tx.retransmit = None;
                            return handled(vec![]);
                        }
                        fork_answers::Final::Ignored => return handled(vec![]),
                        fork_answers::Final::Invalid => {
                            let mut actions = vec![fork_answers::failure(tx.id, tx.revision)];
                            if answer.abandon_early()
                                && let Some(index) = self.dialogs.iter().position(|d| {
                                    d.media_id == tx.id
                                        && d.generation == tx.generation
                                        && d.callee_tag == to_tag
                                        && !d.media_ready
                                })
                            {
                                actions.push(dialog_delete(&self.dialogs.remove(index)));
                            }
                            return handled(actions);
                        }
                        fork_answers::Final::Ready(bytes, newly_final) => {
                            if let Some(dialog) = self.dialogs.iter_mut().find(|d| {
                                d.media_id == tx.id
                                    && d.generation == tx.generation
                                    && d.callee_tag == to_tag
                            }) && !dialog.media_ready
                            {
                                dialog.media_ready = true;
                                if let Some(target) = contact_target(&message) {
                                    dialog.callee_target = target;
                                }
                                if let Some(stream) = self.dialog_events.as_mut() {
                                    dialog.event = stream.confirm(
                                        tx.id,
                                        tx.generation,
                                        now,
                                        &dialog.call_id,
                                        &dialog.caller_tag,
                                        &dialog.callee_tag,
                                    );
                                }
                            }
                            if newly_final {
                                tx.last_status = Some(status);
                                tx.deadline = now.saturating_add(LIFETIME);
                            }
                            return handled(vec![Action::Send {
                                peer: tx.source,
                                bytes,
                            }]);
                        }
                    }
                }
                if self.dialogs.iter().any(|dialog| {
                    dialog.call_id == tx.key.call_id
                        && Some(&dialog.caller_tag) == tx.key.from_tag.as_ref()
                        && dialog.callee_tag == to_tag
                }) {
                    return handled(vec![fork_answers::failure(tx.id, tx.revision)]);
                }
            }
            if !fork_owned && let Some(known) = &tx.media_to_tag {
                if tx
                    .delayed
                    .as_ref()
                    .is_some_and(|state| state.offer.as_ref() != Some(&forwarded_response))
                {
                    return handled(vec![]);
                }
                if known != to_tag || tx.media_pending.is_some() || tx.media_failed {
                    return handled(vec![]);
                }
                return handled(
                    tx.cached
                        .as_ref()
                        .map(|bytes| Action::Send {
                            peer: tx.source,
                            bytes: bytes.clone(),
                        })
                        .into_iter()
                        .collect(),
                );
            }
            if tx.delayed.is_some()
                && (message.with_sdp_body(message.body()).is_err()
                    || self.dialogs.iter().any(|d| {
                        d.call_id == tx.key.call_id
                            && d.callee_tag == to_tag
                            && Some(&d.caller_tag) == tx.key.from_tag.as_ref()
                    }))
            {
                return handled(vec![]);
            }
            if let (Some(from), Some(caller_target), Some(callee_target)) = (
                fields.from_tag,
                contact_target(&tx.original),
                contact_target(&message),
            ) && self.dialogs.len() < self.config.max_transactions
                && !self.disconnected_endpoints.contains(&tx.source_endpoint)
                && tx
                    .destination_endpoint
                    .is_none_or(|endpoint| !self.disconnected_endpoints.contains(&endpoint))
            {
                if fork_owned
                    && !self
                        .fork_media_ownership
                        .register_tag(tx.id, tx.generation, to_tag)
                {
                    return handled(vec![fork_answers::failure(tx.id, tx.revision)]);
                }
                tx.media_to_tag = Some(to_tag.to_owned());
                tx.media_cleanup_at = None;
                tx.server_retransmit = None;
                tx.retransmit = None;
                tx.revision = tx.revision.saturating_add(1);
                // Preserve the previous failure until this answer has passed
                // validation. A rejected late 2xx must not suppress another ACK.
                tx.downstream_503 = None;
                tx.last_status = Some(status);
                tx.cached = None;
                tx.deadline = now.saturating_add(if status < 200 { TIMER_C } else { LIFETIME });
                self.dialogs.push(Dialog {
                    dispatch_user: None,
                    received_udp: false,
                    call_id: fields.call_id.into(),
                    initial_uri: match tx.original.start_line() {
                        StartLine::Request { uri, .. } => uri.clone(),
                        _ => String::new(),
                    },
                    caller_tag: from.into(),
                    callee_tag: to_tag.into(),
                    caller_target,
                    callee_target,
                    target_refresh_id: tx.id,
                    peer,
                    caller: tx.source,
                    caller_endpoint: tx.source_endpoint,
                    peer_endpoint: tx.destination_endpoint.unwrap_or(flow::Endpoint::Udp(peer)),
                    expires: now.saturating_add(DIALOG_LIFETIME),
                    caller_cseq: tx.key.cseq,
                    caller_accepted_cseq: Some(tx.key.cseq),
                    caller_request_cseq: self
                        .prack
                        .high_water(tx.id, to_tag)
                        .map_or(tx.key.cseq, |n| n.max(tx.key.cseq)),
                    caller_cseq_offset: 0,
                    callee_cseq: 0,
                    callee_accepted_cseq: None,
                    callee_request_cseq: 0,
                    caller_bye: None,
                    callee_bye: None,
                    generation: tx.generation,
                    media: true,
                    media_ready: false,
                    delayed_media: tx.delayed.is_some(),
                    access_update_eligible: false,
                    event: None,
                    media_id: tx.id,
                    media_revision: tx.revision,
                    media_branch: tx.branch.clone(),
                });
            } else {
                if fork_owned {
                    return handled(vec![fork_answers::failure(tx.id, tx.revision)]);
                }
                tx.media_to_tag = Some(to_tag.to_owned());
                tx.retransmit = None;
                tx.server_retransmit = None;
                tx.downstream_503 = None;
                tx.last_status = Some(status);
                tx.cached = None;
                tx.revision = tx.revision.saturating_add(1);
                tx.media_failed = true;
                tx.media_cleanup_at = Some(now.saturating_add(DIALOG_LIFETIME));
                tx.deadline = now.saturating_add(DIALOG_LIFETIME);
                return handled(vec![Action::MediaFailure {
                    id: tx.id,
                    revision: tx.revision,
                    phase: MediaPhase::Answer,
                }]);
            }
            if fork_owned {
                let id = self
                    .fork_media_ownership
                    .answer_id(tx.id, tx.generation, to_tag)
                    .expect("tag reserved on serialized branch");
                let mut outcome =
                    fork_answers::stage(tx, id, to_tag, forwarded_response, peer, now);
                if status < 200 && tx.cancel_pending {
                    start_cancel(tx, now, &mut outcome.actions);
                }
                return outcome;
            }
            if tx.delayed.is_some() {
                return delayed::stage(tx, MediaPhase::Offer, forwarded_response, tx.source, now);
            }
            tx.media_pending = Some(PendingMedia {
                phase: MediaPhase::Answer,
                message: forwarded_response,
                peer: tx.source,
                deadline: now.saturating_add(2000),
            });
            return handled(
                media_work(tx, MediaPhase::Answer, &message, peer)
                    .into_iter()
                    .collect(),
            );
        }
        let bytes = forwarded_response.serialize();
        let previous_bytes = if previous_final == Some(503) {
            tx.downstream_503.as_deref().or(tx.cached.as_deref())
        } else {
            tx.cached.as_deref()
        };
        if tx.refresh.is_some()
            && previous_final.is_some()
            && previous_bytes != Some(bytes.as_slice())
        {
            return handled(vec![]);
        }
        if previous_final.is_some() && status >= 300 && previous_bytes != Some(bytes.as_slice()) {
            return handled(vec![]);
        }
        if previous_final.is_some() && status >= 300 {
            return handled(
                ack.and_then(|m| tx.destination.map(|p| send(p, &m)))
                    .into_iter()
                    .collect(),
            );
        }
        let bytes = if status == 503 {
            let Ok(local) = tx
                .original
                .local_failure_for_unavailable(&forwarded_response)
            else {
                return handled(vec![]);
            };
            tx.downstream_503 = Some(bytes.into_boxed_slice());
            local
        } else {
            tx.downstream_503 = None;
            bytes
        };
        let mut early_cleanups = Vec::new();
        if status >= 300 && self.fork_media_ownership.contains(tx.id, tx.generation) {
            for answer in &mut tx.fork_answers {
                if answer.abandon_early()
                    && let Some(index) = self.dialogs.iter().position(|d| {
                        d.media_id == tx.id
                            && d.generation == tx.generation
                            && d.callee_tag == answer.tag
                            && !d.media_ready
                    })
                {
                    early_cleanups.push(dialog_delete(&self.dialogs.remove(index)));
                }
            }
        }
        let mut actions = vec![Action::Send {
            peer: tx.source,
            bytes: bytes.clone(),
        }];
        actions.extend(early_cleanups);
        if tx.key.method == "INVITE"
            && (101..200).contains(&status)
            && (!self.media_enabled
                || (prack::media_invite(
                    self.fork_media_enabled,
                    self.fork_media_ownership.contains(tx.id, tx.generation),
                    tx,
                ) && access_update::bodyless(&message)
                    && message.transaction_fields().is_ok_and(|fields| {
                        !tx.fork_answers.iter().any(|answer| {
                            Some(answer.tag.as_str()) == fields.to_tag
                                && !answer.permits_bodyless_provisional()
                        })
                    })))
            && !self.delayed_enabled
            && self.cluster_hop.is_none()
            && let Some(authorization) =
                prack::branch_authorization(&self.config, &self.forks, tx, &self.prack)
            && authorization.learn
        {
            self.prack.observe(
                tx,
                if self.media_enabled {
                    &forwarded_response
                } else {
                    &message
                },
                status,
                now,
                self.config.max_transactions,
                authorization,
            );
        }
        if self.access_update_pbx.is_some()
            && tx.key.method == "INVITE"
            && tx.refresh.is_none()
            && (101..200).contains(&status)
            && let Some(tag) = message
                .transaction_fields()
                .ok()
                .and_then(|fields| fields.to_tag)
        {
            match &tx.early_access_tag {
                Some(previous) if previous != tag => tx.early_access_ambiguous = true,
                None => tx.early_access_tag = Some(tag.to_owned()),
                _ => (),
            }
            if tx.early_access_ambiguous {
                for dialog in self
                    .dialogs
                    .iter_mut()
                    .filter(|dialog| dialog.media_id == tx.id)
                {
                    dialog.access_update_eligible = false;
                }
            }
        }
        tx.cached = Some(bytes);
        tx.last_status = Some(status);
        if status < 200 {
            if tx.key.method == "INVITE" {
                tx.retransmit = None;
                tx.deadline = now.saturating_add(TIMER_C);
            }
            if tx.cancel_pending {
                start_cancel(tx, now, &mut actions);
            }
        } else {
            tx.retransmit = None;
            if let Some(refresh) = &mut tx.refresh {
                refresh.awaiting_ack = true;
            }
            if previous_final.is_none() {
                tx.deadline = now.saturating_add(LIFETIME);
                if tx.media_offered && status >= 300 && tx.media_to_tag.is_none() {
                    tx.media_cleanup_at = Some(tx.deadline);
                }
                if tx.key.method == "INVITE" && status >= 300 {
                    tx.server_retransmit = (!tx.source_reliable).then_some(now.saturating_add(T1));
                }
            }
            if let Some(ack) = ack
                && let Some(destination) = tx.destination
            {
                actions.push(send(destination, &ack));
            }
            if previous_final.is_none()
                && (200..300).contains(&status)
                && let Some(refresh) = &tx.refresh
                && let Some(dialog) = self.dialogs.iter_mut().find(|d| refresh.matches(d))
            {
                let accepted = if refresh.initiator_is_caller {
                    &mut dialog.caller_accepted_cseq
                } else {
                    &mut dialog.callee_accepted_cseq
                };
                *accepted = Some(accepted.map_or(tx.key.cseq, |n| n.max(tx.key.cseq)));
                // A late success needs its ACK, but cannot replace targets
                // already committed by a newer request on either dialog leg.
                if !dialog.terminating()
                    && tx.id.0 >= dialog.target_refresh_id.0
                    && let Some(contact) = contact_target(&message)
                {
                    dialog.target_refresh_id = tx.id;
                    if refresh.initiator_is_caller {
                        dialog.caller_target = refresh.proposed_contact.clone();
                        dialog.callee_target = contact;
                    } else {
                        dialog.callee_target = refresh.proposed_contact.clone();
                        dialog.caller_target = contact;
                    }
                }
            }
            let mut dispatch_user = None;
            if self.consultation_affinity
                && tx.key.method == "INVITE"
                && tx.refresh.is_none()
                && (200..300).contains(&status)
                && let Some(to) = message
                    .transaction_fields()
                    .ok()
                    .and_then(|fields| fields.to_tag)
            {
                if let consultation::Binding::Confirmed(tag) = &tx.consultation {
                    if tag.as_ref() == to {
                        // Forward the end-to-end response without reviving an ended dialog.
                        return handled(actions);
                    }
                    // Two distinct accepted tags make Call-ID-only lookup ambiguous.
                    for dialog in self.dialogs.iter_mut().filter(|d| d.media_id == tx.id) {
                        dialog.dispatch_user = None;
                    }
                } else {
                    tx.consultation = consultation::Binding::Confirmed(to.into());
                    if !late_success && previous_final.is_none() && !tx.cancel_pending {
                        dispatch_user = tx
                            .original
                            .local_from_user(&self.config.domain)
                            .map(Into::into);
                    }
                }
            }
            if tx.key.method == "INVITE"
                && tx.refresh.is_none()
                && (200..300).contains(&status)
                && self.dialogs.len() >= self.config.max_transactions
                && !self.disconnected_endpoints.contains(&tx.source_endpoint)
                && tx
                    .destination_endpoint
                    .is_none_or(|endpoint| !self.disconnected_endpoints.contains(&endpoint))
                && let Ok(fields) = message.transaction_fields()
                && let (Some(from), Some(to)) = (fields.from_tag, fields.to_tag)
                && contact_target(&tx.original).is_some()
                && contact_target(&message).is_some()
                && !self.dialogs.iter().any(|d| {
                    d.call_id == fields.call_id && d.caller_tag == from && d.callee_tag == to
                })
                && !self
                    .dialog_events
                    .as_ref()
                    .is_some_and(|stream| stream.seen(fields.call_id, from, to))
                && let Some(stream) = self.dialog_events.as_mut()
            {
                // The valid 2xx must still pass through. Without native dialog
                // space its lifecycle cannot be reconstructed, so fail closed.
                stream.untracked_confirmation();
            }
            if tx.key.method == "INVITE"
                && tx.refresh.is_none()
                && (200..300).contains(&status)
                && let Ok(fields) = message.transaction_fields()
                && let (Some(from), Some(to)) = (fields.from_tag, fields.to_tag)
                && let (Some(caller_target), Some(callee_target)) =
                    (contact_target(&tx.original), contact_target(&message))
                && self.dialogs.len() < self.config.max_transactions
                && !self.disconnected_endpoints.contains(&tx.source_endpoint)
                && tx
                    .destination_endpoint
                    .is_none_or(|endpoint| !self.disconnected_endpoints.contains(&endpoint))
                && !self.dialogs.iter().any(|d| {
                    d.call_id == fields.call_id && d.caller_tag == from && d.callee_tag == to
                })
                && !self
                    .dialog_events
                    .as_ref()
                    .is_some_and(|stream| stream.seen(fields.call_id, from, to))
            {
                let ambiguous_access = tx.early_access_ambiguous
                    || tx
                        .early_access_tag
                        .as_deref()
                        .is_some_and(|early| early != to)
                    || self
                        .dialogs
                        .iter()
                        .any(|dialog| dialog.media_id == tx.id && dialog.callee_tag != to);
                if ambiguous_access {
                    for dialog in self
                        .dialogs
                        .iter_mut()
                        .filter(|dialog| dialog.media_id == tx.id)
                    {
                        dialog.access_update_eligible = false;
                    }
                }
                self.dialogs.push(Dialog {
                    dispatch_user,
                    received_udp: tx.received_proof.is_some(),
                    call_id: fields.call_id.into(),
                    initial_uri: match tx.original.start_line() {
                        StartLine::Request { uri, .. } => uri.clone(),
                        _ => String::new(),
                    },
                    caller_tag: from.into(),
                    callee_tag: to.into(),
                    caller_target,
                    callee_target,
                    target_refresh_id: tx.id,
                    peer,
                    caller: tx.source,
                    caller_endpoint: tx.source_endpoint,
                    peer_endpoint: tx.destination_endpoint.unwrap_or(flow::Endpoint::Udp(peer)),
                    expires: now.saturating_add(DIALOG_LIFETIME),
                    caller_cseq: tx.key.cseq,
                    caller_accepted_cseq: Some(tx.key.cseq),
                    caller_request_cseq: if Some(tx.source) == self.access_update_pbx {
                        tx.key.cseq.max(tx.early_access_update_cseq)
                    } else {
                        self.prack
                            .high_water(tx.id, to)
                            .map_or(tx.key.cseq, |n| n.max(tx.key.cseq))
                    },
                    caller_cseq_offset: u32::from(tx.digest.is_some()),
                    callee_cseq: 0,
                    callee_accepted_cseq: None,
                    callee_request_cseq: if Some(peer) == self.access_update_pbx {
                        tx.early_access_update_cseq
                    } else {
                        0
                    },
                    caller_bye: None,
                    callee_bye: None,
                    generation: tx.generation,
                    media: tx.media_offered,
                    media_ready: true,
                    delayed_media: false,
                    access_update_eligible: !ambiguous_access,
                    event: None,
                    media_id: tx.id,
                    media_revision: tx.revision,
                    media_branch: tx.branch.clone(),
                });
                if let (Some(stream), Some(dialog)) =
                    (self.dialog_events.as_mut(), self.dialogs.last_mut())
                {
                    dialog.event = stream.confirm(
                        tx.id,
                        tx.generation,
                        now,
                        &dialog.call_id,
                        &dialog.caller_tag,
                        &dialog.callee_tag,
                    );
                }
            }
            if previous_final.is_none()
                && tx.key.method == "BYE"
                && status >= 200
                && let Some(index) = self.dialogs.iter().position(|d| d.owns_bye(tx.id))
            {
                if status >= 300 {
                    self.dialogs[index].release_bye(tx.id);
                } else {
                    // The other BYE retains its own response path, but cannot
                    // remove another dialog or complete the same event twice.
                    let dialog = self.dialogs.remove(index);
                    if dialog.media {
                        actions.push(dialog_delete(&dialog));
                    }
                    if let (Some(stream), Some(event)) = (&mut self.dialog_events, dialog.event) {
                        stream.record(
                            event,
                            dialog_events::Kind::Ended(dialog_events::EndReason::Bye),
                            now,
                        );
                    }
                }
            }
        }
        handled(actions)
    }
    /// Advance timers. The caller must supply nondecreasing monotonic milliseconds.
    pub fn tick(&mut self, now: u64) -> Vec<Action> {
        if !self.has_due_timer(now) {
            return Vec::new();
        }
        let mut actions = self.expire_dialogs(now);
        if self.delayed_enabled {
            for tx in &mut self.transactions {
                if tx.delayed.is_some()
                    && tx.media_pending.as_ref().is_some_and(|p| now >= p.deadline)
                {
                    actions.extend(delayed::finish(
                        tx,
                        &mut self.dialogs,
                        &mut self.dialog_events,
                        Err(()),
                        now,
                    ));
                }
            }
        }
        let expired_answers: Vec<_> = self
            .transactions
            .iter()
            .filter(|tx| tx.has_answers())
            .flat_map(|tx| {
                tx.fork_answers.iter().filter_map(move |a| {
                    a.deadline()
                        .is_some_and(|deadline| now >= deadline)
                        .then_some((a.id, tx.generation))
                })
            })
            .collect();
        for (id, generation) in expired_answers {
            actions.extend(self.finish_fork_answer(id, 1, generation, Err(()), now, true));
        }
        let mut timeouts = Vec::new();
        let mut failed_byes = Vec::new();
        let mut expired_fork_media = Vec::new();
        let fork_media_ownership = &self.fork_media_ownership;
        let mut groups = std::collections::HashMap::with_capacity(self.forks.len() * 2);
        for group in &self.forks {
            groups.insert(group.primary, group);
            groups.insert(group.alternate, group);
        }
        let previous_count = self.transactions.len();
        self.transactions.retain_mut(|tx| {
            if groups.is_empty() && !tx.due(now) {
                return true;
            }
            let group = groups.get(&tx.id).copied();
            if tx.reserved {
                return true;
            }
            if tx.cancel_deadline.is_some_and(|at| now >= at) {
                tx.cancel_retransmit = None;
            } else if tx.cancel_retransmit.is_some_and(|at| now >= at) {
                if let Some(message) = &tx.cancel_message
                    && let Some(destination) = tx.destination
                {
                    actions.push(send(destination, message));
                }
                tx.cancel_interval = tx.cancel_interval.saturating_mul(2).min(T2);
                tx.cancel_retransmit = Some(now.saturating_add(tx.cancel_interval));
            }
            if group.is_some_and(|g| !g.complete && g.terminal(tx.id)) {
                return true;
            }
            if group.is_some_and(|g| !g.complete && now >= g.expires)
                && tx.last_status.is_none_or(|s| s < 200)
            {
                tx.deadline = now;
                tx.timer_c_cancelled = true;
            }
            if tx.media_cleanup_at.is_some_and(|deadline| now >= deadline) && !tx.media_deleted {
                if fork_media_ownership.contains(tx.id, tx.generation) {
                    // A fork branch seals when its native response window ends.
                    tx.media_deleted = true;
                } else if let Some(delete) =
                    media_work(tx, MediaPhase::Delete, &tx.original, tx.source)
                {
                    tx.media_deleted = true;
                    actions.push(delete);
                }
                tx.media_cleanup_at = None;
            }
            if tx
                .media_pending
                .as_ref()
                .is_some_and(|pending| now >= pending.deadline)
            {
                let phase = tx
                    .media_pending
                    .take()
                    .expect("checked pending media")
                    .phase;
                tx.revision = tx.revision.saturating_add(1);
                tx.media_failed = true;
                actions.push(Action::MediaFailure {
                    id: tx.id,
                    revision: tx.revision,
                    phase,
                });
                if phase == MediaPhase::Offer {
                    if let Some(Action::Send { peer, bytes }) =
                        local(&tx.original, tx.source, 504, "Server Time-out")
                    {
                        tx.cached = Some(bytes.clone());
                        tx.last_status = Some(504);
                        tx.deadline = now.saturating_add(LIFETIME);
                        tx.server_retransmit =
                            (!tx.source_reliable).then_some(now.saturating_add(T1));
                        if group.is_some_and(|g| !g.complete && !g.terminal(tx.id)) {
                            tx.forwarded = None;
                            tx.server_retransmit = None;
                            timeouts.push((tx.id, peer, bytes, 504));
                        } else {
                            actions.push(Action::Send { peer, bytes });
                        }
                    }
                    if !tx.media_deleted
                        && let Some(Action::Media(mut delete)) =
                            media_work(tx, MediaPhase::Delete, &tx.original, tx.source)
                    {
                        tx.media_deleted = true;
                        delete.seal_branch = group.is_some() && tx.forwarded.is_none();
                        actions.push(Action::Media(delete));
                    }
                } else {
                    tx.cached = None;
                }
                return true;
            }
            if tx
                .operation_deadline
                .is_some_and(|deadline| now >= deadline)
            {
                tx.operation_deadline = None;
                tx.revision = tx.revision.saturating_add(1);
                if let Some(Action::Send { peer, bytes }) =
                    local(&tx.original, tx.source, 504, "Server Time-out")
                {
                    tx.cached = Some(bytes.clone());
                    tx.last_status = Some(504);
                    tx.deadline = now.saturating_add(LIFETIME);
                    tx.server_retransmit = (!tx.source_reliable).then_some(now.saturating_add(T1));
                    actions.push(Action::Send { peer, bytes });
                    return true;
                }
                if fork_media_ownership.contains(tx.id, tx.generation) {
                    expired_fork_media.push((tx.id, tx.generation));
                }
                return false;
            }
            let invite_deadline = if tx.last_status.is_none_or(|s| s < 200) {
                tx.cancel_invite_deadline
                    .map_or(tx.deadline, |at| tx.deadline.min(at))
            } else {
                tx.deadline
            };
            if now >= invite_deadline {
                if tx.last_status.is_none_or(|s| s < 200) {
                    if tx.key.method == "INVITE"
                        && tx.last_status.is_some_and(|s| s >= 100)
                        && tx.forwarded.is_some()
                        && !tx.timer_c_cancelled
                        && !tx.cancel_sent
                    {
                        tx.deadline = now.saturating_add(LIFETIME);
                        start_cancel(tx, now, &mut actions);
                        tx.timer_c_cancelled = true;
                        if tx.media_offered && tx.media_to_tag.is_none() {
                            tx.media_cleanup_at = Some(tx.deadline);
                        }
                        return true;
                    }
                    if tx.key.method == "INVITE" && tx.last_status.is_some() {
                        start_cancel(tx, now, &mut actions);
                    }
                    if let Some(Action::Send { peer, bytes }) =
                        local(&tx.original, tx.source, 408, "Request Timeout")
                    {
                        tx.cached = Some(bytes.clone());
                        tx.last_status = Some(408);
                        if let Some(refresh) = &mut tx.refresh {
                            refresh.awaiting_ack = true;
                        }
                        if tx.key.method == "BYE" {
                            failed_byes.push(tx.id);
                        }
                        tx.timed_out = true;
                        tx.revision = tx.revision.saturating_add(1);
                        tx.deadline = now.saturating_add(LIFETIME);
                        tx.retransmit = None;
                        if tx.media_offered && tx.media_to_tag.is_none() {
                            tx.media_cleanup_at = Some(tx.deadline);
                        }
                        if tx.key.method == "INVITE" {
                            tx.server_retransmit =
                                (!tx.source_reliable).then_some(now.saturating_add(T1));
                        }
                        if group.is_some_and(|g| !g.complete && !g.terminal(tx.id)) {
                            timeouts.push((tx.id, peer, bytes, 408));
                        } else {
                            actions.push(Action::Send { peer, bytes });
                        }
                        return true;
                    }
                }
                if tx.cancel_retransmit.is_some()
                    && let Some(deadline) = tx.cancel_deadline.filter(|at| now < *at)
                {
                    tx.deadline = deadline;
                    tx.retransmit = None;
                    tx.server_retransmit = None;
                    return true;
                }
                if fork_media_ownership.contains(tx.id, tx.generation) {
                    expired_fork_media.push((tx.id, tx.generation));
                }
                return false;
            }
            if tx.retransmit.is_some_and(|at| now >= at) {
                if let Some(message) = &tx.forwarded
                    && let Some(destination) = tx.destination
                {
                    actions.push(send(destination, message));
                }
                tx.interval = tx.interval.saturating_mul(2);
                if tx.key.method != "INVITE" {
                    tx.interval = tx.interval.min(T2);
                }
                tx.retransmit = Some(now.saturating_add(tx.interval));
            }
            if tx.server_retransmit.is_some_and(|at| now >= at) {
                if let Some(bytes) = group
                    .filter(|g| g.primary == tx.id && g.complete && !g.accepted)
                    .and_then(|g| g.cached.as_ref())
                    .or(tx.cached.as_ref())
                {
                    actions.push(Action::Send {
                        peer: tx.source,
                        bytes: bytes.clone(),
                    });
                }
                tx.server_interval = tx.server_interval.saturating_mul(2).min(T2);
                tx.server_retransmit = Some(now.saturating_add(tx.server_interval));
            }
            true
        });
        drop(groups);
        // An early dialog may never receive a final response. Its answer
        // ticket must be retired before the parent branch can be released.
        if !expired_fork_media.is_empty() {
            let expired: std::collections::HashSet<_> =
                expired_fork_media.iter().copied().collect();
            self.dialogs.retain(|d| {
                if d.media && !d.media_ready && expired.contains(&(d.media_id, d.generation)) {
                    actions.push(dialog_delete(d));
                    return false;
                }
                true
            });
            self.ticket_fork_cleanups(&mut actions);
        }
        for (id, generation) in expired_fork_media {
            if self.fork_media_ownership.seal(id, generation)
                && let Some(base) = self
                    .fork_media_ownership
                    .issue_base_if_ready(id, generation)
            {
                actions.push(Action::Media(base));
            }
        }
        for id in failed_byes {
            if let Some(dialog) = self.dialogs.iter_mut().find(|d| d.owns_bye(id)) {
                dialog.release_bye(id);
            }
        }
        for (id, source, bytes, status) in timeouts {
            actions.extend(
                self.fork_response(
                    id,
                    status,
                    handled(vec![Action::Send {
                        peer: source,
                        bytes,
                    }]),
                    now,
                    false,
                )
                .actions,
            );
        }
        if self.transactions.len() != previous_count
            && (!self.forks.is_empty() || !self.prack.is_empty())
        {
            let live: std::collections::HashSet<_> =
                self.transactions.iter().map(|t| t.id).collect();
            self.forks.retain(|g| live.contains(&g.primary));
            self.prack.retain(&live);
        }
        self.ticket_fork_cleanups(&mut actions);
        actions
    }
    // The full scan below remains an independent reference for the slot predicate.
    fn has_due_timer(&self, now: u64) -> bool {
        self.transactions.iter().any(|t| t.due(now))
            || self.forks.iter().any(|g| !g.complete && g.expires <= now)
            || self.dialogs.iter().any(|dialog| dialog.expires <= now)
    }
    pub fn next_deadline(&self) -> Option<u64> {
        self.transactions
            .iter()
            .filter(|t| !t.reserved)
            .flat_map(|t| {
                [
                    Some(t.deadline),
                    t.cancel_invite_deadline
                        .filter(|_| t.last_status.is_none_or(|s| s < 200)),
                    t.retransmit,
                    t.cancel_retransmit,
                    t.cancel_deadline.filter(|_| t.cancel_retransmit.is_some()),
                    t.server_retransmit,
                    t.operation_deadline,
                    t.media_pending.as_ref().map(|p| p.deadline),
                    t.fork_answers.iter().filter_map(|a| a.deadline()).min(),
                    t.media_cleanup_at,
                ]
            })
            .flatten()
            .chain(self.forks.iter().filter(|g| !g.complete).map(|g| g.expires))
            .chain(self.dialogs.iter().map(|dialog| dialog.expires))
            .min()
    }
}

#[cfg(test)]
mod serial_failure_retry_tests;
