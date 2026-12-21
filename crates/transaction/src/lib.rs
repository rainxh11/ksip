//! Bounded, deterministic single-upstream UDP transaction engine for the lab.
//! All clocks and network effects are supplied by the caller.
use ksip_sip::{Message, ParseLimits, StartLine};
use std::hash::{BuildHasher, Hasher};
use std::net::SocketAddr;
mod fork;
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TransactionId(pub u64);
impl std::fmt::Display for TransactionId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}
#[derive(Debug, Clone)]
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
    },
}
#[derive(Debug, Clone)]
pub enum RouteDecision {
    Relay { uri: String },
    Fork { uri: String, parallel: bool },
    Reply { status: u16, reason: String },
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
    method: String,
    cseq: u32,
    call_id: String,
    from_tag: Option<String>,
}
impl Key {
    fn from(message: &Message) -> Option<Self> {
        let f = message.transaction_fields().ok()?;
        if !f.via.transport.eq_ignore_ascii_case("UDP") {
            return None;
        }
        Some(Self {
            branch: f.via.branch.into(),
            sent_by: f.via.sent_by.to_ascii_lowercase(),
            method: f.cseq_method.into(),
            cseq: f.cseq_number,
            call_id: f.call_id.into(),
            from_tag: f.from_tag.map(str::to_owned),
        })
    }
    fn matches_invite(&self, invite: &Key) -> bool {
        self.branch == invite.branch
            && self.sent_by == invite.sent_by
            && self.cseq == invite.cseq
            && self.call_id == invite.call_id
            && self.from_tag == invite.from_tag
    }
}
#[derive(Clone)]
struct Dialog {
    call_id: String,
    caller_tag: String,
    callee_tag: String,
    caller_target: String,
    callee_target: String,
    peer: SocketAddr,
    expires: u64,
}
struct Transaction {
    id: TransactionId,
    revision: u64,
    key: Key,
    original: Message,
    source: SocketAddr,
    destination: SocketAddr,
    branch: String,
    forwarded: Option<Message>,
    cached: Option<Vec<u8>>,
    last_status: Option<u16>,
    deadline: u64,
    retransmit: Option<u64>,
    interval: u64,
    cancel_pending: bool,
    cancel_sent: bool,
    cancel_message: Option<Message>,
    cancel_retransmit: Option<u64>,
    cancel_interval: u64,
    server_retransmit: Option<u64>,
    server_interval: u64,
    timed_out: bool,
    timer_c_cancelled: bool,
    reserved: bool,
}
pub struct Engine {
    config: Config,
    transactions: Vec<Transaction>,
    dialogs: Vec<Dialog>,
    next_id: u64,
    branch_prefix: u64,
    forks: Vec<ForkGroup>,
}

fn user_for<'a>(uri: &'a str, domain: &str) -> Option<&'a str> {
    let rest = uri.strip_prefix("sip:")?;
    let (user, host) = rest.split_once('@')?;
    if user.is_empty() || !user.bytes().all(|b| b.is_ascii_digit()) || host != domain {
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
fn start_cancel(tx: &mut Transaction, now: u64, actions: &mut Vec<Action>) {
    if tx.cancel_sent {
        return;
    }
    if let Some(cancel) = tx.forwarded.as_ref().and_then(|m| m.derive_cancel().ok()) {
        actions.push(send(tx.destination, &cancel));
        tx.cancel_message = Some(cancel);
        tx.cancel_sent = true;
        tx.cancel_retransmit = Some(now.saturating_add(T1));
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
        let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
        hasher.write_u64(std::process::id().into());
        Self {
            config,
            transactions: Vec::new(),
            dialogs: Vec::new(),
            next_id: 1,
            branch_prefix: hasher.finish(),
            forks: Vec::new(),
        }
    }
    fn branch(&self, id: TransactionId) -> String {
        format!("z9hG4bK-ksip-{:016x}-{:016x}", self.branch_prefix, id.0)
    }
    fn proxy_uri(&self) -> String {
        format!("sip:{};lr", self.config.advertised)
    }
    fn dialog_destination(
        &self,
        key: &Key,
        to_tag: Option<&str>,
        source: SocketAddr,
        uri: &str,
    ) -> Option<SocketAddr> {
        self.dialogs.iter().find_map(|d| {
            if d.call_id != key.call_id {
                return None;
            }
            if source == self.config.trusted_ingress
                && key.from_tag.as_deref() == Some(&d.caller_tag)
                && to_tag == Some(&d.callee_tag)
                && uri == d.callee_target
            {
                Some(d.peer)
            } else if source == d.peer
                && key.from_tag.as_deref() == Some(&d.callee_tag)
                && to_tag == Some(&d.caller_tag)
                && uri == d.caller_target
            {
                Some(self.config.trusted_ingress)
            } else {
                None
            }
        })
    }
    /// Accept a parsed datagram at a monotonic time in milliseconds.
    pub fn receive(&mut self, message: Message, peer: SocketAddr, now: u64) -> Outcome {
        self.dialogs.retain(|d| now < d.expires);
        if peer != self.config.trusted_ingress
            && peer != self.config.upstream
            && Some(peer) != self.config.alternate
        {
            return unhandled();
        }
        let Some(key) = Key::from(&message) else {
            return unhandled();
        };
        match message.start_line() {
            StartLine::Response { status, .. } => {
                let status = *status;
                let branch_id = self
                    .transactions
                    .iter()
                    .find(|t| {
                        t.destination == peer
                            && t.branch == key.branch
                            && t.key.call_id == key.call_id
                            && t.key.cseq == key.cseq
                            && t.key.from_tag == key.from_tag
                    })
                    .map(|t| t.id);
                let is_cancel = key.method == "CANCEL";
                let outcome = self.response(message, key, peer, now);
                if is_cancel {
                    outcome
                } else if let Some(id) = branch_id {
                    self.fork_response(id, status, outcome, now)
                } else {
                    outcome
                }
            }
            StartLine::Request { method, uri } => {
                let method = method.clone();
                let uri = uri.clone();
                let fork_id = if method == "CANCEL" {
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
                let mut outcome = self.request(message, key, peer, now, &method, &uri);
                if let Some(id) = fork_id {
                    self.fork_cancel(id, now, &mut outcome.actions);
                }
                outcome
            }
        }
    }
    fn request(
        &mut self,
        message: Message,
        key: Key,
        peer: SocketAddr,
        now: u64,
        method: &str,
        uri: &str,
    ) -> Outcome {
        // Duplicate server transaction: replay only the most recent cached response.
        if let Some(tx) = self
            .transactions
            .iter()
            .find(|t| t.source == peer && t.key == key)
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
        if let Some(tx) = self
            .transactions
            .iter()
            .find(|t| t.source == peer && t.key == key)
        {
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
        if method == "CANCEL" && peer == self.config.trusted_ingress {
            if let Some(tx) = self.transactions.iter_mut().find(|t| {
                t.source == peer && t.key.method == "INVITE" && key.matches_invite(&t.key)
            }) {
                let mut actions: Vec<_> = local(&message, peer, 200, "OK").into_iter().collect();
                if tx.last_status.is_none_or(|s| s < 200) {
                    tx.revision = tx.revision.saturating_add(1);
                    if tx.forwarded.is_none() {
                        if let Some(Action::Send { bytes, .. }) =
                            local(&tx.original, peer, 487, "Request Terminated")
                        {
                            tx.cached = Some(bytes.clone());
                            tx.last_status = Some(487);
                            tx.deadline = now.saturating_add(LIFETIME);
                            tx.retransmit = None;
                            tx.server_retransmit = Some(now.saturating_add(T1));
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
                tx.source == peer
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
                return handled(vec![]);
            }
            let tag = message.transaction_fields().ok().and_then(|f| f.to_tag);
            if let Some(destination) = self.dialog_destination(&key, tag, peer, uri) {
                let route = message.consume_loose_route(&self.proxy_uri()).ok();
                let Some(route) = route else {
                    return handled(vec![]);
                };
                if route.header_values("route").next().is_some() {
                    return handled(vec![]);
                }
                let branch = self.branch(TransactionId(self.next_id));
                self.next_id = self.next_id.saturating_add(1);
                return handled(
                    route
                        .forward_request(&self.config.advertised.to_string(), &branch, None, None)
                        .ok()
                        .map(|m| send(destination, &m))
                        .into_iter()
                        .collect(),
                );
            }
            return handled(vec![]);
        }
        let is_initial = peer == self.config.trusted_ingress
            && method == "INVITE"
            && user_for(uri, &self.config.domain).is_some();
        let tag = message.transaction_fields().ok().and_then(|f| f.to_tag);
        let dialog_destination = self.dialog_destination(&key, tag, peer, uri);
        let in_dialog = method == "BYE" && dialog_destination.is_some();
        if !is_initial && !in_dialog {
            return unhandled();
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
                tx.source == peer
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
                        .is_some_and(|s| s.eq_ignore_ascii_case(&own_via))
                })
            {
                return handled(
                    local(&message, peer, 482, "Loop Detected")
                        .into_iter()
                        .collect(),
                );
            }
        }
        let reserved_dialogs = self.dialogs.len()
            + self
                .transactions
                .iter()
                .filter(|t| t.key.method == "INVITE" && t.last_status.is_none_or(|s| s < 200))
                .count();
        if self.transactions.len() >= self.config.max_transactions
            || self.next_id == u64::MAX
            || (is_initial && reserved_dialogs >= self.config.max_transactions)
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
        let destination = dialog_destination.unwrap_or(self.config.upstream);
        let mut tx = Transaction {
            id,
            revision: 1,
            key,
            original: message.clone(),
            source: peer,
            destination,
            branch,
            forwarded: None,
            cached: None,
            last_status: None,
            deadline: now.saturating_add(LIFETIME),
            retransmit: None,
            interval: T1,
            cancel_pending: false,
            cancel_sent: false,
            cancel_message: None,
            cancel_retransmit: None,
            cancel_interval: T1,
            server_retransmit: None,
            server_interval: T1,
            timed_out: false,
            timer_c_cancelled: false,
            reserved: false,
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
            });
            out
        } else {
            let request = message
                .consume_loose_route(&self.proxy_uri())
                .ok()
                .and_then(|m| {
                    if m.header_values("route").next().is_some() {
                        None
                    } else {
                        m.forward_request(
                            &self.config.advertised.to_string(),
                            &tx.branch,
                            None,
                            None,
                        )
                        .ok()
                    }
                });
            if let Some(request) = request {
                tx.forwarded = Some(request.clone());
                tx.retransmit = Some(now.saturating_add(T1));
                vec![send(destination, &request)]
            } else {
                return handled(vec![]);
            }
        };
        self.transactions.push(tx);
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
        if self.transactions.iter().any(|t| t.id == id && t.reserved) {
            return vec![];
        }
        let decision = match decision {
            RouteDecision::Fork { uri, parallel } => {
                return self.fork_start(id, revision, uri, parallel, now);
            }
            other => other,
        };
        let Some(tx) = self.transactions.iter_mut().find(|t| {
            t.id == id && t.revision == revision && t.forwarded.is_none() && t.last_status.is_none()
        }) else {
            return vec![];
        };
        let reply = |tx: &mut Transaction, status, reason: &str| -> Vec<Action> {
            let Some(Action::Send { peer, bytes }) = local(&tx.original, tx.source, status, reason)
            else {
                return vec![];
            };
            tx.cached = Some(bytes.clone());
            tx.last_status = Some(status);
            tx.deadline = now.saturating_add(LIFETIME);
            tx.revision = tx.revision.saturating_add(1);
            if status >= 300 && tx.key.method == "INVITE" {
                tx.server_retransmit = Some(now.saturating_add(T1));
            }
            vec![Action::Send { peer, bytes }]
        };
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
                let initial_user = match tx.original.start_line() {
                    StartLine::Request { uri, .. } => user_for(uri, &self.config.domain),
                    _ => None,
                };
                if initial_user.is_none()
                    || user_for(&uri, &self.config.target_domain) != initial_user
                {
                    return reply(tx, 403, "Forbidden");
                }
                let record_route = format!("sip:{};lr", self.config.advertised);
                match tx.original.forward_request(
                    &self.config.advertised.to_string(),
                    &tx.branch,
                    Some(&uri),
                    Some(&record_route),
                ) {
                    Ok(message) => {
                        tx.revision = tx.revision.saturating_add(1);
                        tx.forwarded = Some(message.clone());
                        tx.retransmit = Some(now.saturating_add(T1));
                        vec![send(tx.destination, &message)]
                    }
                    Err(_) => reply(tx, 500, "Server Internal Error"),
                }
            }
            _ => reply(tx, 500, "Server Internal Error"),
        }
    }
    fn response(&mut self, message: Message, key: Key, peer: SocketAddr, now: u64) -> Outcome {
        let status = match message.start_line() {
            StartLine::Response { status, .. } => *status,
            _ => return unhandled(),
        };
        let Some(tx) = self.transactions.iter_mut().find(|t| {
            t.destination == peer
                && t.branch == key.branch
                && key.sent_by == self.config.advertised.to_string().to_ascii_lowercase()
                && t.key.call_id == key.call_id
                && t.key.cseq == key.cseq
                && t.key.from_tag == key.from_tag
                && (t.key.method == key.method
                    || (t.key.method == "INVITE" && key.method == "CANCEL"))
        }) else {
            return handled(vec![]);
        };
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
        if tx.timed_out {
            if tx.key.method == "INVITE" && status >= 300 {
                return handled(
                    tx.forwarded
                        .as_ref()
                        .and_then(|m| m.derive_non2xx_ack(&message).ok())
                        .map(|m| send(tx.destination, &m))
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
            && (200..300).contains(&status)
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
        let bytes = forwarded_response.serialize();
        if previous_final.is_some()
            && status >= 300
            && tx.cached.as_deref() != Some(bytes.as_slice())
        {
            return handled(vec![]);
        }
        if previous_final.is_some() && status >= 300 {
            return handled(ack.map(|m| send(tx.destination, &m)).into_iter().collect());
        }
        let mut actions = vec![Action::Send {
            peer: tx.source,
            bytes: bytes.clone(),
        }];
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
            if previous_final.is_none() {
                tx.deadline = now.saturating_add(LIFETIME);
                if tx.key.method == "INVITE" && status >= 300 {
                    tx.server_retransmit = Some(now.saturating_add(T1));
                }
            }
            if let Some(ack) = ack {
                actions.push(send(tx.destination, &ack));
            }
            if tx.key.method == "INVITE"
                && (200..300).contains(&status)
                && let Ok(fields) = message.transaction_fields()
                && let (Some(from), Some(to)) = (fields.from_tag, fields.to_tag)
                && let (Some(caller_target), Some(callee_target)) =
                    (contact_target(&tx.original), contact_target(&message))
                && self.dialogs.len() < self.config.max_transactions
                && !self.dialogs.iter().any(|d| {
                    d.call_id == fields.call_id && d.caller_tag == from && d.callee_tag == to
                })
            {
                self.dialogs.push(Dialog {
                    call_id: fields.call_id.into(),
                    caller_tag: from.into(),
                    callee_tag: to.into(),
                    caller_target,
                    callee_target,
                    peer,
                    expires: now.saturating_add(DIALOG_LIFETIME),
                });
            }
            if previous_final.is_none() && tx.key.method == "BYE" && (200..300).contains(&status) {
                let tags = tx
                    .original
                    .transaction_fields()
                    .ok()
                    .map(|f| (f.from_tag.map(str::to_owned), f.to_tag.map(str::to_owned)));
                if let Some((Some(from), Some(to))) = tags {
                    self.dialogs.retain(|d| {
                        !(d.call_id == tx.key.call_id
                            && ((d.caller_tag == from && d.callee_tag == to)
                                || (d.caller_tag == to && d.callee_tag == from)))
                    });
                }
            }
        }
        handled(actions)
    }
    /// Advance timers. The caller must supply nondecreasing monotonic milliseconds.
    pub fn tick(&mut self, now: u64) -> Vec<Action> {
        let mut actions = Vec::new();
        self.dialogs.retain(|d| now < d.expires);
        let fork_replies: Vec<_> = self
            .forks
            .iter()
            .filter(|g| g.complete && !g.accepted)
            .filter_map(|g| Some((g.primary, g.cached.clone()?)))
            .collect();
        let held: Vec<_> = self
            .forks
            .iter()
            .filter(|g| !g.complete)
            .flat_map(|g| g.candidates.iter().map(|(id, _, _)| *id))
            .collect();
        for group in self
            .forks
            .iter()
            .filter(|g| !g.complete && now >= g.expires)
        {
            for tx in self.transactions.iter_mut().filter(|t| {
                group.contains(t.id) && !t.reserved && t.last_status.is_none_or(|s| s < 200)
            }) {
                tx.deadline = now;
                tx.timer_c_cancelled = true;
            }
        }
        self.transactions.retain_mut(|tx| {
            if tx.reserved {
                return true;
            }
            if held.contains(&tx.id) {
                return true;
            }
            if now >= tx.deadline {
                if tx.last_status.is_none_or(|s| s < 200) {
                    if tx.key.method == "INVITE"
                        && tx.last_status.is_some_and(|s| s >= 100)
                        && tx.forwarded.is_some()
                        && !tx.timer_c_cancelled
                    {
                        start_cancel(tx, now, &mut actions);
                        tx.timer_c_cancelled = true;
                        tx.deadline = now.saturating_add(LIFETIME);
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
                        tx.timed_out = true;
                        tx.revision = tx.revision.saturating_add(1);
                        tx.deadline = now.saturating_add(LIFETIME);
                        tx.retransmit = None;
                        if tx.key.method == "INVITE" {
                            tx.server_retransmit = Some(now.saturating_add(T1));
                        }
                        actions.push(Action::Send { peer, bytes });
                        return true;
                    }
                }
                return false;
            }
            if tx.retransmit.is_some_and(|at| now >= at) {
                if let Some(message) = &tx.forwarded {
                    actions.push(send(tx.destination, message));
                }
                tx.interval = tx.interval.saturating_mul(2);
                if tx.key.method != "INVITE" {
                    tx.interval = tx.interval.min(T2);
                }
                tx.retransmit = Some(now.saturating_add(tx.interval));
            }
            if tx.cancel_retransmit.is_some_and(|at| now >= at) {
                if let Some(message) = &tx.cancel_message {
                    actions.push(send(tx.destination, message));
                }
                tx.cancel_interval = tx.cancel_interval.saturating_mul(2).min(T2);
                tx.cancel_retransmit = Some(now.saturating_add(tx.cancel_interval));
            }
            if tx.server_retransmit.is_some_and(|at| now >= at) {
                if let Some(bytes) = fork_replies
                    .iter()
                    .find(|(id, _)| *id == tx.id)
                    .map(|(_, bytes)| bytes)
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
        let timeouts: Vec<_> = self
            .transactions
            .iter()
            .filter_map(|tx| {
                self.forks
                    .iter()
                    .find(|g| !g.complete && g.contains(tx.id) && !g.terminal(tx.id))?;
                if tx.timed_out && tx.last_status == Some(408) {
                    Some((tx.id, tx.source, tx.cached.clone()?))
                } else {
                    None
                }
            })
            .collect();
        for (id, source, bytes) in timeouts {
            actions.retain(|a| !matches!(a, Action::Send { peer, bytes: sent } if *peer == source && *sent == bytes));
            actions.extend(
                self.fork_response(
                    id,
                    408,
                    handled(vec![Action::Send {
                        peer: source,
                        bytes,
                    }]),
                    now,
                )
                .actions,
            );
        }
        self.forks
            .retain(|g| self.transactions.iter().any(|t| t.id == g.primary));
        actions
    }
    pub fn next_deadline(&self) -> Option<u64> {
        self.transactions
            .iter()
            .filter(|t| !t.reserved)
            .flat_map(|t| {
                [
                    Some(t.deadline),
                    t.retransmit,
                    t.cancel_retransmit,
                    t.server_retransmit,
                ]
            })
            .flatten()
            .chain(self.forks.iter().filter(|g| !g.complete).map(|g| g.expires))
            .min()
    }
}
