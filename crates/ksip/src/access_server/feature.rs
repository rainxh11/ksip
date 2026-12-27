//! Opt-in feature-event proxy. One serialized native owner holds registration
//! revisions, pinned generations, dialog tags, UDP timers and exact WS flows.
mod command;
#[path = "../subscriptions/headers.rs"]
mod headers;
use super::call_path::{CallPath, Context, FeatureProof};
use headers::{Event, Package, State};
use ksip::{access::policy, generation::Generation};
use ksip_sip::{Message, ParseLimits, StartLine};
use ring::rand::{SecureRandom, SystemRandom};
use std::{
    collections::BTreeMap,
    net::{SocketAddr, UdpSocket},
    num::NonZeroU64,
    sync::Arc,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

const MAX_WATCHES: usize = 128;
const MAX_PER_FLOW: usize = 8;
const MAX_TX: usize = 512;
const TX_TTL: u64 = 32_000;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Side {
    Browser(NonZeroU64),
    Notifier(SocketAddr),
}
struct Watch {
    notifier: SocketAddr,
    proof: FeatureProof,
    source: String,
    target: String,
    contact: String,
    event: Event,
    client_tag: String,
    server_tag: Option<String>,
    subscribe_seq: u32,
    notify_seq: Option<u32>,
    deadline: u64,
    stopping: bool,
    subscribe: Option<(u64, u32)>,
    notify: Option<u64>,
    _generation: Arc<Generation>,
}
struct Pending {
    watch: Watch,
    request: Message,
    deadline: u64,
}
struct Transaction {
    id: u64,
    source: Side,
    dest: Side,
    proof: FeatureProof,
    request: Message,
    sent: Message,
    deadline: u64,
    next: u64,
    interval: u64,
    failover_at: Option<u64>,
    final_response: Option<Vec<u8>>,
    _generation: Arc<Generation>,
}
pub(super) struct Feature {
    socket: UdpSocket,
    notifier: SocketAddr,
    backup: Option<SocketAddr>,
    advertised: std::net::SocketAddr,
    domain: String,
    token: Zeroizing<String>,
    command: Option<command::Trigger>,
    policy: policy::PolicyWorker,
    watches: BTreeMap<String, Watch>,
    pending: BTreeMap<u64, Pending>,
    transactions: Vec<Transaction>,
    next: u64,
}

fn one<'a>(m: &'a Message, name: &'static str) -> Option<&'a str> {
    let mut it = m.header_values(name);
    let v = it.next()?;
    it.next().is_none().then_some(v)
}
fn address<'a>(m: &'a Message, name: &'static str, tag: Option<&str>) -> Option<&'a str> {
    let v = one(m, name)?;
    let v = if let Some(tag) = tag {
        v.strip_suffix(&format!(";tag={tag}"))?
    } else {
        v
    };
    let uri = v.strip_prefix('<')?.strip_suffix('>')?;
    (!uri.contains(['<', '>', ',', ' '])).then_some(uri)
}
fn parse(bytes: &[u8]) -> Option<Message> {
    (bytes.len() <= 16_384)
        .then(|| Message::parse_datagram(bytes, &ParseLimits::default()).ok())
        .flatten()
}
// Reconstruct the narrow envelope in both directions. Client credentials,
// asserted identity, untrusted service tokens and extension headers never pass.
fn sanitize(m: &Message) -> Option<Message> {
    let serialized = m.serialize();
    let start = serialized.split(|b| *b == b'\r').next()?;
    let mut out = start.to_vec();
    out.extend_from_slice(b"\r\n");
    for (name, value) in m.headers() {
        if matches!(
            name.to_ascii_lowercase().as_str(),
            "via"
                | "v"
                | "from"
                | "f"
                | "to"
                | "t"
                | "call-id"
                | "i"
                | "cseq"
                | "max-forwards"
                | "route"
                | "record-route"
                | "contact"
                | "m"
                | "event"
                | "o"
                | "expires"
                | "subscription-state"
                | "accept"
                | "content-type"
                | "c"
                | "content-length"
                | "l"
        ) {
            out.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
        }
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(m.body());
    parse(&out)
}
fn inject(m: &Message, proof: &FeatureProof, token: &str) -> Option<Message> {
    let raw = m.serialize();
    let end = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let mut out = raw[..end + 2].to_vec();
    out.extend_from_slice(
        format!(
            "X-Ksip-Service-Token: {token}\r\nX-Ksip-Tenant: {}\r\nX-Ksip-User: {}\r\n\r\n",
            proof.event.tenant, proof.sip_user
        )
        .as_bytes(),
    );
    out.extend_from_slice(m.body());
    parse(&out)
}
fn current(
    proof: &FeatureProof,
    calls: &CallPath,
    ctx: &mut Context<'_>,
    now: u64,
    wall: u64,
) -> bool {
    calls.feature_proof(proof.flow, ctx, now, wall).as_ref() == Some(proof)
}
fn matches_reply(sent: &Message, m: &Message) -> bool {
    let (Ok(a), Ok(b)) = (sent.transaction_fields(), m.transaction_fields()) else {
        return false;
    };
    let vias = |msg: &Message| {
        msg.header_values("via")
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };
    a.call_id == b.call_id
        && a.cseq_number == b.cseq_number
        && a.cseq_method == b.cseq_method
        && a.from_tag == b.from_tag
        && a.to_tag.is_none_or(|t| b.to_tag == Some(t))
        && vias(sent) == vias(m)
        && address(sent, "from", a.from_tag) == address(m, "from", b.from_tag)
        && address(sent, "to", a.to_tag) == address(m, "to", b.to_tag)
}
fn forward(m: &Message, advertised: SocketAddr, initial: bool) -> Option<Message> {
    let route = format!("sip:{advertised};lr");
    let mut random = [0u8; 16];
    SystemRandom::new().fill(&mut random).ok()?;
    let branch = format!(
        "z9hG4bK-{}",
        random
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    );
    m.forward_request(
        &advertised.to_string(),
        &branch,
        None,
        initial.then_some(route.as_str()),
    )
    .ok()
}

impl Transaction {
    // Retain the browser transaction and its absolute deadline. A new UDP
    // branch replaces the old one only before the first dialog is established.
    fn try_backup(
        &mut self,
        watch: &mut Watch,
        backup: Option<SocketAddr>,
        advertised: SocketAddr,
        token: &str,
        now: u64,
    ) -> Option<(Side, Vec<u8>)> {
        let backup = backup?;
        if self.dest == Side::Notifier(backup)
            || self.dest != Side::Notifier(watch.notifier)
            || watch.server_tag.is_some()
            || !watch.subscribe.is_some_and(|(id, _)| id == self.id)
            || watch.stopping
            || watch.proof != self.proof
            || now >= watch.deadline
            || now >= self.deadline
            || self.final_response.is_some()
            || self.request.transaction_fields().ok()?.to_tag.is_some()
        {
            return None;
        }
        let sent = inject(
            &forward(&self.request, advertised, true)?,
            &self.proof,
            token,
        )?;
        self.dest = Side::Notifier(backup);
        self.sent = sent;
        self.interval = 500;
        self.next = now.saturating_add(self.interval);
        self.failover_at = None;
        watch.notifier = backup;
        Some((self.dest, self.sent.serialize()))
    }
}
impl Feature {
    pub fn new(
        config: &ksip_config::Config,
        secrets: &ksip::access::secrets::EnvSecrets,
        runtime: Arc<ksip_runtime::Runtime>,
        initialization: Arc<ksip_runtime::Initialization>,
    ) -> Result<Option<Self>, &'static str> {
        let profile = config.access.as_ref().ok_or("missing access profile")?;
        let Some(feature) = &profile.feature_events else {
            return Ok(None);
        };
        let socket = UdpSocket::bind(feature.listen).map_err(|_| "feature socket unavailable")?;
        socket
            .set_nonblocking(true)
            .map_err(|_| "feature socket unavailable")?;
        Ok(Some(Self {
            command: command::Trigger::new(config, secrets)?,
            socket,
            notifier: feature.notifier,
            backup: feature.backup_notifier,
            advertised: feature.listen,
            domain: config.domain.clone(),
            token: Zeroizing::new(
                secrets
                    .feature_token()
                    .ok_or("missing feature token")?
                    .into(),
            ),
            // Existing policy ABI grants the fixed voice route. That is only
            // an allow marker; host configuration alone owns the notifier hop.
            policy: policy::PolicyWorker::new(policy::Config {
                runtime,
                initialization,
                workers: config.workers,
                capacity: config.queue_capacity,
                domain: config.domain.clone(),
                upstream: profile.upstream,
                grant: true,
            })
            .map_err(|_| "feature policy unavailable")?,
            watches: BTreeMap::new(),
            pending: BTreeMap::new(),
            transactions: Vec::new(),
            next: 0,
        }))
    }
    pub fn set_generation(&self, generation: Arc<Generation>) -> Result<(), &'static str> {
        self.policy
            .set_generation(generation)
            .map_err(|_| "feature generation rejected")
    }
    pub fn disconnect(&mut self, flow: NonZeroU64) {
        self.watches.retain(|_, w| w.proof.flow != flow);
        self.pending.retain(|_, p| p.watch.proof.flow != flow);
        self.transactions.retain(|t| t.proof.flow != flow);
        if let Some(command) = &mut self.command {
            command.disconnect(flow);
        }
    }
    pub fn live_generations(&self) -> Vec<u64> {
        self.watches
            .values()
            .map(|w| w._generation.id)
            .chain(self.pending.values().map(|p| p.watch._generation.id))
            .chain(self.transactions.iter().map(|t| t._generation.id))
            .collect()
    }
    pub fn handles_ws(&self, flow: NonZeroU64, m: &Message) -> bool {
        let Ok(fields) = m.transaction_fields() else {
            return false;
        };
        match fields.cseq_method {
            "SUBSCRIBE" => true,
            "NOTIFY" if self.command.as_ref().is_some_and(|c| c.matches(flow, m)) => true,
            "NOTIFY" if matches!(m.start_line(), StartLine::Response { .. }) => self
                .transactions
                .iter()
                .any(|t| t.dest == Side::Browser(flow) && matches_reply(&t.sent, m)),
            "NOTIFY" => headers::event(m).is_some_and(|e| e.package == Package::Feature),
            _ => false,
        }
    }
    fn send(&self, side: Side, bytes: Vec<u8>, ctx: &mut Context<'_>) {
        match side {
            Side::Browser(id) => {
                let _ = ctx.flows.send(id, bytes);
            }
            Side::Notifier(peer) => {
                let _ = self.socket.send_to(&bytes, peer);
            }
        }
    }
    fn next_id(&mut self) -> Option<u64> {
        self.next = self.next.checked_add(1)?;
        Some(self.next)
    }
    fn begin(
        &mut self,
        m: &Message,
        source: Side,
        watch: &Watch,
        id: u64,
        now: u64,
    ) -> Option<(Side, Vec<u8>)> {
        if self.transactions.len() >= MAX_TX {
            return None;
        }
        let f = m.transaction_fields().ok()?;
        let route = format!("sip:{};lr", self.advertised);
        let initial = f.cseq_method == "SUBSCRIBE" && f.to_tag.is_none();
        let m = sanitize(m)?;
        let original = m.clone();
        let m = if initial {
            m
        } else {
            m.consume_loose_route(&route).ok()?
        };
        if m.header_values("route").next().is_some() {
            return None;
        }
        let sent = forward(&m, self.advertised, initial)?;
        let (dest, sent) = match source {
            Side::Notifier(_) => (Side::Browser(watch.proof.flow), sent),
            Side::Browser(_) => (
                Side::Notifier(watch.notifier),
                inject(&sent, &watch.proof, &self.token)?,
            ),
        };
        // The browser-facing Via must describe the native reliable transport.
        let sent = if let Side::Browser(id) = dest {
            let protocol = if watch.proof.flow == id && watch.proof.secure {
                "WSS"
            } else {
                "WS"
            };
            let raw = String::from_utf8(sent.serialize()).ok()?;
            parse(
                raw.replacen("Via: SIP/2.0/UDP", &format!("Via: SIP/2.0/{protocol}"), 1)
                    .as_bytes(),
            )?
        } else {
            sent
        };
        let bytes = sent.serialize();
        self.transactions.push(Transaction {
            id,
            source,
            dest,
            proof: watch.proof.clone(),
            request: original,
            sent,
            deadline: now.saturating_add(TX_TTL),
            next: now.saturating_add(500),
            interval: 500,
            failover_at: (initial && self.backup.is_some()).then(|| now.saturating_add(2500)),
            final_response: None,
            _generation: watch._generation.clone(),
        });
        Some((dest, bytes))
    }
    pub fn receive_ws(
        &mut self,
        flow: NonZeroU64,
        m: Message,
        calls: &CallPath,
        ctx: &mut Context<'_>,
        now: u64,
        wall: u64,
    ) {
        if let Some(c) = &mut self.command
            && c.consume(flow, &m)
        {
            return;
        }
        self.receive(Side::Browser(flow), m, calls, ctx, now, wall);
    }
    fn receive(
        &mut self,
        side: Side,
        m: Message,
        calls: &CallPath,
        ctx: &mut Context<'_>,
        now: u64,
        wall: u64,
    ) {
        if let Some((dest, bytes)) = self.process(side, &m, calls, ctx, now, wall) {
            self.send(dest, bytes, ctx);
        } else if matches!(side, Side::Browser(_))
            && matches!(m.start_line(), StartLine::Request { method, .. } if method == "SUBSCRIBE")
        {
            // Pending and retransmitted requests are consumed without a second effect.
            let call = m.transaction_fields().ok().map(|f| f.call_id);
            let owned = call.is_some_and(|call| {
                self.watches.contains_key(call)
                    || self
                        .pending
                        .values()
                        .any(|p| one(&p.request, "call-id") == Some(call))
            });
            if !owned && let Ok(bytes) = m.local_response(403, "Forbidden") {
                self.send(side, bytes, ctx);
            }
        }
    }
    fn process(
        &mut self,
        side: Side,
        m: &Message,
        calls: &CallPath,
        ctx: &mut Context<'_>,
        now: u64,
        wall: u64,
    ) -> Option<(Side, Vec<u8>)> {
        if m.serialize().len() > 16_384 {
            return None;
        }
        let f = m.transaction_fields().ok()?;
        if matches!(m.start_line(), StartLine::Response { .. }) {
            return self.reply(side, m, calls, ctx, now, wall);
        }
        if m.via_chain().ok()?.len() != 1
            || m.max_forwards().ok()? == Some(0)
            || m.header_values("record-route").next().is_some()
        {
            return None;
        }
        let flow = match side {
            Side::Notifier(peer) if f.via.transport.eq_ignore_ascii_case("UDP") => {
                return self.notify(peer, m, calls, ctx, now, wall);
            }
            Side::Notifier(_) => return None,
            Side::Browser(flow) => flow,
        };
        let proof = calls.feature_proof(flow, ctx, now, wall)?;
        // Match retransmissions before CSeq checks; a conflicting tuple never replays.
        if let Some(tx) = self.transactions.iter().find(|t| {
            t.source == side
                && t.request.transaction_fields().is_ok_and(|a| {
                    a.via.same_transaction_hop(&f.via) && a.cseq_method == f.cseq_method
                })
        }) {
            return (tx.proof == proof && sanitize(m)?.serialize() == tx.request.serialize())
                .then(|| tx.final_response.clone().map(|b| (side, b)))
                .flatten();
        }
        let event = headers::event(m)?;
        if f.cseq_method != "SUBSCRIBE"
            || event.package != Package::Feature
            || !headers::valid_body(m, &Package::Feature)
            || m.header_values("subscription-state").next().is_some()
        {
            return None;
        }
        let StartLine::Request { uri, .. } = m.start_line() else {
            return None;
        };
        let source = address(m, "from", f.from_tag)?;
        let target = address(m, "to", f.to_tag)?;
        let alias = format!("sip:{}@{}", proof.sip_user, self.domain);
        if ![alias.as_str(), proof.event.aor.as_str()].contains(&source)
            || ![alias.as_str(), proof.event.aor.as_str()].contains(&target)
            || address(m, "contact", None)? != proof.contact
        {
            return None;
        }
        let expires = headers::expires(m)?;
        if f.to_tag.is_none() {
            if uri != target
                || expires == 0
                || m.header_values("route").next().is_some()
                || self.watches.contains_key(f.call_id)
                || self
                    .pending
                    .values()
                    .any(|p| one(&p.request, "call-id") == Some(f.call_id))
                || self.watches.len() + self.pending.len() >= MAX_WATCHES
                || self
                    .watches
                    .values()
                    .filter(|w| w.proof.flow == flow)
                    .count()
                    + self
                        .pending
                        .values()
                        .filter(|p| p.watch.proof.flow == flow)
                        .count()
                    >= MAX_PER_FLOW
            {
                return None;
            }
            let generation = self.policy.generation().ok()?;
            let id = self.next_id()?;
            self.policy
                .submit_feature(
                    id,
                    proof.event.registration_revision,
                    uri,
                    Instant::now() + Duration::from_millis(1500),
                    generation.clone(),
                )
                .ok()?;
            self.pending.insert(
                id,
                Pending {
                    deadline: now.saturating_add(1500),
                    request: sanitize(m)?,
                    watch: Watch {
                        notifier: self.notifier,
                        proof,
                        source: source.into(),
                        target: target.into(),
                        contact: address(m, "contact", None)?.into(),
                        event,
                        client_tag: f.from_tag?.into(),
                        server_tag: None,
                        subscribe_seq: f.cseq_number,
                        notify_seq: None,
                        deadline: now.saturating_add(TX_TTL),
                        stopping: false,
                        subscribe: Some((id, expires)),
                        notify: None,
                        _generation: generation,
                    },
                },
            );
            return None;
        }
        let mut w = self.watches.remove(f.call_id)?;
        let result = (|| {
            if now >= w.deadline
                || w.proof != proof
                || w.event != event
                || w.stopping
                || w.subscribe.is_some()
                || f.from_tag != Some(w.client_tag.as_str())
                || f.to_tag != w.server_tag.as_deref()
                || source != w.source
                || target != w.target
                || uri != &w.provider_contact()
                || f.cseq_number <= w.subscribe_seq
                || one(m, "route")? != format!("<sip:{};lr>", self.advertised)
            {
                return None;
            }
            let id = self.next_id()?;
            let packet = self.begin(m, side, &w, id, now)?;
            w.subscribe_seq = f.cseq_number;
            w.subscribe = Some((id, expires));
            Some(packet)
        })();
        self.watches.insert(f.call_id.into(), w);
        result
    }
    fn notify(
        &mut self,
        peer: SocketAddr,
        m: &Message,
        calls: &CallPath,
        ctx: &mut Context<'_>,
        now: u64,
        wall: u64,
    ) -> Option<(Side, Vec<u8>)> {
        let f = m.transaction_fields().ok()?;
        if f.cseq_method != "NOTIFY" {
            return None;
        }
        if let Some(tx) = self.transactions.iter().find(|t| {
            t.source == Side::Notifier(peer)
                && t.request.transaction_fields().is_ok_and(|a| {
                    a.via.same_transaction_hop(&f.via) && a.cseq_method == f.cseq_method
                })
        }) {
            return (current(&tx.proof, calls, ctx, now, wall)
                && sanitize(m)?.serialize() == tx.request.serialize())
            .then(|| tx.final_response.clone().map(|b| (tx.source, b)))
            .flatten();
        }
        let mut w = self.watches.remove(f.call_id)?;
        let result = (|| {
            let StartLine::Request { uri, .. } = m.start_line() else {
                return None;
            };
            if now >= w.deadline
                || !current(&w.proof, calls, ctx, now, wall)
                || w.notifier != peer
                || w.notify.is_some()
                || headers::event(m)? != w.event
                || !headers::valid_body(m, &Package::Feature)
                || address(m, "from", f.from_tag)? != w.target
                || address(m, "to", f.to_tag)? != w.source
                || f.to_tag != Some(w.client_tag.as_str())
                || f.from_tag.is_none()
                || w.server_tag
                    .as_deref()
                    .is_some_and(|t| f.from_tag != Some(t))
                || uri != &w.contact
                || w.notify_seq.is_some_and(|seq| f.cseq_number <= seq)
                || one(m, "route")? != format!("<sip:{};lr>", self.advertised)
                || (one(m, "contact").is_some()
                    && address(m, "contact", None)? != w.provider_contact())
            {
                return None;
            }
            let state = headers::state(m)?;
            if w.stopping && state != State::Terminated {
                return None;
            }
            let id = self.next_id()?;
            let packet = self.begin(m, Side::Notifier(peer), &w, id, now)?;
            w.notify = Some(id);
            w.notify_seq = Some(f.cseq_number);
            w.server_tag = Some(f.from_tag?.into());
            match state {
                State::Active(e) | State::Pending(e) => {
                    w.deadline = w.deadline.min(now.saturating_add(u64::from(e) * 1000))
                }
                State::Terminated => {
                    w.stopping = true;
                    w.deadline = now.saturating_add(TX_TTL);
                }
            }
            Some(packet)
        })();
        self.watches.insert(f.call_id.into(), w);
        result
    }
    fn reply(
        &mut self,
        side: Side,
        m: &Message,
        calls: &CallPath,
        ctx: &mut Context<'_>,
        now: u64,
        wall: u64,
    ) -> Option<(Side, Vec<u8>)> {
        let StartLine::Response { status, .. } = m.start_line() else {
            return None;
        };
        let index = self.transactions.iter().position(|t| {
            t.dest == side
                && t.final_response.is_none()
                && now < t.deadline
                && matches_reply(&t.sent, m)
        })?;
        let tx = &mut self.transactions[index];
        if !current(&tx.proof, calls, ctx, now, wall)
            || !m.body().is_empty()
            || m.header_values("route").next().is_some()
            || (m.header_values("record-route").next().is_some()
                && one(m, "record-route")? != format!("<sip:{};lr>", self.advertised))
        {
            return None;
        }
        let f = m.transaction_fields().ok()?;
        let w = self.watches.get_mut(f.call_id)?;
        if now >= w.deadline {
            return None;
        }
        if *status < 200 {
            tx.interval = 4000;
            tx.failover_at = None;
            return None;
        }
        let tag = f.to_tag?;
        let mut remove = false;
        if w.subscribe.is_some_and(|(id, _)| id == tx.id) {
            if w.server_tag.as_deref().is_some_and(|t| t != tag) {
                return None;
            }
            if matches!(*status, 408 | 500 | 503)
                && let Some(packet) =
                    tx.try_backup(w, self.backup, self.advertised, &self.token, now)
            {
                return Some(packet);
            }
            if *status < 300 {
                let expires = headers::expires(m)?;
                if expires > w.subscribe?.1 || address(m, "contact", None)? != w.provider_contact()
                {
                    return None;
                }
                w.server_tag = Some(tag.into());
                w.stopping |= expires == 0;
                w.deadline = now.saturating_add(if w.stopping {
                    TX_TTL
                } else {
                    u64::from(expires) * 1000
                });
            } else {
                remove = true
            }
            w.subscribe = None;
        } else if w.notify == Some(tx.id) {
            w.notify = None;
            remove = w.stopping && w.subscribe.is_none() || *status == 481;
        } else {
            return None;
        }
        let bytes = sanitize(&m.remove_top_via().ok()?)?.serialize();
        let dest = tx.source;
        self.transactions[index].final_response = Some(bytes.clone());
        self.transactions[index].deadline = now.saturating_add(TX_TTL);
        if remove {
            self.watches.remove(f.call_id);
        }
        Some((dest, bytes))
    }
    pub fn service(&mut self, calls: &CallPath, ctx: &mut Context<'_>, now: u64, wall: u64) {
        if let Some(c) = &mut self.command {
            c.service(calls, ctx, now, wall);
        }
        self.watches
            .retain(|_, w| now < w.deadline && current(&w.proof, calls, ctx, now, wall));
        let expired: Vec<_> = self
            .pending
            .iter()
            .filter(|(_, p)| now >= p.deadline)
            .map(|(id, _)| *id)
            .collect();
        for id in expired {
            if let Some(p) = self.pending.remove(&id)
                && current(&p.watch.proof, calls, ctx, now, wall)
                && let Ok(bytes) = p.request.local_response(504, "Server Time-out")
            {
                self.send(Side::Browser(p.watch.proof.flow), bytes, ctx);
            }
        }
        for _ in 0..32 {
            let Some(done) = self.policy.try_recv() else {
                break;
            };
            let Some(p) = self.pending.remove(&done.id) else {
                continue;
            };
            if done.revision != p.watch.proof.event.registration_revision
                || now >= p.deadline
                || !current(&p.watch.proof, calls, ctx, now, wall)
            {
                continue;
            }
            if !done.allow {
                if let Ok(bytes) = p.request.local_response(403, "Forbidden") {
                    self.send(Side::Browser(p.watch.proof.flow), bytes, ctx);
                }
                continue;
            }
            if let Some((side, bytes)) = self.begin(
                &p.request,
                Side::Browser(p.watch.proof.flow),
                &p.watch,
                done.id,
                now,
            ) {
                self.watches
                    .insert(one(&p.request, "call-id").unwrap().into(), p.watch);
                self.send(side, bytes, ctx);
            } else if let Ok(bytes) = p.request.local_response(503, "Service Unavailable") {
                self.send(Side::Browser(p.watch.proof.flow), bytes, ctx);
            }
        }
        // Give already queued replies and early NOTIFYs a chance to bind
        // the primary before evaluating the unanswered branch timer.
        let mut buffer = [0u8; 16_385];
        for _ in 0..32 {
            match self.socket.recv_from(&mut buffer) {
                Ok((len, peer)) if peer == self.notifier || Some(peer) == self.backup => {
                    if let Some(m) = parse(&buffer[..len]) {
                        self.receive(Side::Notifier(peer), m, calls, ctx, now, wall);
                    }
                }
                Ok(_) => {}
                Err(_) => break,
            }
        }
        let mut out = Vec::new();
        let mut timed_out = Vec::new();
        self.transactions.retain_mut(|t| {
            if !current(&t.proof, calls, ctx, now, wall) {
                return false;
            }
            if now >= t.deadline {
                if t.final_response.is_some() {
                    return false;
                }
                if let Ok(bytes) = t.request.local_response(408, "Request Timeout") {
                    out.push((t.source, bytes.clone()));
                    t.final_response = Some(bytes);
                }
                if let Some(call) = one(&t.request, "call-id") {
                    timed_out.push((call.to_owned(), t.id));
                }
                t.deadline = now.saturating_add(TX_TTL);
            } else if t.final_response.is_none()
                && t.failover_at.is_some_and(|deadline| now >= deadline)
            {
                t.failover_at = None;
                if let Some(watch) =
                    one(&t.request, "call-id").and_then(|call| self.watches.get_mut(call))
                    && let Some(packet) =
                        t.try_backup(watch, self.backup, self.advertised, &self.token, now)
                {
                    out.push(packet);
                }
            } else if t.final_response.is_none()
                && matches!(t.dest, Side::Notifier(_))
                && now >= t.next
            {
                // A pending renewal can outlive its watch. Keep the client
                // timeout, but stop sending credentials once ownership ends.
                if one(&t.request, "call-id")
                    .and_then(|call| self.watches.get(call))
                    .is_some_and(|w| w.owns(t.id))
                {
                    out.push((t.dest, t.sent.serialize()));
                    t.interval = (t.interval * 2).min(4000);
                    t.next = now.saturating_add(t.interval);
                } else {
                    t.next = t.deadline;
                }
            }
            true
        });
        for (call, id) in timed_out {
            if self.watches.get(&call).is_some_and(|w| w.owns(id)) {
                self.watches.remove(&call);
            }
        }
        for (side, bytes) in out {
            self.send(side, bytes, ctx);
        }
    }
}
impl Watch {
    fn owns(&self, id: u64) -> bool {
        self.subscribe.is_some_and(|(tx, _)| tx == id) || self.notify == Some(id)
    }

    fn provider_contact(&self) -> String {
        format!(
            "{}@{}",
            self.target.split_once('@').unwrap().0,
            self.notifier
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn request() -> Message {
        parse(b"SUBSCRIBE sip:m-alice@local.sip SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:5070;branch=z9hG4bK-host\r\nVia: SIP/2.0/WS browser.invalid;branch=z9hG4bK-client\r\nFrom: <sip:m-alice@local.sip>;tag=client\r\nTo: <sip:m-alice@local.sip>\r\nCall-ID: unit\r\nCSeq: 1 SUBSCRIBE\r\nEvent: as-feature-event\r\nExpires: 60\r\nContent-Length: 0\r\n\r\n").unwrap()
    }
    #[test]
    fn response_match_requires_exact_envelope_and_via_chain() {
        let sent = request();
        let raw = String::from_utf8(sent.local_response(200, "OK").unwrap()).unwrap();
        let raw = raw.replace(
            "To: <sip:m-alice@local.sip>\r\n",
            "To: <sip:m-alice@local.sip>;tag=notifier\r\n",
        );
        assert!(matches_reply(&sent, &parse(raw.as_bytes()).unwrap()));
        for bad in [
            raw.replace("branch=z9hG4bK-host", "branch=z9hG4bK-other"),
            raw.replace("branch=z9hG4bK-client", "branch=z9hG4bK-forged"),
            raw.replace("CSeq: 1", "CSeq: 2"),
            raw.replace("Call-ID: unit", "Call-ID: other"),
            raw.replace(";tag=client", ";tag=forged"),
            raw.replace("To: <sip:m-alice@local.sip>", "To: <sip:other@local.sip>"),
        ] {
            assert!(!matches_reply(&sent, &parse(bad.as_bytes()).unwrap()));
        }
    }
    #[test]
    fn sanitization_removes_all_untrusted_identity_credentials_and_extensions() {
        let raw = String::from_utf8(request().serialize()).unwrap().replace("Event:", "Authorization: secret\r\nX-Ksip-Service-Token: forged\r\nX-Ksip-Tenant: other\r\nP-Asserted-Identity: <sip:other@local.sip>\r\nX-Unknown: hidden\r\nEvent:");
        let cleaned = sanitize(&parse(raw.as_bytes()).unwrap()).unwrap();
        let text = String::from_utf8(cleaned.serialize()).unwrap();
        for forbidden in [
            "secret",
            "forged",
            "other",
            "hidden",
            "Authorization",
            "X-Ksip",
            "Asserted",
        ] {
            assert!(!text.contains(forbidden));
        }
        assert_eq!(headers::event(&cleaned).unwrap().package, Package::Feature);
        assert!(matches_reply(&cleaned, &cleaned));
    }
}
