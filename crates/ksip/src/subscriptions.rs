//! Registered UDP phones can watch a local identity at trusted notifiers.
//! Only initial requests invoke the pinned Wasm policy. Native state owns
//! both directions, timers and replay. No source address comes from a URI.
mod headers;
mod policy;
mod transactions;

use crate::{generation::Generation, registration::Server};
use headers::{Event, Package, State};
use ksip_sip::{Message, StartLine};
use std::{collections::BTreeMap, net::SocketAddr, sync::Arc};
use transactions::{Replay, Table};

type Packet = (SocketAddr, Vec<u8>);
const MAX_WATCHES: usize = 128;
const MAX_PER_SOURCE: usize = 16;

struct Watch {
    phone: SocketAddr,
    provider: SocketAddr,
    retry_at: Option<u64>,
    retry_allowed: bool,
    source: String,
    target: String,
    contact: String,
    revision: u64,
    event: Event,
    phone_tag: String,
    server_tag: Option<String>,
    subscription_seq: u32,
    notification_seq: Option<u32>,
    deadline: u64,
    stopping: bool,
    subscribe: Option<(u64, u32)>,
    notify: Option<u64>,
}
impl Watch {
    fn current(&self, registrar: &mut Server, now: u64) -> bool {
        now < self.deadline
            && registrar.subscription_revision(
                &self.source,
                &self.contact,
                self.phone,
                &self.target,
                now / 1000,
            ) == Some(self.revision)
    }
    fn provider_contact(&self, peer: SocketAddr) -> String {
        format!("{}@{peer}", self.target.split_once('@').unwrap().0)
    }
    fn contains(&self, id: u64) -> bool {
        self.subscribe.is_some_and(|(key, _)| key == id) || self.notify == Some(id)
    }
}

struct Pending {
    watch: Watch,
    request: Message,
}

pub struct Relay {
    provider: SocketAddr,
    backup: Option<SocketAddr>,
    advertised: SocketAddr,
    domain: String,
    policy: policy::Policy,
    next: u64,
    recheck_at: u64,
    tx: Table,
    pending: BTreeMap<u64, Pending>,
    watches: BTreeMap<String, Watch>,
}

fn one<'a>(m: &'a Message, name: &'static str) -> Option<&'a str> {
    let mut it = m.header_values(name);
    let first = it.next()?;
    it.next().is_none().then_some(first)
}
fn address<'a>(m: &'a Message, name: &'static str, tag: Option<&str>) -> Option<&'a str> {
    let value = one(m, name)?;
    let value = if let Some(tag) = tag {
        value.strip_suffix(&format!(";tag={tag}"))?
    } else {
        value
    };
    let uri = value.strip_prefix('<')?.strip_suffix('>')?;
    (!uri.contains(['<', '>', ',', ' '])).then_some(uri)
}
fn local(uri: &str, domain: &str) -> bool {
    uri.strip_prefix("sip:")
        .and_then(|s| s.split_once('@'))
        .is_some_and(|(user, host)| {
            host == domain
                && (1..=64).contains(&user.len())
                && user
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        })
}
// Pass only the narrow event envelope. In particular never relay trust,
// credential, asserted identity, alternative routing or extension headers.
fn envelope(m: &Message) -> bool {
    m.headers().all(|(name, _)| {
        matches!(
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
                | "user-agent"
                | "supported"
                | "k"
                | "allow"
                | "allow-events"
        )
    })
}
impl Relay {
    pub fn new(
        provider: SocketAddr,
        backup: Option<SocketAddr>,
        advertised: SocketAddr,
        domain: String,
        generation: Arc<Generation>,
    ) -> std::io::Result<Self> {
        Ok(Self {
            provider,
            backup,
            advertised,
            domain,
            policy: policy::Policy::start(generation, advertised)?,
            next: 0,
            recheck_at: 0,
            tx: Table::new(),
            pending: BTreeMap::new(),
            watches: BTreeMap::new(),
        })
    }
    pub fn handles(m: &Message) -> bool {
        match m.start_line() {
            StartLine::Request { method, .. } => matches!(method.as_str(), "SUBSCRIBE" | "NOTIFY"),
            StartLine::Response { .. } => m
                .transaction_fields()
                .is_ok_and(|f| matches!(f.cseq_method, "SUBSCRIBE" | "NOTIFY")),
        }
    }
    // Called immediately after each successful REGISTER under the same UDP
    // owner. A refresh may advance the AoR revision but cannot move a watch.
    // Unregister and rebind permanently detach the old watch before another
    // request can recreate the same tuple. Pending policy checks stay pinned.
    pub fn registered(&mut self, registrar: &mut Server, now: u64) {
        self.watches.retain(|_, w| {
            let Some(revision) =
                registrar.subscription_revision(&w.source, &w.contact, w.phone, &w.target, now)
            else {
                return false;
            };
            w.revision = revision;
            true
        });
    }

    pub fn correlated(&self, m: &Message, peer: SocketAddr) -> bool {
        if !Self::handles(m) {
            return false;
        }
        if matches!(m.start_line(), StartLine::Response { .. }) {
            return self.tx.match_reply(m, peer).is_some();
        }
        let Ok(f) = m.transaction_fields() else {
            return false;
        };
        self.watches.get(f.call_id).is_some_and(|w| {
            if f.cseq_method == "NOTIFY" {
                peer == w.provider
                    && f.to_tag == Some(&w.phone_tag)
                    && f.from_tag.is_some()
                    && w.server_tag
                        .as_deref()
                        .is_none_or(|tag| f.from_tag == Some(tag))
            } else {
                peer == w.phone
                    && f.from_tag == Some(&w.phone_tag)
                    && f.to_tag == w.server_tag.as_deref()
            }
        })
    }

    pub fn tick(&mut self, registrar: &mut Server, now: u64) -> Vec<Packet> {
        let mut out = Vec::new();
        self.pending.retain(|_, p| now < p.watch.deadline);
        if now >= self.recheck_at {
            self.watches.retain(|_, w| w.current(registrar, now));
            self.recheck_at = now.saturating_add(1000);
        }
        if let Some(backup) = self.backup {
            for w in self.watches.values_mut() {
                if w.retry_at.is_some_and(|at| now >= at)
                    && w.server_tag.is_none()
                    && w.current(registrar, now)
                {
                    w.retry_at = None;
                    w.retry_allowed = false;
                    if let Some((id, _)) = w.subscribe
                        && let Some(bytes) = self.tx.retry(id, backup, self.advertised, now)
                    {
                        w.provider = backup;
                        out.push((backup, bytes));
                    }
                }
            }
        }
        for (key, packet) in self.tx.tick(now) {
            if let Some((call, w)) = self.watches.iter().find(|(_, w)| w.contains(key)) {
                if w.current(registrar, now) {
                    if let Some(packet) = packet {
                        out.push(packet);
                        continue;
                    }
                    if let Some(reply) = self.tx.timeout(key) {
                        out.push(reply);
                    }
                }
                self.watches.remove(&call.clone());
            }
        }
        while let Ok((id, allow)) = self.policy.results.try_recv() {
            let Some(Pending { mut watch, request }) = self.pending.remove(&id) else {
                continue;
            };
            if !watch.current(registrar, now) {
                continue;
            }
            if !allow {
                if let Ok(reply) = request.local_response(403, "Forbidden") {
                    out.push((watch.phone, reply));
                }
                continue;
            }
            let Ok(fields) = request.transaction_fields() else {
                continue;
            };
            if let Some(bytes) = self.tx.begin(
                now,
                &request,
                watch.phone,
                self.provider,
                self.advertised,
                id,
            ) {
                watch.deadline = now.saturating_add(35_000);
                watch.retry_at = self.backup.map(|_| now.saturating_add(16_000));
                watch.retry_allowed = self.backup.is_some();
                self.watches.insert(fields.call_id.to_owned(), watch);
                out.push((self.provider, bytes));
            }
        }
        out
    }

    pub fn receive(
        &mut self,
        m: &Message,
        peer: SocketAddr,
        registrar: &mut Server,
        now: u64,
    ) -> Option<Packet> {
        let StartLine::Request { method, uri } = m.start_line() else {
            return self.reply(m, peer, registrar, now);
        };
        let f = m.transaction_fields().ok()?;
        if !envelope(m)
            || m.via_chain().ok()?.len() != 1
            || !f.via.transport.eq_ignore_ascii_case("UDP")
            || m.max_forwards().ok()? == Some(0)
            || m.serialize().len() > 16384
        {
            return None;
        }
        match self.tx.replay(m, peer) {
            Replay::Fresh => {}
            Replay::Cached(bytes) => {
                // A provider may retransmit the terminal NOTIFY after the watch
                // has been released. A phone must still own its original binding.
                if peer != self.provider
                    && Some(peer) != self.backup
                    && !bytes.starts_with(b"SIP/2.0 408 ")
                    && !self
                        .watches
                        .get(f.call_id)
                        .is_some_and(|w| w.phone == peer && w.current(registrar, now))
                {
                    return None;
                }
                return Some((peer, bytes));
            }
            _ => return None,
        }
        let event = headers::event(m)?;
        if event.package == Package::Feature {
            return None;
        }
        let from = address(m, "from", f.from_tag)?;
        let to = address(m, "to", f.to_tag)?;
        let tag = f.from_tag?;
        let id = self.next.checked_add(1)?;
        self.next = id;
        if f.to_tag.is_none() {
            if method != "SUBSCRIBE"
                || peer == self.provider
                || Some(peer) == self.backup
                || !m.body().is_empty()
                || m.header_values("route").next().is_some()
                || m.header_values("subscription-state").next().is_some()
                || uri != to
                || !local(from, &self.domain)
                || !local(to, &self.domain)
                || self.watches.contains_key(f.call_id)
                || self.pending.len() + self.watches.len() >= MAX_WATCHES
                || self
                    .pending
                    .values()
                    .any(|p| one(&p.request, "call-id") == Some(f.call_id))
                || self
                    .watches
                    .values()
                    .chain(self.pending.values().map(|p| &p.watch))
                    .filter(|w| w.source == from)
                    .count()
                    >= MAX_PER_SOURCE
            {
                return None;
            }
            let expires = headers::expires(m)?;
            if expires == 0 {
                return None;
            }
            let contact = address(m, "contact", None)?;
            let revision = registrar.subscription_revision(from, contact, peer, to, now / 1000)?;
            let watch = Watch {
                phone: peer,
                provider: self.provider,
                retry_at: None,
                retry_allowed: false,
                source: from.into(),
                target: to.into(),
                contact: contact.into(),
                event,
                phone_tag: tag.into(),
                server_tag: None,
                subscription_seq: f.cseq_number,
                notification_seq: None,
                deadline: now.saturating_add(2000),
                stopping: false,
                subscribe: Some((id, expires)),
                notify: None,
                revision,
            };
            if self.policy.submit(id, &watch) {
                self.pending.insert(
                    id,
                    Pending {
                        watch,
                        request: m.clone(),
                    },
                );
            }
            return None;
        }
        let w = self.watches.get_mut(f.call_id)?;
        if !w.current(registrar, now)
            || event != w.event
            || one(m, "route")? != format!("<sip:{};lr>", self.advertised)
        {
            return None;
        }
        if method == "SUBSCRIBE" {
            if peer != w.phone
                || w.stopping
                || w.subscribe.is_some()
                || f.cseq_number <= w.subscription_seq
                || from != w.source
                || to != w.target
                || tag != w.phone_tag
                || f.to_tag != w.server_tag.as_deref()
                || *uri != w.provider_contact(w.provider)
                || address(m, "contact", None)? != w.contact
                || !m.body().is_empty()
                || m.header_values("subscription-state").next().is_some()
            {
                return None;
            }
            let expiry = headers::expires(m)?;
            let bytes = self
                .tx
                .begin(now, m, peer, w.provider, self.advertised, id)?;
            w.subscription_seq = f.cseq_number;
            w.subscribe = Some((id, expiry));
            Some((w.provider, bytes))
        } else {
            if method != "NOTIFY"
                || peer != w.provider
                || w.notify.is_some()
                || from != w.target
                || to != w.source
                || w.server_tag.as_deref().is_some_and(|t| tag != t)
                || f.to_tag? != w.phone_tag
                || *uri != w.contact
                || w.notification_seq.is_some_and(|s| f.cseq_number <= s)
                || (m.header_values("contact").next().is_some()
                    && address(m, "contact", None)? != w.provider_contact(w.provider))
                || !headers::valid_body(m, &event.package)
            {
                return None;
            }
            let state = headers::state(m)?;
            if w.stopping && state != State::Terminated {
                return None;
            }
            let bytes = self.tx.begin(now, m, peer, w.phone, self.advertised, id)?;
            w.server_tag = Some(tag.into());
            w.retry_at = None;
            w.retry_allowed = false;
            w.notification_seq = Some(f.cseq_number);
            w.notify = Some(id);
            match state {
                State::Active(e) | State::Pending(e) => {
                    w.deadline = w.deadline.min(now.saturating_add(u64::from(e) * 1000))
                }
                State::Terminated => {
                    w.stopping = true;
                    w.deadline = now.saturating_add(32_000);
                }
            }
            Some((w.phone, bytes))
        }
    }

    fn reply(
        &mut self,
        m: &Message,
        peer: SocketAddr,
        registrar: &mut Server,
        now: u64,
    ) -> Option<Packet> {
        let StartLine::Response { status, .. } = m.start_line() else {
            return None;
        };
        let id = self.tx.match_reply(m, peer)?;
        let f = m.transaction_fields().ok()?;
        let w = self.watches.get_mut(f.call_id)?;
        if !w.current(registrar, now)
            || !m.body().is_empty()
            || m.header_values("route").next().is_some()
            || (m.header_values("record-route").next().is_some()
                && one(m, "record-route")? != format!("<sip:{};lr>", self.advertised))
        {
            return None;
        }
        if *status < 200 {
            self.tx.provisional(id, now);
            if w.subscribe.is_some_and(|(key, _)| key == id) {
                w.retry_at = None;
            }
            if *status == 100 {
                return None;
            }
            let dest = if peer == w.provider {
                w.phone
            } else {
                w.provider
            };
            return Some((dest, m.remove_top_via().ok()?.serialize()));
        }
        let success = *status < 300;
        let mut remove = false;
        let packet = if let Some((_, requested)) = w.subscribe.filter(|(key, _)| *key == id) {
            let tag = f.to_tag?;
            if w.server_tag.as_deref().is_some_and(|t| t != tag)
                || address(m, "from", f.from_tag)? != w.source
                || address(m, "to", f.to_tag)? != w.target
            {
                return None;
            }
            if matches!(*status, 408 | 500 | 503)
                && w.retry_allowed
                && w.server_tag.is_none()
                && let Some(backup) = self.backup
                && let Some(bytes) = self.tx.retry(id, backup, self.advertised, now)
            {
                w.retry_at = None;
                w.retry_allowed = false;
                w.provider = backup;
                return Some((backup, bytes));
            }
            let granted = if success {
                let expiry = headers::expires(m)?;
                if expiry > requested
                    || address(m, "contact", None)? != w.provider_contact(w.provider)
                {
                    return None;
                }
                Some(expiry)
            } else {
                None
            };
            let packet = self.tx.finish(now, id, m)?;
            w.subscribe = None;
            w.retry_at = None;
            w.retry_allowed = false;
            if let Some(expiry) = granted {
                w.server_tag = Some(tag.into());
                w.stopping |= expiry == 0;
                w.deadline = now.saturating_add(if w.stopping {
                    32_000
                } else {
                    u64::from(expiry) * 1000
                });
            } else {
                remove = true;
            }
            packet
        } else if w.notify == Some(id) {
            if address(m, "from", f.from_tag)? != w.target
                || address(m, "to", f.to_tag)? != w.source
            {
                return None;
            }
            let packet = self.tx.finish(now, id, m)?;
            w.notify = None;
            remove = w.stopping && w.subscribe.is_none() || *status == 481;
            packet
        } else {
            return None;
        };
        if remove {
            self.watches.remove(f.call_id);
        }
        Some(packet)
    }
}
