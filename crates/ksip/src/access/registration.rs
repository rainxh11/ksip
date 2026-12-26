//! Serialized, bounded access REGISTER coordinator. The caller owns transaction
//! ordering and performs all network I/O after checking the returned revision.
use super::{Candidate, PendingRegistrations, wire};
use crate::{introspection, push, upstream_auth};
use ksip_registrar::{
    Changes, CommittedRegistration, ContactMetadata, ContactUpdate, Registrar, Registration,
};
use ksip_sip::{Message, ParseLimits, StartLine};
use std::{
    collections::BTreeMap,
    net::SocketAddr,
    num::NonZeroU64,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Invalid,
    Busy,
    Stale,
    Denied,
    Upstream,
    Commit,
}

/// Host-authorized push data. Never expose this in logs or to guests.
pub struct PushBinding {
    pub device: String,
    pub provider: String,
    pub token: String,
    pub parameter: String,
    pub session_expiry: Option<String>,
}
/// Returned after a successful contact commit only. Sending it is an external
/// effect and must follow the caller's effect journal and retry policy.
pub struct Publication {
    pub aor: String,
    pub binding: PushBinding,
    pub active: bool,
}
impl Publication {
    pub fn operation(&self) -> push::Operation<'_> {
        if !self.active {
            return push::Operation::Remove {
                aor: &self.aor,
                device: &self.binding.device,
                token: Some(&self.binding.token),
            };
        }
        push::Operation::Upsert {
            aor: &self.aor,
            device: &self.binding.device,
            provider: &self.binding.provider,
            token: &self.binding.token,
            parameter: &self.binding.parameter,
            session_expiry: self.binding.session_expiry.as_deref(),
        }
    }
}
/// Transaction owner snapshot captured under its serialization boundary.
#[derive(Clone, Copy)]
pub struct Context {
    pub id: u64,
    pub now: u64,
    pub wall: u64,
    pub revision: u64,
    pub peer: SocketAddr,
}
/// Credentials remain host-owned and must never be logged.
pub struct Credentials<'a> {
    pub username: &'a str,
    pub password: &'a str,
    pub realm: &'a str,
}
pub struct Committed {
    pub response: Message,
    pub event: Option<CommittedRegistration>,
    pub publication: Option<Publication>,
}
pub struct Start {
    pub flow: NonZeroU64,
    pub alive: Arc<AtomicBool>,
    pub peer: SocketAddr,
    pub request: Message,
    pub expected_user: String,
    pub expected_tenant: String,
    /// Exact authorized AoR after `wire::initial` transforms the To URI.
    pub principal: String,
    pub advertised_host: String,
    pub upstream: SocketAddr,
    pub revision: u64,
    pub deadline: u64,
    pub push: Option<PushBinding>,
}
struct Entry {
    start: Start,
    registration: Registration,
    auth_consumed: bool,
    auth_expires_at: Option<u64>,
    transformed: Option<Message>,
    forwarded: Option<Message>,
    pending: PendingRegistrations,
    retry: upstream_auth::RetryOnce,
}
/// Each flow has at most one in-flight REGISTER. IDs are never reused.
pub struct Owner {
    entries: BTreeMap<u64, Entry>,
    next: u64,
    capacity: usize,
}
fn text_ok(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && !s.chars().any(char::is_control)
}
fn unique<'a>(message: &'a Message, name: &'a str) -> Result<Option<&'a str>, Error> {
    let mut values = message.header_values(name);
    let value = values.next();
    if values.next().is_some() {
        return Err(Error::Invalid);
    }
    Ok(value)
}
fn parse_contact(request: &Message, flow: NonZeroU64) -> Result<(ContactUpdate, String), Error> {
    let contact = unique(request, "contact")?.ok_or(Error::Invalid)?;
    if contact.len() > 2048 || contact.contains(',') {
        return Err(Error::Invalid);
    }
    let rest = contact.strip_prefix('<').ok_or(Error::Invalid)?;
    let (uri, params) = rest.split_once('>').ok_or(Error::Invalid)?;
    let mut expiry = None;
    for p in params.split(';').filter(|p| !p.trim().is_empty()) {
        let (name, value) = p.trim().split_once('=').ok_or(Error::Invalid)?;
        if !name.eq_ignore_ascii_case("expires") || expiry.is_some() {
            return Err(Error::Invalid);
        }
        expiry = Some(value.parse::<u32>().map_err(|_| Error::Invalid)?);
    }
    let global = unique(request, "expires")?
        .map(|v| v.trim().parse::<u32>().map_err(|_| Error::Invalid))
        .transpose()?;
    let expires = expiry.or(global).ok_or(Error::Invalid)?;
    if expires > 3600 {
        return Err(Error::Invalid);
    }
    Ok((
        ContactUpdate {
            uri: uri.to_owned(),
            expires,
            q: 1000,
            flow: Some(flow.get().to_string()),
        },
        contact.to_owned(),
    ))
}
fn response_for_client(response: &Message, original: &Message) -> Result<Message, Error> {
    let StartLine::Response { status, reason } = response.start_line() else {
        return Err(Error::Invalid);
    };
    let tx = original.transaction_fields().map_err(|_| Error::Invalid)?;
    let mut out = format!("SIP/2.0 {status} {reason}\r\n");
    let mut removed = false;
    let mut cseq = false;
    for (name, value) in response.headers() {
        if (name.eq_ignore_ascii_case("via") || name.eq_ignore_ascii_case("v")) && !removed {
            removed = true;
            continue;
        }
        if name.eq_ignore_ascii_case("cseq") {
            if cseq {
                return Err(Error::Invalid);
            }
            cseq = true;
            out.push_str(&format!("CSeq: {} REGISTER\r\n", tx.cseq_number));
        } else {
            out.push_str(name);
            out.push_str(": ");
            out.push_str(value);
            out.push_str("\r\n");
        }
    }
    if !removed || !cseq {
        return Err(Error::Invalid);
    }
    let mut bytes = out.into_bytes();
    bytes.extend_from_slice(b"\r\n");
    bytes.extend_from_slice(response.body());
    let base =
        Message::parse_datagram(&bytes, &ParseLimits::default()).map_err(|_| Error::Invalid)?;
    let returned = base.transaction_fields().map_err(|_| Error::Invalid)?;
    if !returned.via.same_transaction_hop(&tx.via) {
        return Err(Error::Invalid);
    }
    wire::restore_register_addresses(&base, original).map_err(|_| Error::Invalid)
}
impl Owner {
    pub fn new(capacity: usize) -> Result<Self, Error> {
        if capacity == 0 || capacity > 4096 {
            return Err(Error::Invalid);
        }
        Ok(Self {
            entries: BTreeMap::new(),
            next: 1,
            capacity,
        })
    }
    /// `submit` must be nonblocking; production callers pass Adapter::submit.
    /// Token is moved directly to the adapter and is never retained here.
    pub fn begin(
        &mut self,
        now: u64,
        start: Start,
        token: String,
        submit: impl FnOnce(u64, String, String, String, Duration) -> Result<(), introspection::Error>,
    ) -> Result<u64, Error> {
        self.expire(now);
        if self.entries.len() >= self.capacity
            || self.entries.values().any(|e| e.start.flow == start.flow)
        {
            return Err(Error::Busy);
        }
        if !start.alive.load(Ordering::Acquire)
            || start.deadline <= now
            || start.deadline - now > 120
            || start.request.serialize().len() > 16384
            || !text_ok(&start.expected_user, 128)
            || !text_ok(&start.expected_tenant, 128)
            || !text_ok(&start.principal, 256)
            || start.push.as_ref().is_some_and(|p| {
                !text_ok(&p.device, 256)
                    || !text_ok(&p.provider, 128)
                    || !text_ok(&p.token, 4096)
                    || !text_ok(&p.parameter, 1024)
                    || p.session_expiry.as_ref().is_some_and(|v| !text_ok(v, 128))
            })
        {
            return Err(Error::Invalid);
        }
        if !matches!(start.request.start_line(), StartLine::Request { method, .. } if method == "REGISTER")
        {
            return Err(Error::Invalid);
        }
        let tx = start
            .request
            .transaction_fields()
            .map_err(|_| Error::Invalid)?;
        let (contact, _) = parse_contact(&start.request, start.flow)?;
        let registration = Registration {
            aor: start.principal.clone(),
            call_id: tx.call_id.to_owned(),
            cseq: tx.cseq_number,
            updates: Changes::Contacts(vec![contact]),
        };
        let id = self.next;
        self.next = id.checked_add(1).ok_or(Error::Busy)?;
        let pending = PendingRegistrations::new(1).map_err(|_| Error::Busy)?;
        submit(
            id,
            token,
            start.expected_tenant.clone(),
            start.expected_user.clone(),
            Duration::from_secs((start.deadline - now).min(10)),
        )
        .map_err(|_| Error::Busy)?;
        self.entries.insert(
            id,
            Entry {
                start,
                registration,
                auth_consumed: false,
                auth_expires_at: None,
                transformed: None,
                forwarded: None,
                pending,
                retry: upstream_auth::RetryOnce::new(),
            },
        );
        Ok(id)
    }
    pub fn begin_with_adapter(
        &mut self,
        now: u64,
        start: Start,
        token: String,
        adapter: &introspection::Adapter,
    ) -> Result<u64, Error> {
        self.begin(now, start, token, |id, token, tenant, user, timeout| {
            adapter.submit(id, token, tenant, user, timeout)
        })
    }
    fn live(entry: &Entry, now: u64, revision: u64) -> bool {
        now < entry.start.deadline
            && entry.start.revision == revision
            && entry.start.alive.load(Ordering::Acquire)
    }
    /// Called only for the matching native transaction revision; never run HTTP here.
    pub fn authenticated(
        &mut self,
        now: u64,
        wall: u64,
        revision: u64,
        output: introspection::Output,
    ) -> Result<Message, Error> {
        let entry = self.entries.get_mut(&output.id).ok_or(Error::Stale)?;
        if !Self::live(entry, now, revision) || entry.auth_consumed {
            return Err(Error::Stale);
        }
        entry.auth_consumed = true;
        let identity = output.result.map_err(|_| Error::Denied)?;
        if identity.expires_at <= wall
            || identity.tenant != entry.start.expected_tenant
            || identity.user != entry.start.expected_user
        {
            return Err(Error::Denied);
        }
        let transformed = wire::initial(
            &entry.start.request,
            wire::Identity {
                user: &identity.user,
                tenant: &identity.tenant,
            },
            &entry.start.advertised_host,
        )
        .map_err(|_| Error::Invalid)?;
        let to = unique(&transformed.message, "to")?.ok_or(Error::Invalid)?;
        let (_, tail) = to.split_once('<').ok_or(Error::Invalid)?;
        let (uri, _) = tail.split_once('>').ok_or(Error::Invalid)?;
        if uri != entry.start.principal {
            return Err(Error::Denied);
        }
        entry.auth_expires_at = Some(identity.expires_at);
        entry.transformed = Some(transformed.message.clone());
        Ok(transformed.message)
    }
    /// Native transaction owner provides the forwarded request with its Via.
    pub fn stage(
        &mut self,
        id: u64,
        now: u64,
        revision: u64,
        forwarded: Message,
    ) -> Result<(), Error> {
        let entry = self.entries.get_mut(&id).ok_or(Error::Stale)?;
        if !Self::live(entry, now, revision) || entry.forwarded.is_some() {
            return Err(Error::Stale);
        }
        let transformed = entry.transformed.as_ref().ok_or(Error::Denied)?;
        let before = transformed
            .transaction_fields()
            .map_err(|_| Error::Invalid)?;
        let after = forwarded.transaction_fields().map_err(|_| Error::Invalid)?;
        let mut removed_top = false;
        let forwarded_headers: Vec<_> = forwarded
            .headers()
            .filter(|(name, _)| {
                if !removed_top
                    && (name.eq_ignore_ascii_case("via") || name.eq_ignore_ascii_case("v"))
                {
                    removed_top = true;
                    false
                } else {
                    true
                }
            })
            .collect();
        if !removed_top
            || forwarded_headers != transformed.headers().collect::<Vec<_>>()
            || forwarded.start_line() != transformed.start_line()
            || forwarded.body() != transformed.body()
            || forwarded.header_values("via").count() < 2
            || forwarded.header_values("via").nth(1) != transformed.header_values("via").next()
            || before.call_id != after.call_id
            || before.cseq_number != after.cseq_number
            || before.cseq_method != after.cseq_method
            || before.from_tag != after.from_tag
        {
            return Err(Error::Invalid);
        }
        let mut metadata = BTreeMap::new();
        if let Changes::Contacts(items) = &entry.registration.updates
            && items[0].expires > 0
        {
            metadata.insert(
                items[0].uri.clone(),
                ContactMetadata {
                    flow_id: Some(entry.start.flow),
                    received: Some(entry.start.peer),
                    ..Default::default()
                },
            );
        }
        entry
            .pending
            .stage(
                now,
                Candidate {
                    principal: entry.start.principal.clone(),
                    registration: entry.registration.clone(),
                    metadata,
                    forwarded: forwarded.clone(),
                    upstream: entry.start.upstream,
                    deadline: entry.start.deadline,
                },
            )
            .map_err(|_| Error::Invalid)?;
        entry.forwarded = Some(forwarded);
        Ok(())
    }
    /// Credentials must be host-owned. Caller rechecks revision before sending retry.
    pub fn retry(
        &mut self,
        context: Context,
        response: &Message,
        credentials: Credentials<'_>,
    ) -> Result<upstream_auth::Retry, Error> {
        let Context {
            id,
            now,
            wall,
            revision,
            peer,
        } = context;
        let entry = self.entries.get_mut(&id).ok_or(Error::Stale)?;
        if !Self::live(entry, now, revision) {
            return Err(Error::Stale);
        }
        if entry.auth_expires_at.is_none_or(|expiry| wall >= expiry) {
            return Err(Error::Denied);
        }
        let original = entry.forwarded.as_ref().ok_or(Error::Invalid)?;
        let retry = entry
            .retry
            .prepare(
                original,
                response,
                peer,
                entry.start.upstream,
                credentials.username,
                credentials.password,
                credentials.realm,
            )
            .map_err(|_| Error::Upstream)?;
        entry
            .pending
            .retry(now, peer, response, retry.request.clone())
            .map_err(|_| Error::Upstream)?;
        entry.forwarded = Some(retry.request.clone());
        Ok(retry)
    }
    /// Only a correlated successful response with an explicit, single Expires
    /// header can commit. Unsupported response forms fail closed.
    pub fn complete(
        &mut self,
        context: Context,
        response: &Message,
        registrar: &mut Registrar,
    ) -> Result<Committed, Error> {
        let Context {
            id,
            now,
            wall,
            revision,
            peer,
        } = context;
        let entry = self.entries.get_mut(&id).ok_or(Error::Stale)?;
        if !Self::live(entry, now, revision) {
            return Err(Error::Stale);
        }
        if entry.auth_expires_at.is_none_or(|expiry| wall >= expiry) {
            return Err(Error::Denied);
        }
        let mut granted = unique(response, "expires")?
            .ok_or(Error::Invalid)?
            .trim()
            .parse::<u32>()
            .map_err(|_| Error::Invalid)?;
        let (contact_uri, deregister) = match &entry.registration.updates {
            Changes::Contacts(items) if items.len() == 1 => {
                (items[0].uri.clone(), items[0].expires == 0)
            }
            _ => return Err(Error::Invalid),
        };
        if !deregister {
            let expected = unique(entry.forwarded.as_ref().ok_or(Error::Invalid)?, "contact")?
                .ok_or(Error::Invalid)?;
            let actual = unique(response, "contact")?.ok_or(Error::Invalid)?;
            fn bracketed_uri(value: &str) -> Option<&str> {
                let (_, rest) = value.split_once('<')?;
                let (uri, _) = rest.split_once('>')?;
                Some(uri)
            }
            if bracketed_uri(expected).is_none() || bracketed_uri(expected) != bracketed_uri(actual)
            {
                return Err(Error::Invalid);
            }
            let (_, parameters) = actual.split_once('>').ok_or(Error::Invalid)?;
            let mut contact_expiry = None;
            for parameter in parameters.split(';').filter(|p| !p.trim().is_empty()) {
                let (name, value) = parameter.trim().split_once('=').ok_or(Error::Invalid)?;
                if name.eq_ignore_ascii_case("expires") {
                    if contact_expiry.is_some() {
                        return Err(Error::Invalid);
                    }
                    contact_expiry = Some(value.parse::<u32>().map_err(|_| Error::Invalid)?);
                }
            }
            if let Some(expiry) = contact_expiry {
                granted = granted.min(expiry);
            }
        }
        let restored = response_for_client(response, &entry.start.request)?;
        let alive = Arc::clone(&entry.start.alive);
        let (response, event) = entry
            .pending
            .complete(now, peer, response, granted, registrar, |bindings| {
                if !alive.load(Ordering::Acquire) {
                    return Err(());
                }
                let expiry = if deregister {
                    0
                } else {
                    bindings
                        .iter()
                        .find(|b| b.uri == contact_uri)
                        .and_then(|b| b.expires_at.checked_sub(now))
                        .ok_or(())?
                };
                let contact = format!("<{}>;expires={}", contact_uri, expiry);
                wire::restore_register_contact(&restored, &contact).map_err(|_| ())
            })
            .map_err(|_| Error::Commit)?;
        let entry = self.entries.remove(&id).ok_or(Error::Stale)?;
        let active = matches!(&entry.registration.updates, Changes::Contacts(items) if items.iter().any(|item| item.expires > 0));
        let publication = if event.is_some() {
            entry.start.push.map(|binding| Publication {
                aor: entry.start.principal,
                binding,
                active,
            })
        } else {
            None
        };
        Ok(Committed {
            response,
            event,
            publication,
        })
    }
    pub fn disconnect(&mut self, flow: NonZeroU64) {
        self.entries.retain(|_, e| e.start.flow != flow);
    }
    pub fn expire(&mut self, now: u64) {
        self.entries
            .retain(|_, e| e.start.deadline > now && e.start.alive.load(Ordering::Acquire));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ksip_registrar::Limits;
    fn request() -> Message {
        Message::parse_datagram(b"REGISTER sip:lab.invalid SIP/2.0\r\nVia: SIP/2.0/WS client.invalid;branch=z9hG4bK-client\r\nFrom: <sip:alice@lab.invalid>;tag=client\r\nTo: <sip:alice@lab.invalid>\r\nCall-ID: synthetic\r\nCSeq: 3 REGISTER\r\nContact: <sip:alice@client.invalid;transport=ws>;expires=60\r\nContent-Length: 0\r\n\r\n", &ParseLimits::default()).unwrap()
    }
    fn flow() -> Arc<AtomicBool> {
        Arc::new(AtomicBool::new(true))
    }
    fn start(alive: Arc<AtomicBool>) -> Start {
        Start {
            flow: NonZeroU64::new(9).unwrap(),
            alive,
            peer: "127.0.0.1:4000".parse().unwrap(),
            request: request(),
            expected_user: "alice".into(),
            expected_tenant: "blue".into(),
            principal: "sip:alice.blue@lab.invalid".into(),
            advertised_host: "proxy.invalid".into(),
            upstream: "127.0.0.1:5060".parse().unwrap(),
            revision: 7,
            deadline: 30,
            push: Some(PushBinding {
                device: "device".into(),
                provider: "test".into(),
                token: "synthetic".into(),
                parameter: "parameter".into(),
                session_expiry: None,
            }),
        }
    }
    fn begin(owner: &mut Owner, alive: Arc<AtomicBool>) -> u64 {
        owner
            .begin(
                1,
                start(alive),
                "synthetic-token".into(),
                |_, _, _, _, _| Ok(()),
            )
            .unwrap()
    }
    fn output(id: u64) -> introspection::Output {
        introspection::Output {
            id,
            result: Ok(introspection::Identity {
                subject: "alice".into(),
                user: "alice".into(),
                tenant: "blue".into(),
                expires_at: 1000,
            }),
        }
    }
    fn forwarded(msg: &Message) -> Message {
        let raw = String::from_utf8(msg.serialize()).unwrap();
        let (line, rest) = raw.split_once("\r\n").unwrap();
        let raw = format!("{line}\r\nVia: SIP/2.0/UDP proxy.invalid;branch=z9hG4bK-host\r\n{rest}");
        Message::parse_datagram(raw.as_bytes(), &ParseLimits::default()).unwrap()
    }
    fn response(msg: &Message, status: u16, extra: &str) -> Message {
        let raw = String::from_utf8(msg.local_response(status, "Test").unwrap()).unwrap();
        let raw = raw.replacen("Content-Length:", &format!("{extra}Content-Length:"), 1);
        Message::parse_datagram(raw.as_bytes(), &ParseLimits::default()).unwrap()
    }
    #[test]
    fn authenticated_correlated_success_commits_and_publishes_once() {
        let mut o = Owner::new(2).unwrap();
        let live = flow();
        let id = begin(&mut o, live);
        let t = o.authenticated(2, 10, 7, output(id)).unwrap();
        let sent = forwarded(&t);
        o.stage(id, 2, 7, sent.clone()).unwrap();
        let ok = response(
            &sent,
            200,
            "Contact: <sip:alice@proxy.invalid>;expires=40\r\nExpires: 40\r\n",
        );
        let mut r = Registrar::new(Limits::default(), &["sip:alice.blue@lab.invalid"]).unwrap();
        assert!(
            o.complete(
                Context {
                    id,
                    now: 3,
                    wall: 11,
                    revision: 7,
                    peer: "127.0.0.1:5061".parse().unwrap()
                },
                &ok,
                &mut r
            )
            .is_err()
        );
        assert!(
            r.lookup(3, "sip:alice.blue@lab.invalid")
                .unwrap()
                .is_empty()
        );
        let done = o
            .complete(
                Context {
                    id,
                    now: 3,
                    wall: 11,
                    revision: 7,
                    peer: "127.0.0.1:5060".parse().unwrap(),
                },
                &ok,
                &mut r,
            )
            .unwrap();
        assert!(done.event.is_some() && done.publication.is_some());
        assert_eq!(
            done.response.header_values("contact").next(),
            Some("<sip:alice@client.invalid;transport=ws>;expires=40")
        );
        assert_eq!(done.response.transaction_fields().unwrap().cseq_number, 3);
        assert_eq!(
            r.snapshot(3, "sip:alice.blue@lab.invalid", None)
                .unwrap()
                .bindings[0]
                .metadata
                .flow_id,
            NonZeroU64::new(9)
        );
        assert!(
            o.complete(
                Context {
                    id,
                    now: 3,
                    wall: 11,
                    revision: 7,
                    peer: "127.0.0.1:5060".parse().unwrap()
                },
                &ok,
                &mut r
            )
            .is_err()
        );
    }
    #[test]
    fn disconnect_stale_revision_and_expiry_fail_closed() {
        let mut o = Owner::new(2).unwrap();
        let live = flow();
        let id = begin(&mut o, live.clone());
        assert!(matches!(
            o.authenticated(2, 10, 8, output(id)),
            Err(Error::Stale)
        ));
        let t = o.authenticated(2, 10, 7, output(id)).unwrap();
        let sent = forwarded(&t);
        o.stage(id, 2, 7, sent.clone()).unwrap();
        let ok = response(
            &sent,
            200,
            "Contact: <sip:alice@proxy.invalid>;expires=40\r\nExpires: 40\r\n",
        );
        let mut r = Registrar::new(Limits::default(), &["sip:alice.blue@lab.invalid"]).unwrap();
        assert!(matches!(
            o.complete(
                Context {
                    id,
                    now: 3,
                    wall: 1000,
                    revision: 7,
                    peer: "127.0.0.1:5060".parse().unwrap()
                },
                &ok,
                &mut r
            ),
            Err(Error::Denied)
        ));
        live.store(false, Ordering::Release);
        assert!(matches!(
            o.complete(
                Context {
                    id,
                    now: 3,
                    wall: 11,
                    revision: 7,
                    peer: "127.0.0.1:5060".parse().unwrap()
                },
                &ok,
                &mut r
            ),
            Err(Error::Stale)
        ));
        assert!(
            r.lookup(3, "sip:alice.blue@lab.invalid")
                .unwrap()
                .is_empty()
        );
        o.expire(3);
        assert!(o.entries.is_empty());
    }
    #[test]
    fn retry_preserves_client_sequence_and_commits_only_correlated_success() {
        let mut owner = Owner::new(2).unwrap();
        let id = begin(&mut owner, flow());
        let transformed = owner.authenticated(2, 10, 7, output(id)).unwrap();
        let sent = forwarded(&transformed);
        owner.stage(id, 2, 7, sent.clone()).unwrap();
        let challenge = response(
            &sent,
            401,
            "WWW-Authenticate: Digest realm=\"lab\", nonce=\"test\", qop=\"auth\"\r\n",
        );
        let peer = "127.0.0.1:5060".parse().unwrap();
        let retry = owner
            .retry(
                Context {
                    id,
                    now: 3,
                    wall: 11,
                    revision: 7,
                    peer,
                },
                &challenge,
                Credentials {
                    username: "alice",
                    password: "synthetic",
                    realm: "lab",
                },
            )
            .unwrap();
        assert_eq!(retry.request.transaction_fields().unwrap().cseq_number, 4);
        assert!(
            owner
                .retry(
                    Context {
                        id,
                        now: 3,
                        wall: 11,
                        revision: 7,
                        peer
                    },
                    &challenge,
                    Credentials {
                        username: "alice",
                        password: "synthetic",
                        realm: "lab"
                    }
                )
                .is_err()
        );
        let ok = response(
            &retry.request,
            200,
            "Contact: <sip:alice@proxy.invalid>;expires=40\r\nExpires: 40\r\n",
        );
        let mut registrar =
            Registrar::new(Limits::default(), &["sip:alice.blue@lab.invalid"]).unwrap();
        let result = owner
            .complete(
                Context {
                    id,
                    now: 4,
                    wall: 12,
                    revision: 7,
                    peer,
                },
                &ok,
                &mut registrar,
            )
            .unwrap();
        assert_eq!(result.response.transaction_fields().unwrap().cseq_number, 3);
        assert_eq!(
            registrar
                .lookup(4, "sip:alice.blue@lab.invalid")
                .unwrap()
                .len(),
            1
        );
    }
    #[test]
    fn rejects_unconfirmed_contact_and_failed_introspection() {
        let mut owner = Owner::new(2).unwrap();
        let id = begin(&mut owner, flow());
        let mut denied = output(id);
        denied.result = Err(introspection::Error::Denied);
        assert!(matches!(
            owner.authenticated(2, 10, 7, denied),
            Err(Error::Denied)
        ));
        assert!(matches!(
            owner.authenticated(2, 10, 7, output(id)),
            Err(Error::Stale)
        ));
        owner.disconnect(NonZeroU64::new(9).unwrap());
        let id = begin(&mut owner, flow());
        let transformed = owner.authenticated(2, 10, 7, output(id)).unwrap();
        let sent = forwarded(&transformed);
        owner.stage(id, 2, 7, sent.clone()).unwrap();
        let invalid = response(
            &sent,
            200,
            "Contact: <sip:other@proxy.invalid>;expires=40\r\nExpires: 40\r\n",
        );
        let peer = "127.0.0.1:5060".parse().unwrap();
        let mut registrar =
            Registrar::new(Limits::default(), &["sip:alice.blue@lab.invalid"]).unwrap();
        assert!(matches!(
            owner.complete(
                Context {
                    id,
                    now: 3,
                    wall: 11,
                    revision: 7,
                    peer
                },
                &invalid,
                &mut registrar
            ),
            Err(Error::Invalid)
        ));
        assert!(
            registrar
                .lookup(3, "sip:alice.blue@lab.invalid")
                .unwrap()
                .is_empty()
        );
    }
    #[test]
    fn upstream_contact_expiry_caps_header_expiry() {
        let mut owner = Owner::new(1).unwrap();
        let id = begin(&mut owner, flow());
        let transformed = owner.authenticated(2, 10, 7, output(id)).unwrap();
        let sent = forwarded(&transformed);
        owner.stage(id, 2, 7, sent.clone()).unwrap();
        let ok = response(
            &sent,
            200,
            "Contact: <sip:alice@proxy.invalid>;expires=5\r\nExpires: 40\r\n",
        );
        let peer = "127.0.0.1:5060".parse().unwrap();
        let mut registrar =
            Registrar::new(Limits::default(), &["sip:alice.blue@lab.invalid"]).unwrap();
        let done = owner
            .complete(
                Context {
                    id,
                    now: 3,
                    wall: 11,
                    revision: 7,
                    peer,
                },
                &ok,
                &mut registrar,
            )
            .unwrap();
        assert_eq!(
            done.response.header_values("contact").next(),
            Some("<sip:alice@client.invalid;transport=ws>;expires=5")
        );
        assert_eq!(
            registrar.lookup(3, "sip:alice.blue@lab.invalid").unwrap()[0].expires_at,
            8
        );
    }
}
