//! Serialized, bounded access REGISTER coordinator. The caller owns transaction
//! ordering and performs all network I/O after checking the returned revision.
use super::{Candidate, PendingRegistrations, device, wire};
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
pub struct DisconnectEvents {
    pub registrations: Vec<CommittedRegistration>,
    pub devices: Vec<device::DeviceEvent>,
}
pub struct Committed {
    pub response: Message,
    pub event: Option<CommittedRegistration>,
    pub device_event: Option<device::DeviceEvent>,
    pub publication: Option<Publication>,
}
pub struct Start {
    pub flow: NonZeroU64,
    pub alive: Arc<AtomicBool>,
    pub peer: SocketAddr,
    pub request: Message,
    /// SIP login authorized by the host account mapping, including any alias.
    pub sip_user: String,
    /// Canonical identity expected from introspection.
    pub expected_user: String,
    pub expected_tenant: String,
    /// Exact authorized AoR after `wire::initial` transforms the To URI.
    pub principal: String,
    pub advertised_host: String,
    pub upstream: SocketAddr,
    pub revision: u64,
    pub deadline: u64,
    pub push: Option<PushBinding>,
    /// Host-parsed tokenless mobile instance; never supplied by a guest.
    pub mobile_device: Option<String>,
}
struct Entry {
    start: Start,
    registration: Registration,
    methods: Vec<String>,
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
/// Keep push/device data only in the dedicated host binding, never in the
/// request handed to policy, the registrar, the PBX or a client response.
fn sanitize_register(request: &Message, parsed: &push::contact::Parsed) -> Result<Message, Error> {
    if !request.body().is_empty() {
        return Err(Error::Invalid);
    }
    let StartLine::Request { method, uri } = request.start_line() else {
        return Err(Error::Invalid);
    };
    let contact = parsed
        .sanitized_contact
        .strip_prefix('<')
        .ok_or(Error::Invalid)?;
    let (contact_uri, parameters) = contact.split_once('>').ok_or(Error::Invalid)?;
    let mut parts = contact_uri.split(';');
    let base = parts
        .next()
        .filter(|s| !s.is_empty())
        .ok_or(Error::Invalid)?;
    let mut safe_uri = base.to_owned();
    for part in parts {
        let name = part.split_once('=').map_or(part, |(n, _)| n);
        let name = name.to_ascii_lowercase();
        if name == "+sip.instance" || name == "reg-id" || name.starts_with("pn-") {
            continue;
        }
        safe_uri.push(';');
        safe_uri.push_str(part);
    }
    let mut expiry = None;
    for parameter in parameters.split(';').filter(|p| !p.is_empty()) {
        let (name, value) = parameter
            .trim()
            .split_once('=')
            .unwrap_or((parameter.trim(), ""));
        if name.eq_ignore_ascii_case("expires") {
            if expiry.is_some() {
                return Err(Error::Invalid);
            }
            expiry = Some(value.parse::<u32>().map_err(|_| Error::Invalid)?);
        }
    }
    let global = unique(request, "expires")?
        .map(|s| s.trim().parse::<u32>().map_err(|_| Error::Invalid))
        .transpose()?;
    let expires = expiry.or(global).ok_or(Error::Invalid)?;
    if parsed.unregister != (expires == 0) {
        return Err(Error::Invalid);
    }
    let safe_contact = format!("<{safe_uri}>;expires={expires}");
    let mut out = format!("{method} {uri} SIP/2.0\r\n");
    let mut wrote_contact = false;
    for (name, value) in request.headers() {
        if name.eq_ignore_ascii_case("contact") || name.eq_ignore_ascii_case("m") {
            if wrote_contact {
                return Err(Error::Invalid);
            }
            out.push_str("Contact: ");
            out.push_str(&safe_contact);
            out.push_str("\r\n");
            wrote_contact = true;
        } else if name.eq_ignore_ascii_case("x-authorization-jwt")
            || name.eq_ignore_ascii_case("x-environment")
            || name.eq_ignore_ascii_case("authorization")
            || name.eq_ignore_ascii_case("proxy-authorization")
            || crate::push::headers::private(&name.to_ascii_lowercase())
        {
            continue;
        } else {
            out.push_str(name);
            out.push_str(": ");
            out.push_str(value);
            out.push_str("\r\n");
        }
    }
    if !wrote_contact {
        return Err(Error::Invalid);
    }
    let mut bytes = out.into_bytes();
    bytes.extend_from_slice(b"\r\n");
    bytes.extend_from_slice(request.body());
    Message::parse_datagram(&bytes, &ParseLimits::default()).map_err(|_| Error::Invalid)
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
fn safe_provisional(response: &Message) -> Result<Message, Error> {
    let StartLine::Response { status, .. } = response.start_line() else {
        return Err(Error::Invalid);
    };
    let reason = if *status == 100 { "Trying" } else { "Progress" };
    let mut out = format!("SIP/2.0 {status} {reason}\r\n");
    for (name, value) in response.headers() {
        if ["via", "v", "from", "f", "to", "t", "call-id", "i", "cseq"]
            .iter()
            .any(|allowed| name.eq_ignore_ascii_case(allowed))
        {
            out.push_str(name);
            out.push_str(": ");
            out.push_str(value);
            out.push_str("\r\n");
        }
    }
    out.push_str("Content-Length: 0\r\n\r\n");
    Message::parse_datagram(out.as_bytes(), &ParseLimits::default()).map_err(|_| Error::Invalid)
}
fn set_response_expiry(response: &Message, expiry: u64) -> Result<Message, Error> {
    let StartLine::Response { status, reason } = response.start_line() else {
        return Err(Error::Invalid);
    };
    let mut out = format!("SIP/2.0 {status} {reason}\r\n");
    for (name, value) in response.headers() {
        if name.eq_ignore_ascii_case("expires") {
            continue;
        }
        out.push_str(name);
        out.push_str(": ");
        out.push_str(value);
        out.push_str("\r\n");
    }
    out.push_str(&format!("Expires: {expiry}\r\n\r\n"));
    let mut bytes = out.into_bytes();
    bytes.extend_from_slice(response.body());
    Message::parse_datagram(&bytes, &ParseLimits::default()).map_err(|_| Error::Invalid)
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
        mut start: Start,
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
            || !text_ok(&start.sip_user, 128)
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
        let private_contact = push::contact::parse(&start.request).map_err(|_| Error::Invalid)?;
        if let Some(device) = &start.mobile_device
            && (start.push.is_some()
                || !matches!(
                    private_contact.action,
                    push::contact::BindingAction::Refresh
                )
                || private_contact.device.as_deref() != Some(device.as_str()))
        {
            return Err(Error::Invalid);
        }
        start.request = sanitize_register(&start.request, &private_contact)?;
        let tx = start
            .request
            .transaction_fields()
            .map_err(|_| Error::Invalid)?;
        let (mut contact, _) = parse_contact(&start.request, start.flow)?;
        contact.q = private_contact.q;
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
                methods: private_contact.methods,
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
    /// The owner serializes this check with stage. Successful, failed and
    /// cancelled registrations leave the pending map through normal cleanup.
    pub(crate) fn check_replay_capacity(
        &self,
        id: u64,
        now: u64,
        revision: u64,
        registrar: &Registrar,
    ) -> Result<(), ksip_registrar::Error> {
        let entry = self
            .entries
            .get(&id)
            .ok_or(ksip_registrar::Error::InvalidRequest)?;
        if !Self::live(entry, now, revision) || entry.transformed.is_none() {
            return Err(ksip_registrar::Error::InvalidRequest);
        }
        let staged = self
            .entries
            .values()
            .filter(|other| {
                other.forwarded.is_some()
                    && other.start.principal == entry.start.principal
                    && Self::live(other, now, other.start.revision)
            })
            .map(|other| other.registration.call_id.as_str());
        registrar.check_replay_capacity(now, &entry.start.principal, &entry.registration, staged)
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
                sip_user: &entry.start.sip_user,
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
        let expected_hops = match transformed.max_forwards().map_err(|_| Error::Invalid)? {
            Some(0) => return Err(Error::Invalid),
            Some(value) => value - 1,
            None => 70,
        };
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
                    !name.eq_ignore_ascii_case("max-forwards")
                }
            })
            .collect();
        let expected_headers: Vec<_> = transformed
            .headers()
            .filter(|(name, _)| !name.eq_ignore_ascii_case("max-forwards"))
            .collect();
        if !removed_top
            || forwarded.max_forwards().map_err(|_| Error::Invalid)? != Some(expected_hops)
            || forwarded_headers != expected_headers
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
                    methods: entry.methods.clone(),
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
    /// Only a correlated successful response with a confirmed expiry can commit.
    pub fn complete(
        &mut self,
        context: Context,
        response: &Message,
        registrar: &mut Registrar,
        devices: &mut device::Store,
    ) -> Result<Committed, Error> {
        self.complete_with_parking_contact(context, response, registrar, devices, None)
    }
    /// Asterisk can return one permanent, host-configured parking address.
    /// It never supplies a grant, becomes a binding or reaches the client.
    pub(crate) fn complete_with_parking_contact(
        &mut self,
        context: Context,
        response: &Message,
        registrar: &mut Registrar,
        devices: &mut device::Store,
        mut parking: Option<&str>,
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
        fn expiry(value: &str) -> Result<u32, Error> {
            let value = value.trim();
            if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                return Err(Error::Invalid);
            }
            value.parse::<u32>().map_err(|_| Error::Invalid)
        }
        let header_expiry = unique(response, "expires")?.map(expiry).transpose()?;
        let (contact_uri, deregister) = match &entry.registration.updates {
            Changes::Contacts(items) if items.len() == 1 => {
                (items[0].uri.clone(), items[0].expires == 0)
            }
            _ => return Err(Error::Invalid),
        };
        let mut actual_contact = None;
        for value in response.header_values("contact") {
            if parking == Some(value) {
                parking = None;
            } else if actual_contact.replace(value).is_some() {
                return Err(Error::Invalid);
            }
        }
        let mut contact_expiry = None;
        if let Some(actual) = actual_contact {
            let expected = unique(entry.forwarded.as_ref().ok_or(Error::Invalid)?, "contact")?
                .ok_or(Error::Invalid)?;
            fn bracketed_uri(value: &str) -> Option<&str> {
                let rest = value.strip_prefix('<')?;
                let (uri, _) = rest.split_once('>')?;
                Some(uri)
            }
            if actual.contains(',')
                || bracketed_uri(expected).is_none()
                || bracketed_uri(expected) != bracketed_uri(actual)
            {
                return Err(Error::Invalid);
            }
            let (_, parameters) = actual.split_once('>').ok_or(Error::Invalid)?;
            for parameter in parameters.split(';').filter(|p| !p.trim().is_empty()) {
                let (name, value) = parameter.trim().split_once('=').ok_or(Error::Invalid)?;
                if name.eq_ignore_ascii_case("expires") {
                    if contact_expiry.is_some() {
                        return Err(Error::Invalid);
                    }
                    contact_expiry = Some(expiry(value)?);
                }
            }
        } else if !deregister {
            return Err(Error::Invalid);
        }
        let granted = if deregister {
            if header_expiry.is_some_and(|v| v != 0) || contact_expiry.is_some_and(|v| v != 0) {
                return Err(Error::Invalid);
            }
            0
        } else {
            match (header_expiry, contact_expiry) {
                (Some(a), Some(b)) => a.min(b),
                (Some(a), None) | (None, Some(a)) => a,
                (None, None) => return Err(Error::Invalid),
            }
        };
        // An upstream grant can outlive the identity that authorized it.
        // Bound the native lease and both expiry fields sent to the client.
        let remaining = entry
            .auth_expires_at
            .ok_or(Error::Denied)?
            .saturating_sub(wall);
        let granted = granted.min(u32::try_from(remaining).unwrap_or(u32::MAX));
        if !deregister && granted == 0 {
            return Err(Error::Invalid);
        }
        let restored = response_for_client(response, &entry.start.request)?;
        if deregister {
            let snapshot = registrar
                .snapshot(now, &entry.start.principal, None)
                .map_err(|_| Error::Commit)?;
            if snapshot.bindings.iter().any(|b| {
                b.binding.uri == contact_uri && b.metadata.flow_id != Some(entry.start.flow)
            }) {
                return Err(Error::Denied);
            }
        }
        let alive = Arc::clone(&entry.start.alive);
        let mut next_registrar = registrar.clone();
        let mut next_devices = devices.clone();
        let (response, event) = entry
            .pending
            .complete(
                now,
                peer,
                response,
                granted,
                &mut next_registrar,
                |bindings| {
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
                    let response =
                        wire::restore_register_contact(&restored, &contact).map_err(|_| ())?;
                    set_response_expiry(&response, expiry).map_err(|_| ())
                },
            )
            .map_err(|_| Error::Commit)?;
        let device_event = match (&event, &entry.start.push) {
            (Some(committed), Some(binding)) if !deregister => Some(
                next_devices
                    .confirm(
                        now,
                        device::Claim {
                            tenant: &entry.start.expected_tenant,
                            aor: &entry.start.principal,
                            device_key: &binding.device,
                            contact: &contact_uri,
                            flow: entry.start.flow,
                        },
                        committed.revision,
                        &mut next_registrar,
                    )
                    .map_err(|_| Error::Commit)?,
            ),
            (Some(committed), Some(binding)) => next_devices
                .remove(
                    now,
                    device::Claim {
                        tenant: &entry.start.expected_tenant,
                        aor: &entry.start.principal,
                        device_key: &binding.device,
                        contact: &contact_uri,
                        flow: entry.start.flow,
                    },
                    committed.revision,
                )
                .map_err(|_| Error::Commit)?,
            (Some(committed), None) if entry.start.mobile_device.is_some() && !deregister => Some(
                next_devices
                    .confirm_existing_mobile(
                        now,
                        device::Claim {
                            tenant: &entry.start.expected_tenant,
                            aor: &entry.start.principal,
                            device_key: entry
                                .start
                                .mobile_device
                                .as_deref()
                                .ok_or(Error::Invalid)?,
                            contact: &contact_uri,
                            flow: entry.start.flow,
                        },
                        committed.revision,
                        &mut next_registrar,
                    )
                    .map_err(|_| Error::Denied)?,
            ),
            (Some(committed), None) if !deregister => Some(
                next_devices
                    .confirm_browser(
                        now,
                        device::BrowserClaim {
                            tenant: &entry.start.expected_tenant,
                            aor: &entry.start.principal,
                            contact: &contact_uri,
                            flow: entry.start.flow,
                        },
                        committed.revision,
                        &mut next_registrar,
                    )
                    .map_err(|_| Error::Commit)?,
            ),
            (Some(committed), None) => next_devices
                .remove_browser(
                    now,
                    device::BrowserClaim {
                        tenant: &entry.start.expected_tenant,
                        aor: &entry.start.principal,
                        contact: &contact_uri,
                        flow: entry.start.flow,
                    },
                    committed.revision,
                )
                .map_err(|_| Error::Commit)?,
            _ => None,
        };
        if !alive.load(Ordering::Acquire) {
            return Err(Error::Stale);
        }
        *registrar = next_registrar;
        *devices = next_devices;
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
            device_event,
            publication,
        })
    }
    /// Restore a correlated provisional response without committing or consuming
    /// the pending registration. The caller owns transaction deduplication.
    pub fn provisional(&self, context: Context, response: &Message) -> Result<Message, Error> {
        let entry = self.entries.get(&context.id).ok_or(Error::Stale)?;
        if !Self::live(entry, context.now, context.revision) || context.peer != entry.start.upstream
        {
            return Err(Error::Stale);
        }
        if entry
            .auth_expires_at
            .is_none_or(|expiry| context.wall >= expiry)
        {
            return Err(Error::Denied);
        }
        if !matches!(
            response.start_line(),
            StartLine::Response {
                status: 100..=199,
                ..
            }
        ) {
            return Err(Error::Invalid);
        }
        let expected = entry
            .forwarded
            .as_ref()
            .ok_or(Error::Invalid)?
            .transaction_fields()
            .map_err(|_| Error::Invalid)?;
        let actual = response.transaction_fields().map_err(|_| Error::Invalid)?;
        if !expected.via.same_transaction_hop(&actual.via)
            || expected.call_id != actual.call_id
            || expected.cseq_number != actual.cseq_number
            || expected.cseq_method != actual.cseq_method
            || expected.from_tag != actual.from_tag
            || (expected.to_tag.is_some() && expected.to_tag != actual.to_tag)
        {
            return Err(Error::Invalid);
        }
        safe_provisional(&response_for_client(response, &entry.start.request)?)
    }
    /// Consume a matched terminal upstream failure without committing a binding.
    /// Upstream authentication challenges are never forwarded to the client.
    pub fn reject(&mut self, context: Context, response: &Message) -> Result<Message, Error> {
        let entry = self.entries.get(&context.id).ok_or(Error::Stale)?;
        if !Self::live(entry, context.now, context.revision) || context.peer != entry.start.upstream
        {
            return Err(Error::Stale);
        }
        let status = match response.start_line() {
            StartLine::Response { status, .. } if *status >= 300 => *status,
            _ => return Err(Error::Invalid),
        };
        let expected = entry
            .forwarded
            .as_ref()
            .ok_or(Error::Invalid)?
            .transaction_fields()
            .map_err(|_| Error::Invalid)?;
        let actual = response.transaction_fields().map_err(|_| Error::Invalid)?;
        if !expected.via.same_transaction_hop(&actual.via)
            || expected.call_id != actual.call_id
            || expected.cseq_number != actual.cseq_number
            || expected.cseq_method != actual.cseq_method
            || expected.from_tag != actual.from_tag
        {
            return Err(Error::Invalid);
        }
        let code = if status == 401 || status == 407 {
            502
        } else {
            status
        };
        let bytes = entry
            .start
            .request
            .local_response(code, "Upstream Failure")
            .map_err(|_| Error::Invalid)?;
        let restored =
            Message::parse_datagram(&bytes, &ParseLimits::default()).map_err(|_| Error::Invalid)?;
        self.entries.remove(&context.id);
        Ok(restored)
    }
    /// The transport must first mark the flow dead and serialize this operation
    /// with routing. Deliver returned events only after releasing that boundary.
    pub fn disconnect(
        &mut self,
        now: u64,
        flow: NonZeroU64,
        registrar: &mut Registrar,
        devices: &mut device::Store,
    ) -> Result<DisconnectEvents, Error> {
        let mut next_registrar = registrar.clone();
        let mut next_devices = devices.clone();
        let registrations = next_registrar
            .invalidate_flow(now, flow)
            .map_err(|_| Error::Commit)?;
        let device_events = next_devices
            .invalidate_flow(now, flow, &mut next_registrar)
            .map_err(|_| Error::Commit)?;
        *registrar = next_registrar;
        *devices = next_devices;
        self.entries.retain(|_, entry| entry.start.flow != flow);
        Ok(DisconnectEvents {
            registrations,
            devices: device_events,
        })
    }
    /// Discard a pending operation after its native transaction ends.
    pub fn cancel(&mut self, id: u64) {
        self.entries.remove(&id);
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
            sip_user: "alice".into(),
            expected_user: "alice".into(),
            expected_tenant: "blue".into(),
            principal: "sip:alice.blue@lab.invalid".into(),
            advertised_host: "proxy.invalid".into(),
            upstream: "127.0.0.1:5060".parse().unwrap(),
            revision: 7,
            deadline: 30,
            mobile_device: None,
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
        msg.forward_request("proxy.invalid", "z9hG4bK-host", None, None)
            .unwrap()
    }
    fn response(msg: &Message, status: u16, extra: &str) -> Message {
        let raw = String::from_utf8(msg.local_response(status, "Test").unwrap()).unwrap();
        let raw = raw.replacen("Content-Length:", &format!("{extra}Content-Length:"), 1);
        Message::parse_datagram(raw.as_bytes(), &ParseLimits::default()).unwrap()
    }
    #[test]
    fn staged_call_id_occupies_last_slot_until_cancel() {
        let mut owner = Owner::new(2).unwrap();
        let registrar = Registrar::new(
            Limits {
                max_call_ids_per_aor: 1,
                ..Limits::default()
            },
            &["sip:alice.blue@lab.invalid"],
        )
        .unwrap();
        let first = begin(&mut owner, flow());
        let mut second_start = start(flow());
        second_start.flow = NonZeroU64::new(10).unwrap();
        let raw = String::from_utf8(request().serialize())
            .unwrap()
            .replace("Call-ID: synthetic", "Call-ID: second");
        second_start.request =
            Message::parse_datagram(raw.as_bytes(), &ParseLimits::default()).unwrap();
        let second = owner
            .begin(
                1,
                second_start,
                "synthetic-token".into(),
                |_, _, _, _, _| Ok(()),
            )
            .unwrap();
        let first_msg = owner.authenticated(2, 10, 7, output(first)).unwrap();
        owner.authenticated(2, 10, 7, output(second)).unwrap();
        owner
            .check_replay_capacity(first, 2, 7, &registrar)
            .unwrap();
        owner.stage(first, 2, 7, forwarded(&first_msg)).unwrap();
        assert_eq!(
            owner.check_replay_capacity(second, 2, 7, &registrar),
            Err(ksip_registrar::Error::LimitExceeded)
        );
        owner.cancel(first);
        owner
            .check_replay_capacity(second, 2, 7, &registrar)
            .unwrap();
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
        let mut devices = device::Store::new(4).unwrap();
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
                &mut r,
                &mut devices,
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
                &mut devices,
            )
            .unwrap();
        assert!(done.event.is_some() && done.publication.is_some());
        let device_event = done.device_event.as_ref().unwrap();
        assert!(
            devices
                .recheck(3, device_event, &mut r, |id| id.get() == 9)
                .is_ok()
        );
        assert!(matches!(
            devices.recheck(3, device_event, &mut r, |_| false),
            Err(device::Error::Stale)
        ));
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
                &mut r,
                &mut devices,
            )
            .is_err()
        );
    }
    #[test]
    fn browser_registration_emits_flow_scoped_device_and_disconnect_removes_it() {
        let mut owner = Owner::new(1).unwrap();
        let live = flow();
        let mut initial = start(live.clone());
        initial.push = None;
        let flow_id = initial.flow;
        let id = owner
            .begin(1, initial, "token".into(), |_, _, _, _, _| Ok(()))
            .unwrap();
        let sent = forwarded(&owner.authenticated(2, 10, 7, output(id)).unwrap());
        owner.stage(id, 2, 7, sent.clone()).unwrap();
        let ok = response(
            &sent,
            200,
            "Contact: <sip:alice@proxy.invalid>;expires=40\r\nExpires: 40\r\n",
        );
        let mut registrar =
            Registrar::new(Limits::default(), &["sip:alice.blue@lab.invalid"]).unwrap();
        let mut devices = device::Store::new(1).unwrap();
        let committed = owner
            .complete(
                Context {
                    id,
                    now: 3,
                    wall: 11,
                    revision: 7,
                    peer: "127.0.0.1:5060".parse().unwrap(),
                },
                &ok,
                &mut registrar,
                &mut devices,
            )
            .unwrap();
        assert!(committed.publication.is_none());
        let event = committed.device_event.unwrap();
        assert!(event.active);
        assert!(
            devices
                .recheck(3, &event, &mut registrar, |id| id == flow_id)
                .is_ok()
        );
        live.store(false, Ordering::Release);
        let removed = owner
            .disconnect(4, flow_id, &mut registrar, &mut devices)
            .unwrap();
        assert_eq!(removed.devices.len(), 1);
        assert!(!removed.devices[0].active);
        assert!(removed.devices[0].device == event.device);
        assert!(
            devices
                .recheck(4, &event, &mut registrar, |_| true)
                .is_err()
        );
        assert!(
            owner
                .disconnect(4, flow_id, &mut registrar, &mut devices)
                .unwrap()
                .devices
                .is_empty()
        );
    }
    #[test]
    fn upstream_contact_only_expiry_is_accepted_and_normalized() {
        let mut owner = Owner::new(1).unwrap();
        let mut initial = start(flow());
        initial.push = None;
        let id = owner
            .begin(1, initial, "token".into(), |_, _, _, _, _| Ok(()))
            .unwrap();
        let sent = forwarded(&owner.authenticated(2, 10, 7, output(id)).unwrap());
        owner.stage(id, 2, 7, sent.clone()).unwrap();
        let ok = response(
            &sent,
            200,
            "Contact: <sip:alice@proxy.invalid>;expires=299\r\n",
        );
        let mut registrar =
            Registrar::new(Limits::default(), &["sip:alice.blue@lab.invalid"]).unwrap();
        let mut devices = device::Store::new(1).unwrap();
        let result = owner
            .complete(
                Context {
                    id,
                    now: 3,
                    wall: 11,
                    revision: 7,
                    peer: "127.0.0.1:5060".parse().unwrap(),
                },
                &ok,
                &mut registrar,
                &mut devices,
            )
            .unwrap();
        assert_eq!(
            result.response.header_values("expires").collect::<Vec<_>>(),
            vec!["59"]
        );
        assert_eq!(
            result.response.header_values("contact").next(),
            Some("<sip:alice@client.invalid;transport=ws>;expires=59")
        );
        assert!(result.device_event.is_some());
    }
    #[test]
    fn local_lease_and_client_expiry_stop_at_identity_deadline() {
        let mut owner = Owner::new(1).unwrap();
        let mut initial = start(flow());
        initial.push = None;
        let id = owner
            .begin(1, initial, "token".into(), |_, _, _, _, _| Ok(()))
            .unwrap();
        let sent = forwarded(&owner.authenticated(2, 995, 7, output(id)).unwrap());
        owner.stage(id, 2, 7, sent.clone()).unwrap();
        let response = response(
            &sent,
            200,
            "Contact: <sip:alice@proxy.invalid>;expires=299\r\n",
        );
        let mut registrar =
            Registrar::new(Limits::default(), &["sip:alice.blue@lab.invalid"]).unwrap();
        let mut devices = device::Store::new(1).unwrap();
        let result = owner
            .complete(
                Context {
                    id,
                    now: 3,
                    wall: 997,
                    revision: 7,
                    peer: "127.0.0.1:5060".parse().unwrap(),
                },
                &response,
                &mut registrar,
                &mut devices,
            )
            .unwrap();
        assert_eq!(result.response.header_values("expires").next(), Some("3"));
        assert!(
            result
                .response
                .header_values("contact")
                .next()
                .unwrap()
                .ends_with(";expires=3")
        );
        assert_eq!(
            registrar
                .lookup(5, "sip:alice.blue@lab.invalid")
                .unwrap()
                .len(),
            1
        );
        assert!(
            registrar
                .lookup(6, "sip:alice.blue@lab.invalid")
                .unwrap()
                .is_empty()
        );
    }
    #[test]
    fn upstream_expiry_missing_duplicate_mismatched_or_invalid_is_rejected() {
        for fields in [
            "Contact: <sip:alice@proxy.invalid>\r\n",
            "Contact: <sip:alice@proxy.invalid>;expires=30;expires=40\r\n",
            "Contact: <sip:alice@proxy.invalid>;expires=bad\r\n",
            "Contact: <sip:other@proxy.invalid>;expires=30\r\n",
            "Contact: <sip:alice@proxy.invalid>;expires=30\r\nExpires: 30\r\nExpires: 30\r\n",
            "Contact: <sip:alice@proxy.invalid>;expires=0\r\n",
        ] {
            let mut owner = Owner::new(1).unwrap();
            let id = begin(&mut owner, flow());
            let sent = forwarded(&owner.authenticated(2, 10, 7, output(id)).unwrap());
            owner.stage(id, 2, 7, sent.clone()).unwrap();
            let ok = response(&sent, 200, fields);
            let mut registrar =
                Registrar::new(Limits::default(), &["sip:alice.blue@lab.invalid"]).unwrap();
            let mut devices = device::Store::new(1).unwrap();
            assert!(
                owner
                    .complete(
                        Context {
                            id,
                            now: 3,
                            wall: 11,
                            revision: 7,
                            peer: "127.0.0.1:5060".parse().unwrap()
                        },
                        &ok,
                        &mut registrar,
                        &mut devices
                    )
                    .is_err()
            );
            assert!(
                registrar
                    .lookup(3, "sip:alice.blue@lab.invalid")
                    .unwrap()
                    .is_empty()
            );
        }
    }
    #[test]
    fn parking_contact_cannot_supply_a_grant_or_hide_unexpected_bindings() {
        let parking = "<sip:alice.blue@ksip:5062>";
        let live = "Contact: <sip:alice@proxy.invalid>;expires=30\r\n";
        for (allowed, fields) in [
            (None, format!("{live}Contact: {parking}\r\n")),
            (
                Some(parking),
                format!("Contact: {parking}\r\nExpires: 30\r\n"),
            ),
            (
                Some(parking),
                format!("{live}m: {parking}\r\nContact: {parking}\r\n"),
            ),
            (
                Some(parking),
                format!("{live}m: <sip:alice.red@ksip:5062>\r\n"),
            ),
            (
                Some(parking),
                format!("{live}Contact: {parking};expires=12\r\n"),
            ),
            (Some(parking), format!("{live}{live}Contact: {parking}\r\n")),
        ] {
            let mut owner = Owner::new(1).unwrap();
            let id = begin(&mut owner, flow());
            let sent = forwarded(&owner.authenticated(2, 10, 7, output(id)).unwrap());
            owner.stage(id, 2, 7, sent.clone()).unwrap();
            let ok = response(&sent, 200, &fields);
            let mut registrar =
                Registrar::new(Limits::default(), &["sip:alice.blue@lab.invalid"]).unwrap();
            let mut devices = device::Store::new(1).unwrap();
            let context = Context {
                id,
                now: 3,
                wall: 11,
                revision: 7,
                peer: "127.0.0.1:5060".parse().unwrap(),
            };
            assert!(matches!(
                owner.complete_with_parking_contact(
                    context,
                    &ok,
                    &mut registrar,
                    &mut devices,
                    allowed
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
    }
    #[test]
    fn browser_unregister_deactivates_device_without_push_publication() {
        let mut owner = Owner::new(1).unwrap();
        let live = flow();
        let mut initial = start(live.clone());
        initial.push = None;
        let id = owner
            .begin(1, initial, "token".into(), |_, _, _, _, _| Ok(()))
            .unwrap();
        let sent = forwarded(&owner.authenticated(2, 10, 7, output(id)).unwrap());
        owner.stage(id, 2, 7, sent.clone()).unwrap();
        let mut registrar =
            Registrar::new(Limits::default(), &["sip:alice.blue@lab.invalid"]).unwrap();
        let mut devices = device::Store::new(1).unwrap();
        let context = Context {
            id,
            now: 3,
            wall: 11,
            revision: 7,
            peer: "127.0.0.1:5060".parse().unwrap(),
        };
        let ok = response(
            &sent,
            200,
            "Contact: <sip:alice@proxy.invalid>;expires=40\r\nExpires: 40\r\n",
        );
        let active = owner
            .complete(context, &ok, &mut registrar, &mut devices)
            .unwrap()
            .device_event
            .unwrap();
        let mut end = start(live);
        end.push = None;
        let raw = String::from_utf8(end.request.serialize())
            .unwrap()
            .replace("CSeq: 3 REGISTER", "CSeq: 4 REGISTER")
            .replace("expires=60", "expires=0");
        end.request = Message::parse_datagram(raw.as_bytes(), &ParseLimits::default()).unwrap();
        let next_id = owner
            .begin(4, end, "token".into(), |_, _, _, _, _| Ok(()))
            .unwrap();
        let sent = forwarded(&owner.authenticated(5, 12, 7, output(next_id)).unwrap());
        owner.stage(next_id, 5, 7, sent.clone()).unwrap();
        let ok = response(&sent, 200, "");
        let removed = owner
            .complete(
                Context {
                    id: next_id,
                    now: 6,
                    wall: 13,
                    ..context
                },
                &ok,
                &mut registrar,
                &mut devices,
            )
            .unwrap();
        assert_eq!(removed.response.header_values("expires").next(), Some("0"));
        assert!(removed.publication.is_none());
        let inactive = removed.device_event.unwrap();
        assert!(!inactive.active && inactive.device == active.device);
        assert!(
            devices
                .recheck(6, &active, &mut registrar, |_| true)
                .is_err()
        );
    }
    #[test]
    fn tokenless_mobile_refresh_requires_prior_same_scoped_device() {
        let mut owner = Owner::new(1).unwrap();
        let mut registrar =
            Registrar::new(Limits::default(), &["sip:alice.blue@lab.invalid"]).unwrap();
        let mut devices = device::Store::new(4).unwrap();
        let original_flow = NonZeroU64::new(9).unwrap();
        let live = flow();
        let id = begin(&mut owner, live.clone());
        let sent = forwarded(&owner.authenticated(2, 10, 7, output(id)).unwrap());
        owner.stage(id, 2, 7, sent.clone()).unwrap();
        let ok = response(
            &sent,
            200,
            "Contact: <sip:alice@proxy.invalid>;expires=40\r\nExpires: 40\r\n",
        );
        let first = owner
            .complete(
                Context {
                    id,
                    now: 3,
                    wall: 11,
                    revision: 7,
                    peer: "127.0.0.1:5060".parse().unwrap(),
                },
                &ok,
                &mut registrar,
                &mut devices,
            )
            .unwrap()
            .device_event
            .unwrap();
        live.store(false, Ordering::Release);
        owner
            .disconnect(4, original_flow, &mut registrar, &mut devices)
            .unwrap();
        let new_flow = NonZeroU64::new(10).unwrap();
        let mut refresh = start(flow());
        refresh.flow = new_flow;
        refresh.push = None;
        refresh.mobile_device = Some("device".into());
        let raw = String::from_utf8(refresh.request.serialize())
            .unwrap()
            .replace(
                ";expires=60",
                ";+sip.instance=\"<urn:uuid:device>\";expires=60",
            )
            .replace("CSeq: 3 REGISTER", "CSeq: 4 REGISTER");
        refresh.request = Message::parse_datagram(raw.as_bytes(), &ParseLimits::default()).unwrap();
        assert!(devices.known_mobile(5, "blue", "sip:alice.blue@lab.invalid", "device", new_flow));
        let id = owner
            .begin(5, refresh, "token".into(), |_, _, _, _, _| Ok(()))
            .unwrap();
        let sent = forwarded(&owner.authenticated(6, 12, 7, output(id)).unwrap());
        owner.stage(id, 6, 7, sent.clone()).unwrap();
        let ok = response(
            &sent,
            200,
            "Contact: <sip:alice@proxy.invalid>;expires=40\r\n",
        );
        let done = owner
            .complete(
                Context {
                    id,
                    now: 7,
                    wall: 13,
                    revision: 7,
                    peer: "127.0.0.1:5060".parse().unwrap(),
                },
                &ok,
                &mut registrar,
                &mut devices,
            )
            .unwrap();
        assert!(done.publication.is_none());
        let refreshed = done.device_event.unwrap();
        assert!(refreshed.device == first.device && refreshed.active);
        assert!(devices.matches_mobile_event(&refreshed, "device"));
        assert!(
            devices
                .recheck(7, &refreshed, &mut registrar, |f| f == new_flow)
                .is_ok()
        );
    }
    #[test]
    fn unknown_tokenless_mobile_cannot_commit_or_fall_back_to_browser() {
        let mut owner = Owner::new(1).unwrap();
        let mut initial = start(flow());
        initial.push = None;
        initial.mobile_device = Some("unknown".into());
        let raw = String::from_utf8(initial.request.serialize())
            .unwrap()
            .replace(
                ";expires=60",
                ";+sip.instance=\"<urn:uuid:unknown>\";expires=60",
            );
        initial.request = Message::parse_datagram(raw.as_bytes(), &ParseLimits::default()).unwrap();
        let id = owner
            .begin(1, initial, "token".into(), |_, _, _, _, _| Ok(()))
            .unwrap();
        let sent = forwarded(&owner.authenticated(2, 10, 7, output(id)).unwrap());
        owner.stage(id, 2, 7, sent.clone()).unwrap();
        let ok = response(
            &sent,
            200,
            "Contact: <sip:alice@proxy.invalid>;expires=40\r\n",
        );
        let mut registrar =
            Registrar::new(Limits::default(), &["sip:alice.blue@lab.invalid"]).unwrap();
        let mut devices = device::Store::new(1).unwrap();
        assert!(
            owner
                .complete(
                    Context {
                        id,
                        now: 3,
                        wall: 11,
                        revision: 7,
                        peer: "127.0.0.1:5060".parse().unwrap()
                    },
                    &ok,
                    &mut registrar,
                    &mut devices
                )
                .is_err()
        );
        assert!(
            registrar
                .lookup(3, "sip:alice.blue@lab.invalid")
                .unwrap()
                .is_empty()
        );
    }
    #[test]
    fn confirmed_contacts_keep_private_preferences_for_routing() {
        let mut owner = Owner::new(2).unwrap();
        let mut registrar =
            Registrar::new(Limits::default(), &["sip:alice.blue@lab.invalid"]).unwrap();
        let mut devices = device::Store::new(4).unwrap();
        for (flow_id, preference, methods) in [(9, "0.2", "INVITE"), (10, "0.8", "OPTIONS")] {
            let now = 1 + (flow_id - 9) * 4;
            let mut initial = start(flow());
            initial.flow = NonZeroU64::new(flow_id).unwrap();
            initial.push = None;
            let raw = String::from_utf8(initial.request.serialize())
                .unwrap()
                .replace(
                    "Call-ID: synthetic",
                    &format!("Call-ID: synthetic-{flow_id}"),
                )
                .replace(
                    "alice@client.invalid",
                    &format!("alice{flow_id}@client.invalid"),
                )
                .replace(
                    ";expires=60",
                    &format!(";expires=60;q={preference};methods=\"{methods}\""),
                );
            initial.request =
                Message::parse_datagram(raw.as_bytes(), &ParseLimits::default()).unwrap();
            let id = owner
                .begin(now, initial, "token".into(), |_, _, _, _, _| Ok(()))
                .unwrap();
            let transformed = owner.authenticated(now + 1, 10, 7, output(id)).unwrap();
            let sent = forwarded(&transformed);
            let wire = String::from_utf8(sent.serialize()).unwrap();
            assert!(!wire.contains(";q="));
            assert!(!wire.contains(";methods="));
            owner.stage(id, now + 1, 7, sent.clone()).unwrap();
            assert_eq!(
                registrar
                    .lookup(now + 1, "sip:alice.blue@lab.invalid")
                    .unwrap()
                    .len(),
                (flow_id - 9) as usize
            );
            let ok = response(
                &sent,
                200,
                "Contact: <sip:alice@proxy.invalid>;expires=40\r\nExpires: 40\r\n",
            );
            let done = owner
                .complete(
                    Context {
                        id,
                        now: now + 2,
                        wall: 11,
                        revision: 7,
                        peer: "127.0.0.1:5060".parse().unwrap(),
                    },
                    &ok,
                    &mut registrar,
                    &mut devices,
                )
                .unwrap();
            let reply = String::from_utf8(done.response.serialize()).unwrap();
            assert!(!reply.contains(";q="));
            assert!(!reply.contains(";methods="));
        }
        let all = registrar
            .snapshot(7, "sip:alice.blue@lab.invalid", None)
            .unwrap();
        assert_eq!(
            all.bindings.iter().map(|b| b.binding.q).collect::<Vec<_>>(),
            [800, 200]
        );
        let invite = registrar
            .snapshot(7, "sip:alice.blue@lab.invalid", Some("INVITE"))
            .unwrap();
        assert_eq!(invite.bindings.len(), 1);
        assert_eq!(invite.bindings[0].binding.q, 200);
        assert_eq!(invite.bindings[0].metadata.methods, ["INVITE"]);
        let options = registrar
            .snapshot(7, "sip:alice.blue@lab.invalid", Some("OPTIONS"))
            .unwrap();
        assert_eq!(options.bindings.len(), 1);
        assert_eq!(options.bindings[0].binding.q, 800);
        assert!(
            registrar
                .snapshot(7, "sip:alice.blue@lab.invalid", Some("BYE"))
                .unwrap()
                .bindings
                .is_empty()
        );
    }
    #[test]
    fn mobile_contact_is_sanitized_before_policy_and_commit() {
        let mut owner = Owner::new(2).unwrap();
        let mut initial = start(flow());
        let contact = "<sip:alice@client.invalid;transport=ws;pn-provider=fcm;pn-prid=private-token;pn-param=private-project>;+sip.instance=\"<urn:uuid:private-device>\";reg-id=1;expires=60";
        let raw = String::from_utf8(initial.request.serialize()).unwrap()
            .replace("<sip:alice@client.invalid;transport=ws>;expires=60", contact)
            .replace("Content-Length: 0", "X-authorization-jwt: private-jwt\r\nX-Ksip-Push-Wake: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\nContent-Length: 0");
        initial.request = Message::parse_datagram(raw.as_bytes(), &ParseLimits::default()).unwrap();
        let id = owner
            .begin(1, initial, "private-jwt".into(), |_, _, _, _, _| Ok(()))
            .unwrap();
        let saved = String::from_utf8(owner.entries[&id].start.request.serialize()).unwrap();
        for secret in [
            "private-token",
            "private-project",
            "private-device",
            "private-jwt",
            "X-Ksip-Push-Wake",
            "+sip.instance",
            "reg-id",
        ] {
            assert!(!saved.contains(secret));
        }
        let transformed = owner.authenticated(2, 10, 7, output(id)).unwrap();
        let sent = forwarded(&transformed);
        let upstream = String::from_utf8(sent.serialize()).unwrap();
        for secret in [
            "private-token",
            "private-project",
            "private-device",
            "private-jwt",
            "pn-prid",
            "+sip.instance",
            "reg-id",
        ] {
            assert!(!upstream.contains(secret));
        }
        owner.stage(id, 2, 7, sent.clone()).unwrap();
        let ok = response(
            &sent,
            200,
            "Contact: <sip:alice@proxy.invalid>;expires=40\r\nExpires: 40\r\n",
        );
        let mut registrar =
            Registrar::new(Limits::default(), &["sip:alice.blue@lab.invalid"]).unwrap();
        let mut devices = device::Store::new(4).unwrap();
        let done = owner
            .complete(
                Context {
                    id,
                    now: 3,
                    wall: 11,
                    revision: 7,
                    peer: "127.0.0.1:5060".parse().unwrap(),
                },
                &ok,
                &mut registrar,
                &mut devices,
            )
            .unwrap();
        let reply = String::from_utf8(done.response.serialize()).unwrap();
        let snapshot = registrar
            .snapshot(3, "sip:alice.blue@lab.invalid", None)
            .unwrap();
        let stored = &snapshot.bindings[0].binding.uri;
        for secret in [
            "private-token",
            "private-project",
            "private-device",
            "private-jwt",
            "pn-prid",
            "+sip.instance",
            "reg-id",
        ] {
            assert!(!reply.contains(secret));
            assert!(!stored.contains(secret));
        }
    }
    #[test]
    fn correlated_provisional_does_not_consume_or_commit() {
        let mut owner = Owner::new(1).unwrap();
        let id = begin(&mut owner, flow());
        let sent = forwarded(&owner.authenticated(2, 10, 7, output(id)).unwrap());
        owner.stage(id, 2, 7, sent.clone()).unwrap();
        let provisional = response(
            &sent,
            100,
            "WWW-Authenticate: Digest realm=\"private-realm\", nonce=\"private-nonce\"\r\nX-Ksip-Secret: private-marker\r\nContact: <sip:other@host;pn-prid=private-token>\r\n",
        );
        let peer = "127.0.0.1:5060".parse().unwrap();
        let ctx = Context {
            id,
            now: 3,
            wall: 11,
            revision: 7,
            peer,
        };
        assert!(
            owner
                .provisional(
                    Context {
                        peer: "127.0.0.1:5061".parse().unwrap(),
                        ..ctx
                    },
                    &provisional
                )
                .is_err()
        );
        let client = owner.provisional(ctx, &provisional).unwrap();
        let serialized = String::from_utf8(client.serialize()).unwrap();
        for secret in [
            "private-realm",
            "private-nonce",
            "private-marker",
            "private-token",
            "pn-prid",
        ] {
            assert!(!serialized.contains(secret));
        }
        assert_eq!(client.transaction_fields().unwrap().cseq_number, 3);
        assert_eq!(client.header_values("via").count(), 1);
        assert!(owner.entries.contains_key(&id));
        let ok = response(
            &sent,
            200,
            "Contact: <sip:alice@proxy.invalid>;expires=40\r\nExpires: 40\r\n",
        );
        let mut registrar =
            Registrar::new(Limits::default(), &["sip:alice.blue@lab.invalid"]).unwrap();
        let mut devices = device::Store::new(4).unwrap();
        assert!(
            owner
                .complete(ctx, &ok, &mut registrar, &mut devices)
                .is_ok()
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
        let mut devices = device::Store::new(4).unwrap();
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
                &mut r,
                &mut devices,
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
                &mut r,
                &mut devices,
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
        let mut devices = device::Store::new(4).unwrap();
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
                &mut devices,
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
        owner.cancel(id);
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
        let mut devices = device::Store::new(4).unwrap();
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
                &mut registrar,
                &mut devices,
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
        let mut devices = device::Store::new(4).unwrap();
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
                &mut devices,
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
    #[test]
    fn full_device_store_does_not_partially_commit_registration() {
        let mut owner = Owner::new(2).unwrap();
        let mut devices = device::Store::new(1).unwrap();
        let mut registrar =
            Registrar::new(Limits::default(), &["sip:alice.blue@lab.invalid"]).unwrap();
        let peer = "127.0.0.1:5060".parse().unwrap();
        let id = begin(&mut owner, flow());
        let first = forwarded(&owner.authenticated(2, 10, 7, output(id)).unwrap());
        owner.stage(id, 2, 7, first.clone()).unwrap();
        let ok = response(
            &first,
            200,
            "Contact: <sip:alice@proxy.invalid>;expires=40\r\nExpires: 40\r\n",
        );
        owner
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
                &mut devices,
            )
            .unwrap();
        let mut next = start(flow());
        next.flow = NonZeroU64::new(10).unwrap();
        next.push.as_mut().unwrap().device = "second-device".into();
        let raw = String::from_utf8(next.request.serialize())
            .unwrap()
            .replace("CSeq: 3 REGISTER", "CSeq: 4 REGISTER");
        next.request = Message::parse_datagram(raw.as_bytes(), &ParseLimits::default()).unwrap();
        let second_id = owner
            .begin(4, next, "synthetic-token".into(), |_, _, _, _, _| Ok(()))
            .unwrap();
        let second = forwarded(&owner.authenticated(5, 12, 7, output(second_id)).unwrap());
        owner.stage(second_id, 5, 7, second.clone()).unwrap();
        let ok = response(
            &second,
            200,
            "Contact: <sip:alice@proxy.invalid>;expires=40\r\nExpires: 40\r\n",
        );
        assert!(matches!(
            owner.complete(
                Context {
                    id: second_id,
                    now: 6,
                    wall: 13,
                    revision: 7,
                    peer
                },
                &ok,
                &mut registrar,
                &mut devices
            ),
            Err(Error::Commit)
        ));
        let snapshot = registrar
            .snapshot(6, "sip:alice.blue@lab.invalid", None)
            .unwrap();
        assert_eq!(snapshot.bindings[0].metadata.flow_id, NonZeroU64::new(9));
    }
    #[test]
    fn forwarded_message_allows_only_native_via_and_max_forwards() {
        let mut owner = Owner::new(1).unwrap();
        let mut initial = start(flow());
        let raw = String::from_utf8(initial.request.serialize())
            .unwrap()
            .replace("Content-Length: 0", "Max-Forwards: 70\r\nContent-Length: 0");
        initial.request = Message::parse_datagram(raw.as_bytes(), &ParseLimits::default()).unwrap();
        let id = owner
            .begin(1, initial, "token".into(), |_, _, _, _, _| Ok(()))
            .unwrap();
        let transformed = owner.authenticated(2, 10, 7, output(id)).unwrap();
        let good = forwarded(&transformed);
        assert_eq!(good.max_forwards().unwrap(), Some(69));
        let raw = String::from_utf8(good.serialize()).unwrap().replace(
            "Contact: <sip:alice@proxy.invalid>",
            "Contact: <sip:attacker@proxy.invalid>",
        );
        let bad = Message::parse_datagram(raw.as_bytes(), &ParseLimits::default()).unwrap();
        assert!(matches!(owner.stage(id, 2, 7, bad), Err(Error::Invalid)));
        owner.stage(id, 2, 7, good).unwrap();
    }
    #[test]
    fn disconnect_removes_contact_and_device_atomically() {
        let mut owner = Owner::new(1).unwrap();
        let mut devices = device::Store::new(1).unwrap();
        let mut registrar =
            Registrar::new(Limits::default(), &["sip:alice.blue@lab.invalid"]).unwrap();
        let flow_id = NonZeroU64::new(9).unwrap();
        let live = flow();
        let id = begin(&mut owner, live.clone());
        let sent = forwarded(&owner.authenticated(2, 10, 7, output(id)).unwrap());
        owner.stage(id, 2, 7, sent.clone()).unwrap();
        let ok = response(
            &sent,
            200,
            "Contact: <sip:alice@proxy.invalid>;expires=40\r\nExpires: 40\r\n",
        );
        let peer = "127.0.0.1:5060".parse().unwrap();
        let result = owner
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
                &mut devices,
            )
            .unwrap();
        let device_event = result.device_event.unwrap();
        live.store(false, Ordering::Release);
        let removed = owner
            .disconnect(4, flow_id, &mut registrar, &mut devices)
            .unwrap();
        assert_eq!(removed.registrations.len(), 1);
        assert_eq!(removed.devices.len(), 1);
        assert!(!removed.devices[0].active);
        assert!(
            registrar
                .lookup(4, "sip:alice.blue@lab.invalid")
                .unwrap()
                .is_empty()
        );
        assert!(matches!(
            devices.recheck(4, &device_event, &mut registrar, |_| true),
            Err(device::Error::Stale)
        ));
    }
    #[test]
    fn authorized_alias_keeps_its_distinct_pbx_aor() {
        let mut owner = Owner::new(1).unwrap();
        let mut initial = start(flow());
        initial.sip_user = "m-alice".into();
        initial.principal = "sip:m-alice.blue@lab.invalid".into();
        let raw = String::from_utf8(initial.request.serialize())
            .unwrap()
            .replace("sip:alice@", "sip:m-alice@");
        initial.request = Message::parse_datagram(raw.as_bytes(), &ParseLimits::default()).unwrap();
        let id = owner
            .begin(1, initial, "token".into(), |_, _, _, _, _| Ok(()))
            .unwrap();
        let transformed = owner.authenticated(2, 10, 7, output(id)).unwrap();
        assert!(
            transformed
                .header_values("to")
                .next()
                .unwrap()
                .contains("sip:m-alice.blue@lab.invalid")
        );
    }

    #[test]
    fn terminal_failure_is_correlated_and_challenge_is_not_leaked() {
        let mut owner = Owner::new(1).unwrap();
        let id = begin(&mut owner, flow());
        let sent = forwarded(&owner.authenticated(2, 10, 7, output(id)).unwrap());
        owner.stage(id, 2, 7, sent.clone()).unwrap();
        let challenge = response(
            &sent,
            401,
            "WWW-Authenticate: Digest realm=\"private\", nonce=\"secret\"\r\n",
        );
        let peer = "127.0.0.1:5060".parse().unwrap();
        let ctx = Context {
            id,
            now: 3,
            wall: 11,
            revision: 7,
            peer,
        };
        assert!(
            owner
                .reject(
                    Context {
                        peer: "127.0.0.1:5061".parse().unwrap(),
                        ..ctx
                    },
                    &challenge
                )
                .is_err()
        );
        let failure = owner.reject(ctx, &challenge).unwrap();
        assert!(matches!(
            failure.start_line(),
            StartLine::Response { status: 502, .. }
        ));
        assert!(failure.header_values("www-authenticate").next().is_none());
        assert!(owner.reject(ctx, &challenge).is_err());
    }
}
