//! Bounded registrar foundation. Snapshot I/O is explicit and caller-owned; this
//! crate does not authenticate users, send responses or deduplicate transactions.
//! The caller must supply an authenticated principal and a monotonic clock.

pub mod auth;
pub mod persistence;

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::num::NonZeroU64;

#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub max_aors: usize,
    pub max_contacts_per_aor: usize,
    pub max_updates: usize,
    pub max_call_ids_per_aor: usize,
    pub max_expiry_seconds: u32,
    /// Retain sequence history for this long after the last relevant expiry.
    pub replay_window_seconds: u32,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            max_aors: 64,
            max_contacts_per_aor: 8,
            max_updates: 8,
            max_call_ids_per_aor: 16,
            max_expiry_seconds: 3600,
            replay_window_seconds: 300,
        }
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    InvalidLimits,
    InvalidIdentity,
    Unauthorized,
    InvalidRequest,
    LimitExceeded,
    StaleSequence,
    ClockRegression,
    TimeOverflow,
    RevisionOverflow,
    StaleRevision,
}
/// Distinguishes validation failure from a caller's response-preparation failure.
#[derive(Debug, PartialEq, Eq)]
pub enum RegisterError<E> {
    Registrar(Error),
    Prepare(E),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContactUpdate {
    pub uri: String,
    /// Relative expiry in seconds; zero removes this contact.
    pub expires: u32,
    /// Thousandths, from 0 through 1000 inclusive.
    pub q: u16,
    /// Opaque host-assigned flow identifier, if any. No guest handles are stored.
    pub flow: Option<String>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Changes {
    /// An empty list queries current bindings without changing ordering state.
    Contacts(Vec<ContactUpdate>),
    /// Removes every contact. Caller must validate SIP wildcard/Expires syntax.
    Wildcard,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Registration {
    pub aor: String,
    pub call_id: String,
    pub cseq: u32,
    pub updates: Changes,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Binding {
    pub uri: String,
    pub q: u16,
    pub flow: Option<String>,
    /// Absolute deadline in the caller's monotonic seconds.
    pub expires_at: u64,
}
/// Host-provided routing metadata; never derive trusted flow identity from SIP headers.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ContactMetadata {
    pub flow_id: Option<NonZeroU64>,
    pub received: Option<SocketAddr>,
    /// Validated SIP route URIs in their original order.
    pub path: Vec<String>,
    pub outbound_instance: Option<String>,
    pub outbound_reg_id: Option<u32>,
    /// Empty means no method restriction; otherwise SIP method tokens.
    pub methods: Vec<String>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoutingBinding {
    pub binding: Binding,
    pub metadata: ContactMetadata,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistrationSnapshot {
    pub revision: u64,
    pub bindings: Vec<RoutingBinding>,
}
/// Emit outside the registrar lock only after the registration commits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommittedRegistration {
    pub aor: String,
    pub revision: u64,
}
#[derive(Default, Clone)]
struct Record {
    contacts: BTreeMap<String, Binding>,
    sequences: BTreeMap<String, Sequence>,
    metadata: BTreeMap<String, ContactMetadata>,
    revision: u64,
}
#[derive(Clone)]
struct Sequence {
    cseq: u32,
    retain_until: u64,
}

/// Exclusive mutable access serializes changes; share externally with suitable synchronization.
/// Clone for staged validation and publish the clone only after response preparation succeeds.
#[derive(Clone)]
pub struct Registrar {
    limits: Limits,
    records: BTreeMap<String, Record>,
    last_now: u64,
}

fn valid_text(s: &str, limit: usize) -> bool {
    !s.is_empty() && s.len() <= limit && s.is_ascii() && s.bytes().all(|b| (33..=126).contains(&b))
}
fn valid_method(method: &str) -> bool {
    !method.is_empty()
        && method.len() <= 32
        && method.is_ascii()
        && method
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-.!%*_+`'~".contains(&b))
}
fn valid_metadata(meta: &ContactMetadata) -> bool {
    meta.path.len() <= 8
        && meta.path.iter().all(|uri| valid_uri(uri))
        && meta.methods.len() <= 16
        && meta.methods.iter().all(|m| valid_method(m))
        && meta
            .outbound_instance
            .as_ref()
            .is_none_or(|v| valid_text(v, 128))
        && match (&meta.outbound_instance, meta.outbound_reg_id) {
            (None, None) => true,
            (Some(_), Some(id)) => id != 0 && meta.flow_id.is_some(),
            _ => false,
        }
}
// Conservative initial URI subset. This is not a complete RFC SIP URI parser.
fn valid_uri(uri: &str) -> bool {
    if !valid_text(uri, 512) || uri.bytes().any(|b| b"<>\"\\{}|^`".contains(&b)) {
        return false;
    }
    let bytes = uri.as_bytes();
    for (i, b) in bytes.iter().enumerate() {
        if *b == b'%'
            && (i + 2 >= bytes.len()
                || !bytes[i + 1].is_ascii_hexdigit()
                || !bytes[i + 2].is_ascii_hexdigit())
        {
            return false;
        }
    }
    let Some(rest) = uri
        .strip_prefix("sip:")
        .or_else(|| uri.strip_prefix("sips:"))
    else {
        return false;
    };
    if rest.contains('?') {
        return false;
    }
    let mut parts = rest.split(';');
    let authority = parts.next().unwrap_or("");
    if parts.any(|part| {
        let (name, value) = part
            .split_once('=')
            .map_or((part, None), |(name, value)| (name, Some(value)));
        name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.!%*+`'~".contains(&b))
            || value.is_some_and(|v| v.is_empty() || v.contains('='))
    }) {
        return false;
    }
    let hostport = if let Some((user, host)) = authority.rsplit_once('@') {
        if user.is_empty() || user.contains('@') {
            return false;
        }
        host
    } else {
        authority
    };
    if let Some(host) = hostport.strip_prefix('[') {
        let Some((address, suffix)) = host.split_once(']') else {
            return false;
        };
        return address.parse::<std::net::Ipv6Addr>().is_ok()
            && (suffix.is_empty() || suffix.strip_prefix(':').is_some_and(valid_port));
    }
    let (host, port) = hostport
        .split_once(':')
        .map_or((hostport, None), |(h, p)| (h, Some(p)));
    !host.is_empty()
        && host.split('.').all(|l| {
            !l.is_empty()
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        && port.is_none_or(valid_port)
}
fn valid_port(port: &str) -> bool {
    !port.is_empty()
        && port.bytes().all(|b| b.is_ascii_digit())
        && port.parse::<u16>().is_ok_and(|p| p != 0)
}
fn sorted_active(record: &Record, now: u64) -> Vec<Binding> {
    let mut result: Vec<_> = record
        .contacts
        .values()
        .filter(|b| b.expires_at > now)
        .cloned()
        .collect();
    result.sort_by(|a, b| b.q.cmp(&a.q).then_with(|| a.uri.cmp(&b.uri)));
    result
}

// This namespace cannot collide with validated SIP URI keys. Keys never leave
// the repository; routing and persistence see the original binding URI.
fn outbound_key(instance: &str, reg_id: u32) -> String {
    format!("\0{reg_id}:{instance}")
}

fn sorted_routing(record: &Record, now: u64, method: Option<&str>) -> Vec<RoutingBinding> {
    let mut result: Vec<_> = record
        .contacts
        .iter()
        .filter_map(|(key, binding)| {
            if binding.expires_at <= now {
                return None;
            }
            let metadata = record.metadata.get(key).cloned().unwrap_or_default();
            if method.is_some_and(|m| {
                !metadata.methods.is_empty() && !metadata.methods.iter().any(|allowed| allowed == m)
            }) {
                return None;
            }
            Some(RoutingBinding {
                binding: binding.clone(),
                metadata,
            })
        })
        .collect();
    result.sort_by(|a, b| {
        b.binding
            .q
            .cmp(&a.binding.q)
            .then_with(|| a.binding.uri.cmp(&b.binding.uri))
    });
    result
}

impl Registrar {
    fn registration_record(
        &self,
        now: u64,
        principal: &str,
        req: &Registration,
    ) -> Result<&Record, Error> {
        if now < self.last_now {
            return Err(Error::ClockRegression);
        }
        if principal != req.aor {
            return Err(Error::Unauthorized);
        }
        let record = self.records.get(&req.aor).ok_or(Error::Unauthorized)?;
        if !valid_text(&req.call_id, 128) || req.cseq > 2_147_483_647 {
            return Err(Error::InvalidRequest);
        }
        Ok(record)
    }

    /// Check replay-history capacity before forwarding an authenticated update.
    /// The serialized owner supplies previously forwarded but uncommitted Call-IDs
    /// for this AoR. No sequence is removed or committed by this check.
    pub fn check_replay_capacity<'a>(
        &self,
        now: u64,
        principal: &str,
        req: &Registration,
        staged_ids: impl IntoIterator<Item = &'a str>,
    ) -> Result<(), Error> {
        let record = self.registration_record(now, principal, req)?;
        if matches!(&req.updates, Changes::Contacts(items) if items.is_empty()) {
            return Ok(());
        }
        let retained = |id: &str| {
            record
                .sequences
                .get(id)
                .is_some_and(|seq| seq.retain_until > now)
        };
        if retained(&req.call_id) {
            return Ok(());
        }
        let used = record
            .sequences
            .values()
            .filter(|seq| seq.retain_until > now)
            .count();
        let available = self.limits.max_call_ids_per_aor.saturating_sub(used);
        if available == 0 {
            return Err(Error::LimitExceeded);
        }
        // Only allocate for additional distinct staged IDs. Stop at the bound.
        let mut other = BTreeSet::new();
        for id in staged_ids {
            if id != req.call_id && !retained(id) && other.insert(id) && other.len() >= available {
                return Err(Error::LimitExceeded);
            }
        }
        Ok(())
    }

    /// Configure a fixed exact-match local AoR allowlist, established by the host.
    pub fn new(limits: Limits, local_aors: &[&str]) -> Result<Self, Error> {
        if limits.max_aors == 0
            || limits.max_aors > 4096
            || limits.max_contacts_per_aor == 0
            || limits.max_contacts_per_aor > 128
            || limits.max_updates == 0
            || limits.max_updates > 128
            || limits.max_call_ids_per_aor == 0
            || limits.max_call_ids_per_aor > 128
            || limits.max_expiry_seconds == 0
            || limits.replay_window_seconds == 0
            || limits.replay_window_seconds > 86_400
        {
            return Err(Error::InvalidLimits);
        }
        if local_aors.is_empty() || local_aors.len() > limits.max_aors {
            return Err(Error::InvalidIdentity);
        }
        let mut records = BTreeMap::new();
        for aor in local_aors {
            if !valid_uri(aor)
                || !aor.starts_with("sip:")
                || !aor.contains('@')
                || aor.contains(';')
                || records
                    .insert((*aor).to_owned(), Record::default())
                    .is_some()
            {
                return Err(Error::InvalidIdentity);
            }
        }
        Ok(Self {
            limits,
            records,
            last_now: 0,
        })
    }
    /// Query a local AoR, without altering Call-ID/CSeq state.
    pub fn lookup(&mut self, now: u64, aor: &str) -> Result<Vec<Binding>, Error> {
        if now < self.last_now {
            return Err(Error::ClockRegression);
        }
        let record = self.records.get(aor).ok_or(Error::InvalidIdentity)?;
        let result = sorted_active(record, now);
        self.last_now = now;
        Ok(result)
    }
    /// Snapshot active bindings and their revision under the caller's registrar lock.
    /// Time is rechecked on every call, even when the revision is unchanged.
    pub fn snapshot(
        &mut self,
        now: u64,
        aor: &str,
        method: Option<&str>,
    ) -> Result<RegistrationSnapshot, Error> {
        if now < self.last_now {
            return Err(Error::ClockRegression);
        }
        if method.is_some_and(|m| !valid_method(m)) {
            return Err(Error::InvalidRequest);
        }
        let record = self.records.get(aor).ok_or(Error::InvalidIdentity)?;
        let bindings = sorted_routing(record, now, method);
        let result = RegistrationSnapshot {
            revision: record.revision,
            bindings,
        };
        self.last_now = now;
        Ok(result)
    }
    /// Recheck revision, expiration and method atomically under the same lock.
    pub fn recheck(
        &mut self,
        now: u64,
        aor: &str,
        revision: u64,
        method: Option<&str>,
    ) -> Result<RegistrationSnapshot, Error> {
        let snapshot = self.snapshot(now, aor, method)?;
        if snapshot.revision != revision {
            return Err(Error::StaleRevision);
        }
        Ok(snapshot)
    }
    /// Invalidate every binding belonging to a disconnected flow. Events must be delivered
    /// after releasing the registrar lock. No network or guest code runs here.
    pub fn invalidate_flow(
        &mut self,
        now: u64,
        flow_id: NonZeroU64,
    ) -> Result<Vec<CommittedRegistration>, Error> {
        if now < self.last_now {
            return Err(Error::ClockRegression);
        }
        let affected: Vec<_> = self
            .records
            .iter()
            .filter(|(_, record)| record.metadata.values().any(|m| m.flow_id == Some(flow_id)))
            .map(|(aor, _)| aor.clone())
            .collect();
        if affected
            .iter()
            .any(|aor| self.records[aor].revision == u64::MAX)
        {
            return Err(Error::RevisionOverflow);
        }
        let mut events = Vec::new();
        for aor in affected {
            let record = self.records.get_mut(&aor).expect("known AoR");
            let uris: Vec<_> = record
                .metadata
                .iter()
                .filter(|(_, m)| m.flow_id == Some(flow_id))
                .map(|(uri, _)| uri.clone())
                .collect();
            for uri in uris {
                record.contacts.remove(&uri);
                record.metadata.remove(&uri);
            }
            record.revision += 1;
            events.push(CommittedRegistration {
                aor,
                revision: record.revision,
            });
        }
        self.last_now = now;
        Ok(events)
    }
    /// Stage and validate metadata and response, then publish both as one commit.
    /// Empty contact queries have no committed event.
    pub fn register_with_metadata<T, E>(
        &mut self,
        now: u64,
        principal: &str,
        req: Registration,
        metadata: BTreeMap<String, ContactMetadata>,
        prepare: impl FnOnce(&[Binding]) -> Result<T, E>,
    ) -> Result<(T, Option<CommittedRegistration>), RegisterError<E>> {
        if metadata.len() > self.limits.max_updates
            || matches!(&req.updates, Changes::Contacts(items) if items.len() > self.limits.max_updates)
        {
            return Err(RegisterError::Registrar(Error::LimitExceeded));
        }
        let aor = req.aor.clone();
        let updated: BTreeMap<_, _> = match &req.updates {
            Changes::Contacts(items) => items
                .iter()
                .filter(|item| item.expires > 0)
                .map(|item| (item.uri.clone(), item.flow.clone()))
                .collect(),
            Changes::Wildcard => BTreeMap::new(),
        };
        for (uri, meta) in &metadata {
            let Some(flow) = updated.get(uri) else {
                return Err(RegisterError::Registrar(Error::InvalidRequest));
            };
            if !valid_metadata(meta)
                || meta
                    .flow_id
                    .is_some_and(|id| flow.as_deref() != Some(id.get().to_string().as_str()))
            {
                return Err(RegisterError::Registrar(Error::InvalidRequest));
            }
        }
        let (next, bindings) = self
            .stage(now, principal, req, None)
            .map_err(RegisterError::Registrar)?;
        let mut next = next;
        if let Some(record) = &mut next {
            for (uri, meta) in metadata {
                record.metadata.insert(uri, meta);
            }
        }
        let response = prepare(&bindings).map_err(RegisterError::Prepare)?;
        let event = if let Some(record) = next {
            let event = CommittedRegistration {
                aor: aor.clone(),
                revision: record.revision,
            };
            self.records.insert(aor, record);
            Some(event)
        } else {
            None
        };
        self.last_now = now;
        Ok((response, event))
    }
    /// Stage one direct-flow registration and prepare a response with its metadata.
    /// The caller authenticates the current flow and supplies a canonical instance.
    /// Removal carries the identity metadata even though its expiry is zero.
    pub fn register_flow_with_metadata<T, E>(
        &mut self,
        now: u64,
        principal: &str,
        req: Registration,
        metadata: BTreeMap<String, ContactMetadata>,
        prepare: impl FnOnce(&[RoutingBinding]) -> Result<T, E>,
    ) -> Result<(T, Option<CommittedRegistration>), RegisterError<E>> {
        let items = match &req.updates {
            Changes::Contacts(items) if items.len() <= 1 => items,
            _ => return Err(RegisterError::Registrar(Error::InvalidRequest)),
        };
        let mut key = None;
        if let Some(item) = items.first() {
            if metadata.len() != 1 {
                return Err(RegisterError::Registrar(Error::InvalidRequest));
            }
            let meta = metadata
                .get(&item.uri)
                .ok_or(RegisterError::Registrar(Error::InvalidRequest))?;
            if !valid_metadata(meta)
                || meta.flow_id.is_none()
                || meta
                    .flow_id
                    .is_some_and(|id| item.flow.as_deref() != Some(id.get().to_string().as_str()))
            {
                return Err(RegisterError::Registrar(Error::InvalidRequest));
            }
            if let (Some(instance), Some(reg_id)) = (&meta.outbound_instance, meta.outbound_reg_id)
            {
                key = Some(outbound_key(instance, reg_id));
            }
        } else if !metadata.is_empty() {
            return Err(RegisterError::Registrar(Error::InvalidRequest));
        }
        let aor = req.aor.clone();
        let item_uri = items.first().map(|item| item.uri.clone());
        let adding = items.first().is_some_and(|item| item.expires > 0);
        let (mut next, _) = self
            .stage(now, principal, req, key.as_deref())
            .map_err(RegisterError::Registrar)?;
        if let (Some(record), Some(uri)) = (&mut next, item_uri)
            && adding
        {
            let meta = metadata.get(&uri).expect("validated metadata").clone();
            record.metadata.insert(key.unwrap_or(uri), meta);
        }
        let record = match &next {
            Some(record) => record,
            None => self.records.get(&aor).expect("stage validates AoR"),
        };
        let bindings = sorted_routing(record, now, None);
        let response = prepare(&bindings).map_err(RegisterError::Prepare)?;
        let event = next.map(|record| {
            let event = CommittedRegistration {
                aor: aor.clone(),
                revision: record.revision,
            };
            self.records.insert(aor, record);
            event
        });
        self.last_now = now;
        Ok((response, event))
    }

    /// Atomically validate and apply a registration from an already authenticated identity.
    pub fn register(
        &mut self,
        now: u64,
        principal: &str,
        req: Registration,
    ) -> Result<Vec<Binding>, Error> {
        match self.register_with(now, principal, req, |bindings| {
            Ok::<_, std::convert::Infallible>(bindings.to_vec())
        }) {
            Ok(result) => Ok(result),
            Err(RegisterError::Registrar(error)) => Err(error),
            Err(RegisterError::Prepare(never)) => match never {},
        }
    }
    /// Prepare a bounded response without I/O; commit only if preparation succeeds.
    pub fn register_with<T, E>(
        &mut self,
        now: u64,
        principal: &str,
        req: Registration,
        prepare: impl FnOnce(&[Binding]) -> Result<T, E>,
    ) -> Result<T, RegisterError<E>> {
        let aor = req.aor.clone();
        let (next, bindings) = self
            .stage(now, principal, req, None)
            .map_err(RegisterError::Registrar)?;
        let response = prepare(&bindings).map_err(RegisterError::Prepare)?;
        if let Some(next) = next {
            self.records.insert(aor, next);
        }
        self.last_now = now;
        Ok(response)
    }
    fn stage(
        &self,
        now: u64,
        principal: &str,
        req: Registration,
        identity_key: Option<&str>,
    ) -> Result<(Option<Record>, Vec<Binding>), Error> {
        let record = self.registration_record(now, principal, &req)?;
        if matches!(&req.updates, Changes::Contacts(items) if items.is_empty()) {
            let result = sorted_active(record, now);
            return Ok((None, result));
        }
        let mut next = record.clone();
        next.revision = next
            .revision
            .checked_add(1)
            .ok_or(Error::RevisionOverflow)?;
        next.contacts.retain(|_, b| b.expires_at > now);
        next.metadata
            .retain(|uri, _| next.contacts.contains_key(uri));
        next.sequences
            .retain(|_, sequence| sequence.retain_until > now);
        if next
            .sequences
            .get(&req.call_id)
            .is_some_and(|last| req.cseq <= last.cseq)
        {
            return Err(Error::StaleSequence);
        }
        if !next.sequences.contains_key(&req.call_id)
            && next.sequences.len() >= self.limits.max_call_ids_per_aor
        {
            return Err(Error::LimitExceeded);
        }
        match req.updates {
            Changes::Wildcard => {
                next.contacts.clear();
                next.metadata.clear();
            }
            Changes::Contacts(items) => {
                if items.len() > self.limits.max_updates {
                    return Err(Error::LimitExceeded);
                }
                let mut seen = BTreeSet::new();
                for item in items {
                    if !valid_uri(&item.uri)
                        || item.q > 1000
                        || item.expires > self.limits.max_expiry_seconds
                        || item
                            .flow
                            .as_ref()
                            .is_some_and(|flow| !valid_text(flow, 128))
                        || !seen.insert(item.uri.clone())
                    {
                        return Err(Error::InvalidRequest);
                    }
                    let key = identity_key.unwrap_or(&item.uri).to_owned();
                    next.metadata.remove(&key);
                    if item.expires == 0 {
                        next.contacts.remove(&key);
                        continue;
                    }
                    let expires_at = now
                        .checked_add(u64::from(item.expires))
                        .ok_or(Error::TimeOverflow)?;
                    let binding = Binding {
                        uri: item.uri.clone(),
                        q: item.q,
                        flow: item.flow,
                        expires_at,
                    };
                    next.contacts.insert(key, binding);
                }
            }
        }
        if next.contacts.len() > self.limits.max_contacts_per_aor {
            return Err(Error::LimitExceeded);
        }
        let latest_expiry = next
            .contacts
            .values()
            .map(|binding| binding.expires_at)
            .max()
            .unwrap_or(now);
        let retain_until = latest_expiry
            .max(now)
            .checked_add(u64::from(self.limits.replay_window_seconds))
            .ok_or(Error::TimeOverflow)?;
        next.sequences.insert(
            req.call_id,
            Sequence {
                cseq: req.cseq,
                retain_until,
            },
        );
        let result = sorted_active(&next, now);
        Ok((Some(next), result))
    }
}
