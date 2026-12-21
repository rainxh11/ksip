//! Bounded in-memory registrar foundation. This crate does not authenticate users,
//! send SIP responses, persist registrations, or implement transaction deduplication.
//! The caller must supply an authenticated principal and a monotonic clock.

pub mod auth;

use std::collections::{BTreeMap, BTreeSet};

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
#[derive(Default, Clone)]
struct Record {
    contacts: BTreeMap<String, Binding>,
    sequences: BTreeMap<String, Sequence>,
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

impl Registrar {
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
            .stage(now, principal, req)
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
    ) -> Result<(Option<Record>, Vec<Binding>), Error> {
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
        if matches!(&req.updates, Changes::Contacts(items) if items.is_empty()) {
            let result = sorted_active(record, now);
            return Ok((None, result));
        }
        let mut next = record.clone();
        next.contacts.retain(|_, b| b.expires_at > now);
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
            Changes::Wildcard => next.contacts.clear(),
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
                    if item.expires == 0 {
                        next.contacts.remove(&item.uri);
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
                    next.contacts.insert(item.uri, binding);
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
