//! Bounded, revision-checked destination registry. Selection is advisory until reserve.
use crate::dns_pin::StartupPin;
use std::collections::BTreeMap;

const MAX_MEMBERS: usize = 128;
const MAX_RESERVATIONS: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Invalid,
    Stale,
    Unavailable,
    Capacity,
    Unknown,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Health {
    Unknown,
    Up,
    Down,
}
#[derive(Debug, Clone)]
pub struct Member {
    pub id: String,
    pub weight: u16,
    pub pin: StartupPin,
    pub health: Health,
    pub draining: bool,
    pub branches: u32,
    pub dialogs: u32,
    pub last_probe_ms: Option<u64>,
    pub latency_ms: Option<u64>,
    failures: u16,
    successes: u16,
}
impl Member {
    pub fn new(id: String, weight: u16, pin: StartupPin) -> Result<Self, Error> {
        if id.is_empty()
            || id.len() > 64
            || !id
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"-_".contains(&c))
            || weight == 0
        {
            return Err(Error::Invalid);
        }
        Ok(Self {
            id,
            weight,
            pin,
            health: Health::Unknown,
            draining: false,
            branches: 0,
            dialogs: 0,
            last_probe_ms: None,
            latency_ms: None,
            failures: 0,
            successes: 0,
        })
    }
}
#[derive(Debug, Clone)]
pub struct Snapshot {
    pub revision: u64,
    pub members: Vec<Member>,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Load {
    Branch,
    Dialog,
}
/// A registry is intended to be protected by a caller-owned mutex. No lock is held during I/O.
pub struct Registry {
    members: BTreeMap<String, Member>,
    revision: u64,
    next: u64,
    reservations: BTreeMap<u64, (String, Load)>,
    failures: u16,
    successes: u16,
}
impl Registry {
    pub fn new(members: Vec<Member>, failures: u16, successes: u16) -> Result<Self, Error> {
        if members.is_empty() || members.len() > MAX_MEMBERS || failures == 0 || successes == 0 {
            return Err(Error::Invalid);
        }
        let mut map = BTreeMap::new();
        for member in members {
            if map.insert(member.id.clone(), member).is_some() {
                return Err(Error::Invalid);
            }
        }
        Ok(Self {
            members: map,
            revision: 1,
            next: 1,
            reservations: BTreeMap::new(),
            failures,
            successes,
        })
    }
    fn bump(&mut self) -> Result<(), Error> {
        self.revision = self.revision.checked_add(1).ok_or(Error::Capacity)?;
        Ok(())
    }
    pub fn snapshot(&self) -> Snapshot {
        Snapshot {
            revision: self.revision,
            members: self.members.values().cloned().collect(),
        }
    }
    pub fn drain(&mut self, id: &str, drain: bool) -> Result<(), Error> {
        if !self.members.contains_key(id) {
            return Err(Error::Unknown);
        }
        self.bump()?;
        self.members.get_mut(id).ok_or(Error::Unknown)?.draining = drain;
        Ok(())
    }
    /// Reject stale asynchronous results after any intervening change.
    pub fn record_probe(
        &mut self,
        id: &str,
        revision: u64,
        now_ms: u64,
        latency_ms: Option<u64>,
    ) -> Result<(), Error> {
        if revision != self.revision {
            return Err(Error::Stale);
        }
        if !self.members.contains_key(id) {
            return Err(Error::Unknown);
        }
        self.bump()?;
        let m = self.members.get_mut(id).ok_or(Error::Unknown)?;
        m.last_probe_ms = Some(now_ms);
        m.latency_ms = latency_ms;
        if latency_ms.is_some() {
            m.failures = 0;
            m.successes = m.successes.saturating_add(1);
            if m.successes >= self.successes {
                m.health = Health::Up;
            }
        } else {
            m.successes = 0;
            m.failures = m.failures.saturating_add(1);
            if m.failures >= self.failures {
                m.health = Health::Down;
            }
        }
        Ok(())
    }
    /// Publish only a newly resolved pin; resolution itself rechecks the original grant.
    pub fn refresh_pin(&mut self, id: &str, revision: u64, pin: StartupPin) -> Result<(), Error> {
        if revision != self.revision {
            return Err(Error::Stale);
        }
        let old = self.members.get(id).ok_or(Error::Unknown)?;
        // A refresh cannot silently move a member to a different authorized address.
        if old.pin.address() != pin.address() {
            return Err(Error::Invalid);
        }
        self.bump()?;
        self.members.get_mut(id).ok_or(Error::Unknown)?.pin = pin;
        Ok(())
    }
    pub fn reserve(&mut self, id: &str, revision: u64, now: u64, load: Load) -> Result<u64, Error> {
        if revision != self.revision {
            return Err(Error::Stale);
        }
        let m = self.members.get(id).ok_or(Error::Unknown)?;
        if m.health != Health::Up || m.draining || m.pin.current(now).is_err() {
            return Err(Error::Unavailable);
        }
        if self.reservations.len() >= MAX_RESERVATIONS || self.next == u64::MAX {
            return Err(Error::Capacity);
        }
        let count = match load {
            Load::Branch => m.branches,
            Load::Dialog => m.dialogs,
        };
        if count == u32::MAX {
            return Err(Error::Capacity);
        }
        self.bump()?;
        let m = self.members.get_mut(id).ok_or(Error::Unknown)?;
        match load {
            Load::Branch => m.branches += 1,
            Load::Dialog => m.dialogs += 1,
        };
        let token = self.next;
        self.next += 1;
        self.reservations.insert(token, (id.to_owned(), load));
        Ok(token)
    }
    pub fn release(&mut self, token: u64) -> Result<(), Error> {
        if !self.reservations.contains_key(&token) {
            return Err(Error::Unknown);
        }
        self.bump()?;
        let (id, load) = self.reservations.remove(&token).ok_or(Error::Unknown)?;
        let m = self.members.get_mut(&id).ok_or(Error::Unknown)?;
        match load {
            Load::Branch => m.branches -= 1,
            Load::Dialog => m.dialogs -= 1,
        };
        Ok(())
    }
}
/// Deterministic least-dialog selection. The caller must reserve against the same revision.
pub fn least_loaded(snapshot: &Snapshot, now: u64) -> Option<&Member> {
    snapshot
        .members
        .iter()
        .filter(|m| m.health == Health::Up && !m.draining && m.pin.current(now).is_ok())
        .min_by_key(|m| {
            (
                m.dialogs,
                m.branches,
                m.latency_ms.unwrap_or(u64::MAX),
                &m.id,
            )
        })
}
