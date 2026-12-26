//! Bounded in-memory ownership and registration-event reconciliation primitives.
//! Linux supports a local owner-mediated UDP hop. Epoch fencing is external.
use ksip_sip::SipUri;
use std::{collections::BTreeMap, num::NonZeroU64};
#[cfg(target_os = "linux")]
pub mod delivery;
#[cfg(target_os = "linux")]
pub mod host;
pub mod publisher;
pub mod reconcile;
#[cfg(target_os = "linux")]
pub mod session;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Owner {
    pub node: NonZeroU64,
    pub epoch: NonZeroU64,
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Scope {
    tenant: String,
    aor: String,
}
impl std::fmt::Debug for Scope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Scope([redacted])")
    }
}
impl Scope {
    pub fn new(tenant: &str, aor: &str) -> Result<Self, Error> {
        if !atom(tenant, 128) || aor.len() > 512 {
            return Err(Error::Invalid);
        }
        let uri = SipUri::parse(aor).map_err(|_| Error::Invalid)?;
        if uri.scheme != "sip"
            || uri.user.is_none()
            || uri.port.is_some()
            || uri.query.is_some()
            || uri.parameters().next().is_some()
            || uri.host.bytes().any(|b| b.is_ascii_uppercase())
        {
            return Err(Error::Invalid);
        }
        Ok(Self {
            tenant: tenant.to_owned(),
            aor: aor.to_owned(),
        })
    }
    pub fn tenant(&self) -> &str {
        &self.tenant
    }
    pub fn aor(&self) -> &str {
        &self.aor
    }
}
fn atom(value: &str, max: usize) -> bool {
    !value.is_empty()
        && value.len() <= max
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}

#[derive(Clone, PartialEq, Eq)]
pub struct Contact {
    pub uri: String,
    /// Opaque identifier scoped to the event owner; it is not a socket handle.
    pub flow_id: NonZeroU64,
    /// Absolute expiry in Unix seconds, supplied by the authoritative owner.
    pub expires_at: u64,
}
impl std::fmt::Debug for Contact {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Contact([redacted])")
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Registration {
    pub scope: Scope,
    /// Registrar revision; empty contacts are a retained deletion tombstone.
    pub revision: u64,
    pub contacts: Vec<Contact>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistrationEvent {
    pub owner: Owner,
    /// Contiguous per-owner stream sequence, starting at one after a snapshot.
    pub sequence: u64,
    pub registration: Registration,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteContact {
    pub owner: Owner,
    /// Recheck this revision, expiry, and live flow on the owner before use.
    pub revision: u64,
    pub contact: Contact,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Invalid,
    Capacity,
    UnknownOwner,
    StaleEpoch,
    Stale,
    Conflict,
    NeedsReconciliation,
    ClockRegression,
    Expired,
    Overflow,
    NotLocal,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Applied {
    Applied,
    Duplicate,
}

#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub nodes: usize,
    pub registrations: usize,
    pub contacts_per_registration: usize,
    pub transactions: usize,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            nodes: 16,
            registrations: 4096,
            contacts_per_registration: 8,
            transactions: 4096,
        }
    }
}
#[derive(Clone, Default)]
struct Stream {
    watermark: u64,
    required_through: u64,
    synchronized: bool,
    registrations: BTreeMap<Scope, Registration>,
    last_event: Option<RegistrationEvent>,
}
#[derive(Clone)]
struct Node {
    epoch: NonZeroU64,
    active: bool,
    stream: Stream,
}

/// Transaction handle pins owner epoch, tenant, native ID, and policy generation.
#[derive(Clone, PartialEq, Eq)]
pub struct Transaction {
    pub owner: Owner,
    pub tenant: String,
    pub id: NonZeroU64,
    pub generation: NonZeroU64,
}
impl std::fmt::Debug for Transaction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Transaction([redacted])")
    }
}
#[derive(Clone)]
struct TransactionState {
    handle: Transaction,
    revision: u64,
    deadline: u64,
}

/// Caller authenticates all node-control and event sources before invoking this
/// single-owner object. Epoch admission requires an external fencing authority.
#[derive(Clone)]
pub struct Cluster {
    local: Owner,
    limits: Limits,
    nodes: BTreeMap<NonZeroU64, Node>,
    transactions: BTreeMap<(NonZeroU64, NonZeroU64), TransactionState>,
    last_wall: u64,
    last_mono: u64,
}
impl Cluster {
    pub fn new(local: Owner, limits: Limits) -> Result<Self, Error> {
        if limits.nodes == 0
            || limits.nodes > 64
            || limits.registrations == 0
            || limits.registrations > 16_384
            || limits.contacts_per_registration == 0
            || limits.contacts_per_registration > 32
            || limits.transactions == 0
            || limits.transactions > 16_384
        {
            return Err(Error::Invalid);
        }
        let mut nodes = BTreeMap::new();
        nodes.insert(
            local.node,
            Node {
                epoch: local.epoch,
                active: true,
                stream: Stream::default(),
            },
        );
        Ok(Self {
            local,
            limits,
            nodes,
            transactions: BTreeMap::new(),
            last_wall: 0,
            last_mono: 0,
        })
    }
    fn ensure_local(&self) -> Result<(), Error> {
        if self
            .nodes
            .get(&self.local.node)
            .is_some_and(|node| node.active && node.epoch == self.local.epoch)
        {
            Ok(())
        } else {
            Err(Error::StaleEpoch)
        }
    }
    fn node(&self, owner: Owner) -> Result<&Node, Error> {
        self.ensure_local()?;
        let node = self.nodes.get(&owner.node).ok_or(Error::UnknownOwner)?;
        if !node.active || node.epoch != owner.epoch {
            return Err(Error::StaleEpoch);
        }
        Ok(node)
    }
    fn node_mut(&mut self, owner: Owner) -> Result<&mut Node, Error> {
        self.ensure_local()?;
        let node = self.nodes.get_mut(&owner.node).ok_or(Error::UnknownOwner)?;
        if !node.active || node.epoch != owner.epoch {
            return Err(Error::StaleEpoch);
        }
        Ok(node)
    }
    /// Install an externally fenced epoch. Higher epochs invalidate all prior
    /// state for this node; old socket and transaction state is never transferred.
    pub fn authorize_epoch(&mut self, owner: Owner) -> Result<(), Error> {
        if let Some(existing) = self.nodes.get(&owner.node) {
            if owner.epoch < existing.epoch {
                return Err(Error::StaleEpoch);
            }
            if owner.epoch == existing.epoch {
                return if existing.active {
                    Ok(())
                } else {
                    Err(Error::StaleEpoch)
                };
            }
        } else if self.nodes.len() >= self.limits.nodes {
            return Err(Error::Capacity);
        }
        self.transactions.retain(|(node, _), _| *node != owner.node);
        self.nodes.insert(
            owner.node,
            Node {
                epoch: owner.epoch,
                active: true,
                stream: Stream::default(),
            },
        );
        Ok(())
    }
    /// Revoke an admitted epoch and retain its fence. Re-admission requires a
    /// strictly higher externally authorized epoch; prior sockets are not moved.
    pub fn revoke(&mut self, owner: Owner) -> Result<(), Error> {
        let node = self.nodes.get_mut(&owner.node).ok_or(Error::UnknownOwner)?;
        if node.epoch != owner.epoch || !node.active {
            return Err(Error::StaleEpoch);
        }
        node.active = false;
        node.stream = Stream::default();
        self.transactions.retain(|(node, _), _| *node != owner.node);
        Ok(())
    }
    /// Retain a native transaction reference using a deadline on this process's
    /// monotonic clock. A remote reference is routing metadata, not a socket or
    /// a replicated transaction state. IDs must not be reused within an epoch.
    pub fn observe_transaction(
        &mut self,
        handle: Transaction,
        now: u64,
        ttl_ms: u64,
    ) -> Result<Applied, Error> {
        if now < self.last_mono {
            return Err(Error::ClockRegression);
        }
        self.last_mono = now;
        self.node(handle.owner)?;
        if !atom(&handle.tenant, 128) || ttl_ms == 0 || ttl_ms > 300_000 {
            return Err(Error::Invalid);
        }
        let deadline = now.checked_add(ttl_ms).ok_or(Error::Overflow)?;
        let key = (handle.owner.node, handle.id);
        if let Some(existing) = self.transactions.get(&key) {
            if existing.handle != handle {
                return Err(Error::Conflict);
            }
            if existing.deadline <= now {
                return Err(Error::Expired);
            }
            return Ok(Applied::Duplicate);
        }
        if self.transactions.len() >= self.limits.transactions {
            return Err(Error::Capacity);
        }
        self.transactions.insert(
            key,
            TransactionState {
                handle,
                revision: 0,
                deadline,
            },
        );
        Ok(Applied::Applied)
    }
    /// Resolve only an owner reference. Remote returns its pinned owner, never
    /// the remote connection or permission to execute its transaction locally.
    pub fn transaction_owner(&mut self, handle: &Transaction, now: u64) -> Result<Owner, Error> {
        if now < self.last_mono {
            return Err(Error::ClockRegression);
        }
        self.last_mono = now;
        self.node(handle.owner)?;
        let state = self
            .transactions
            .get(&(handle.owner.node, handle.id))
            .ok_or(Error::Stale)?;
        if state.handle != *handle {
            return Err(Error::Conflict);
        }
        if state.deadline <= now {
            return Err(Error::Expired);
        }
        Ok(handle.owner)
    }
    /// Commit one locally owned transaction revision, never a remote one.
    pub fn commit_local(
        &mut self,
        handle: &Transaction,
        expected: u64,
        now: u64,
    ) -> Result<u64, Error> {
        self.transaction_owner(handle, now)?;
        if handle.owner != self.local {
            return Err(Error::NotLocal);
        }
        let state = self
            .transactions
            .get_mut(&(handle.owner.node, handle.id))
            .ok_or(Error::Stale)?;
        if state.revision != expected {
            return Err(Error::Stale);
        }
        state.revision = state.revision.checked_add(1).ok_or(Error::Overflow)?;
        Ok(state.revision)
    }
    pub fn expire_transactions(&mut self, now: u64) -> Result<usize, Error> {
        if now < self.last_mono {
            return Err(Error::ClockRegression);
        }
        let before = self.transactions.len();
        self.transactions.retain(|_, state| state.deadline > now);
        self.last_mono = now;
        Ok(before - self.transactions.len())
    }
    fn validate_registration(&self, registration: &Registration) -> Result<(), Error> {
        if registration.revision == 0
            || registration.contacts.len() > self.limits.contacts_per_registration
        {
            return Err(Error::Invalid);
        }
        for (index, contact) in registration.contacts.iter().enumerate() {
            if contact.uri.len() > 512 || contact.expires_at == 0 {
                return Err(Error::Invalid);
            }
            let uri = SipUri::parse(&contact.uri).map_err(|_| Error::Invalid)?;
            if uri.user.is_none()
                || uri.query.is_some()
                || uri.port == Some(0)
                || registration.contacts[..index]
                    .iter()
                    .any(|prior| prior.uri == contact.uri)
            {
                return Err(Error::Invalid);
            }
            // Push/provider parameters and arbitrary URI extensions are not
            // replication metadata. Do not copy device secrets into events.
            let mut seen_transport = false;
            let mut seen_ob = false;
            for parameter in uri.parameters() {
                if parameter.name.eq_ignore_ascii_case("transport") {
                    if seen_transport
                        || !parameter.value.is_some_and(|value| {
                            ["ws", "wss", "tcp", "tls"]
                                .iter()
                                .any(|allowed| value.eq_ignore_ascii_case(allowed))
                        })
                    {
                        return Err(Error::Invalid);
                    }
                    seen_transport = true;
                } else if parameter.name.eq_ignore_ascii_case("ob") {
                    if seen_ob || parameter.value.is_some() {
                        return Err(Error::Invalid);
                    }
                    seen_ob = true;
                } else {
                    return Err(Error::Invalid);
                }
            }
        }
        Ok(())
    }
    fn total_registrations(&self) -> usize {
        self.nodes
            .values()
            .map(|node| node.stream.registrations.len())
            .sum()
    }
    /// Mark a delivery gap or reconnect. No routing reads are allowed until an
    /// atomic authoritative owner snapshot covers the observed sequence.
    pub fn mark_lost(&mut self, owner: Owner, observed_through: u64) -> Result<(), Error> {
        let stream = &mut self.node_mut(owner)?.stream;
        if observed_through < stream.watermark {
            return Err(Error::Stale);
        }
        stream.required_through = stream.required_through.max(observed_through);
        stream.synchronized = false;
        Ok(())
    }
    /// Apply a full replacement for one AoR from the authenticated owner stream.
    /// A gap or conflicting reuse of the latest sequence fails reads closed.
    pub fn apply(&mut self, event: RegistrationEvent) -> Result<Applied, Error> {
        self.node(event.owner)?;
        if event.sequence == 0 {
            return Err(Error::Invalid);
        }
        if let Err(error) = self.validate_registration(&event.registration) {
            let stream = &mut self.node_mut(event.owner)?.stream;
            if event.sequence >= stream.watermark {
                stream.synchronized = false;
                stream.required_through = stream.required_through.max(event.sequence);
            }
            return Err(error);
        }
        let total = self.total_registrations();
        let max = self.limits.registrations;
        let stream = &mut self.node_mut(event.owner)?.stream;
        if event.sequence <= stream.watermark {
            if event.sequence == stream.watermark {
                if stream.last_event.as_ref() == Some(&event)
                    || (stream.last_event.is_none()
                        && stream.registrations.get(&event.registration.scope)
                            == Some(&event.registration))
                {
                    return Ok(Applied::Duplicate);
                }
                stream.synchronized = false;
                stream.required_through = stream.required_through.max(event.sequence);
                return Err(Error::Conflict);
            }
            return Err(Error::Stale);
        }
        if !stream.synchronized || stream.watermark.checked_add(1) != Some(event.sequence) {
            stream.synchronized = false;
            stream.required_through = stream.required_through.max(event.sequence);
            return Err(Error::NeedsReconciliation);
        }
        let expected = stream
            .registrations
            .get(&event.registration.scope)
            .map_or(Some(1), |r| r.revision.checked_add(1))
            .ok_or(Error::Overflow)?;
        if expected != event.registration.revision {
            stream.synchronized = false;
            stream.required_through = event.sequence;
            return Err(Error::NeedsReconciliation);
        }
        if !stream.registrations.contains_key(&event.registration.scope) && total >= max {
            stream.synchronized = false;
            stream.required_through = event.sequence;
            return Err(Error::Capacity);
        }
        stream
            .registrations
            .insert(event.registration.scope.clone(), event.registration.clone());
        stream.watermark = event.sequence;
        stream.required_through = event.sequence;
        stream.last_event = Some(event);
        Ok(Applied::Applied)
    }
    /// Atomically replace one owner's complete partition from an authenticated,
    /// consistent snapshot at its included stream watermark. Existing AoRs,
    /// including deletion tombstones, must remain present without regression.
    pub fn reconcile(
        &mut self,
        owner: Owner,
        watermark: u64,
        registrations: Vec<Registration>,
    ) -> Result<(), Error> {
        let current = self.node(owner)?;
        if watermark < current.stream.watermark || watermark < current.stream.required_through {
            return Err(Error::Stale);
        }
        if registrations.len() > self.limits.registrations {
            return Err(Error::Capacity);
        }
        let other = self.total_registrations() - current.stream.registrations.len();
        if registrations.len() > self.limits.registrations - other {
            return Err(Error::Capacity);
        }
        let mut candidate = BTreeMap::new();
        for registration in registrations {
            self.validate_registration(&registration)?;
            if candidate
                .insert(registration.scope.clone(), registration)
                .is_some()
            {
                return Err(Error::Invalid);
            }
        }
        for (scope, previous) in &current.stream.registrations {
            let updated = candidate.get(scope).ok_or(Error::Stale)?;
            if updated.revision < previous.revision
                || (updated.revision == previous.revision && updated != previous)
            {
                return Err(Error::Stale);
            }
        }
        if current.stream.synchronized
            && watermark == current.stream.watermark
            && candidate != current.stream.registrations
        {
            return Err(Error::Conflict);
        }
        let stream = &mut self.node_mut(owner)?.stream;
        stream.registrations = candidate;
        stream.watermark = watermark;
        stream.required_through = watermark;
        stream.last_event = None;
        stream.synchronized = true;
        Ok(())
    }
    /// Return owner-scoped contact metadata only. The owner must perform the
    /// actual flow send; this node never obtains or migrates its connection.
    pub fn contacts(
        &mut self,
        owner: Owner,
        scope: &Scope,
        wall: u64,
    ) -> Result<Vec<RemoteContact>, Error> {
        if wall < self.last_wall {
            return Err(Error::ClockRegression);
        }
        self.last_wall = wall;
        let node = self.node(owner)?;
        if !node.stream.synchronized {
            return Err(Error::NeedsReconciliation);
        }
        let result = node
            .stream
            .registrations
            .get(scope)
            .map_or_else(Vec::new, |registration| {
                registration
                    .contacts
                    .iter()
                    .filter(|contact| contact.expires_at > wall)
                    .cloned()
                    .map(|contact| RemoteContact {
                        owner,
                        revision: registration.revision,
                        contact,
                    })
                    .collect()
            });
        Ok(result)
    }
    /// A missing or merely expired positive record is not an offline proof.
    /// Only an explicitly published empty registration carries a revision.
    pub fn offline(
        &mut self,
        owner: Owner,
        scope: &Scope,
        wall: u64,
    ) -> Result<Option<(Owner, u64)>, Error> {
        if wall < self.last_wall {
            return Err(Error::ClockRegression);
        }
        self.last_wall = wall;
        let node = self.node(owner)?;
        if !node.stream.synchronized {
            return Err(Error::NeedsReconciliation);
        }
        Ok(node.stream.registrations.get(scope).and_then(|record| {
            record
                .contacts
                .is_empty()
                .then_some((owner, record.revision))
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn nz(value: u64) -> NonZeroU64 {
        NonZeroU64::new(value).unwrap()
    }
    fn owner(node: u64, epoch: u64) -> Owner {
        Owner {
            node: nz(node),
            epoch: nz(epoch),
        }
    }
    fn scope(tenant: &str, user: &str) -> Scope {
        Scope::new(tenant, &format!("sip:{user}@lab.invalid")).unwrap()
    }
    fn registration(revision: u64, scope: Scope, flow: u64, expires_at: u64) -> Registration {
        Registration {
            scope,
            revision,
            contacts: vec![Contact {
                uri: "sip:device@client.invalid;transport=ws".into(),
                flow_id: nz(flow),
                expires_at,
            }],
        }
    }
    #[test]
    fn two_nodes_fence_transactions_and_never_move_flow_ownership() {
        let a = owner(1, 1);
        let b = owner(2, 1);
        let mut first = Cluster::new(a, Limits::default()).unwrap();
        let mut second = Cluster::new(b, Limits::default()).unwrap();
        first.authorize_epoch(b).unwrap();
        second.authorize_epoch(a).unwrap();
        let tx = Transaction {
            owner: a,
            tenant: "tenant-a".into(),
            id: nz(9),
            generation: nz(7),
        };
        assert_eq!(
            first.observe_transaction(tx.clone(), 1, 20),
            Ok(Applied::Applied)
        );
        assert_eq!(
            second.observe_transaction(tx.clone(), 1, 20),
            Ok(Applied::Applied)
        );
        assert_eq!(
            second.observe_transaction(tx.clone(), 2, 200),
            Ok(Applied::Duplicate)
        );
        assert_eq!(second.transaction_owner(&tx, 2), Ok(a));
        assert_eq!(second.commit_local(&tx, 0, 2), Err(Error::NotLocal));
        assert_eq!(first.commit_local(&tx, 0, 2), Ok(1));
        assert_eq!(first.commit_local(&tx, 0, 3), Err(Error::Stale));
        second.authorize_epoch(owner(1, 2)).unwrap();
        assert_eq!(second.transaction_owner(&tx, 3), Err(Error::StaleEpoch));
        first.authorize_epoch(owner(1, 2)).unwrap();
        assert_eq!(first.commit_local(&tx, 1, 3), Err(Error::StaleEpoch));
        let newer = Transaction {
            owner: owner(1, 2),
            ..tx
        };
        assert_eq!(
            first.observe_transaction(newer.clone(), 3, 10),
            Err(Error::StaleEpoch)
        );
        assert_eq!(first.commit_local(&newer, 0, 4), Err(Error::StaleEpoch));
        assert_eq!(first.expire_transactions(13), Ok(0));
    }
    #[test]
    fn lost_events_fail_closed_until_authoritative_snapshot_and_preserve_tombstones() {
        let remote = owner(1, 1);
        let mut replica = Cluster::new(owner(2, 1), Limits::default()).unwrap();
        replica.authorize_epoch(remote).unwrap();
        let s = scope("tenant-a", "alice");
        assert_eq!(
            replica.contacts(remote, &s, 1),
            Err(Error::NeedsReconciliation)
        );
        replica.reconcile(remote, 0, vec![]).unwrap();
        let first = registration(1, s.clone(), 42, 100);
        let event1 = RegistrationEvent {
            owner: remote,
            sequence: 1,
            registration: first.clone(),
        };
        assert_eq!(replica.apply(event1.clone()), Ok(Applied::Applied));
        assert_eq!(replica.apply(event1), Ok(Applied::Duplicate));
        let third = registration(3, s.clone(), 43, 200);
        let event3 = RegistrationEvent {
            owner: remote,
            sequence: 3,
            registration: third.clone(),
        };
        assert_eq!(
            replica.apply(event3.clone()),
            Err(Error::NeedsReconciliation)
        );
        assert_eq!(
            replica.contacts(remote, &s, 2),
            Err(Error::NeedsReconciliation)
        );
        let late = RegistrationEvent {
            owner: remote,
            sequence: 2,
            registration: registration(2, s.clone(), 42, 150),
        };
        assert_eq!(replica.apply(late), Err(Error::NeedsReconciliation));
        assert_eq!(
            replica.reconcile(remote, 2, vec![first.clone()]),
            Err(Error::Stale)
        );
        replica.reconcile(remote, 3, vec![third.clone()]).unwrap();
        assert_eq!(replica.apply(event3), Ok(Applied::Duplicate));
        let contacts = replica.contacts(remote, &s, 3).unwrap();
        assert_eq!(contacts[0].owner, remote);
        assert_eq!(contacts[0].contact.flow_id, nz(43));
        assert!(
            replica
                .contacts(remote, &scope("tenant-b", "alice"), 3)
                .unwrap()
                .is_empty()
        );
        let deleted = Registration {
            scope: s.clone(),
            revision: 4,
            contacts: vec![],
        };
        assert_eq!(
            replica.apply(RegistrationEvent {
                owner: remote,
                sequence: 4,
                registration: deleted.clone()
            }),
            Ok(Applied::Applied)
        );
        assert!(replica.contacts(remote, &s, 4).unwrap().is_empty());
        assert_eq!(replica.reconcile(remote, 5, vec![]), Err(Error::Stale));
        assert_eq!(replica.reconcile(remote, 5, vec![third]), Err(Error::Stale));
        replica.reconcile(remote, 5, vec![deleted]).unwrap();
        replica.authorize_epoch(owner(1, 2)).unwrap();
        assert_eq!(replica.contacts(remote, &s, 5), Err(Error::StaleEpoch));
        assert_eq!(
            replica.contacts(owner(1, 2), &s, 5),
            Err(Error::NeedsReconciliation)
        );
    }
    #[test]
    fn conflicting_replays_limits_and_clock_regression_fail_closed() {
        let local = owner(1, 1);
        let limits = Limits {
            registrations: 1,
            ..Limits::default()
        };
        let mut cluster = Cluster::new(local, limits).unwrap();
        cluster.reconcile(local, 0, vec![]).unwrap();
        let s = scope("a", "alice");
        let first = registration(1, s.clone(), 1, 10);
        cluster
            .apply(RegistrationEvent {
                owner: local,
                sequence: 1,
                registration: first.clone(),
            })
            .unwrap();
        let conflict = registration(1, s.clone(), 2, 10);
        assert_eq!(
            cluster.apply(RegistrationEvent {
                owner: local,
                sequence: 1,
                registration: conflict
            }),
            Err(Error::Conflict)
        );
        assert_eq!(
            cluster.contacts(local, &s, 1),
            Err(Error::NeedsReconciliation)
        );
        cluster.reconcile(local, 1, vec![first.clone()]).unwrap();
        assert!(cluster.contacts(local, &s, 10).unwrap().is_empty());
        assert_eq!(cluster.contacts(local, &s, 9), Err(Error::ClockRegression));
        assert_eq!(
            cluster.apply(RegistrationEvent {
                owner: local,
                sequence: 2,
                registration: registration(1, scope("a", "bob"), 3, 20)
            }),
            Err(Error::Capacity)
        );
        assert_eq!(
            cluster.contacts(local, &s, 10),
            Err(Error::NeedsReconciliation)
        );
        assert_eq!(
            cluster.reconcile(
                local,
                2,
                vec![first, registration(1, scope("a", "bob"), 3, 20)]
            ),
            Err(Error::Capacity)
        );
        assert!(Scope::new("a", "sip:alice@LAB.invalid").is_err());
        assert!(Scope::new("a\r\n", "sip:alice@lab.invalid").is_err());
    }
    #[test]
    fn invalid_events_cannot_leak_push_metadata_or_advance_stale_state() {
        let local = owner(1, 1);
        let mut cluster = Cluster::new(local, Limits::default()).unwrap();
        cluster.reconcile(local, 0, vec![]).unwrap();
        let s = scope("tenant", "alice");
        let mut invalid = registration(1, s.clone(), 7, 100);
        invalid.contacts[0].uri = "sip:device@client.invalid;pn-prid=secret".into();
        assert_eq!(
            cluster.apply(RegistrationEvent {
                owner: local,
                sequence: 1,
                registration: invalid
            }),
            Err(Error::Invalid)
        );
        assert_eq!(
            cluster.contacts(local, &s, 90),
            Err(Error::NeedsReconciliation)
        );
        assert_eq!(cluster.contacts(local, &s, 89), Err(Error::ClockRegression));
        let valid = registration(1, s.clone(), 7, 100);
        assert_eq!(
            cluster.reconcile(local, 0, vec![valid.clone()]),
            Err(Error::Stale)
        );
        cluster.reconcile(local, 1, vec![valid]).unwrap();
        assert!(cluster.contacts(local, &s, 100).unwrap().is_empty());
    }
    #[test]
    fn transaction_deadlines_never_renew_on_duplicate_or_rewind_after_error() {
        let local = owner(1, 1);
        let mut cluster = Cluster::new(local, Limits::default()).unwrap();
        let handle = Transaction {
            owner: local,
            tenant: "tenant".into(),
            id: nz(4),
            generation: nz(2),
        };
        cluster.observe_transaction(handle.clone(), 1, 10).unwrap();
        assert_eq!(
            cluster.observe_transaction(handle.clone(), 2, 100),
            Ok(Applied::Duplicate)
        );
        assert_eq!(cluster.transaction_owner(&handle, 11), Err(Error::Expired));
        assert_eq!(
            cluster.transaction_owner(&handle, 10),
            Err(Error::ClockRegression)
        );
        assert_eq!(cluster.expire_transactions(11), Ok(1));
    }
    #[test]
    fn revoked_owner_cannot_return_without_a_new_fenced_epoch() {
        let remote = owner(2, 1);
        let mut cluster = Cluster::new(owner(1, 1), Limits::default()).unwrap();
        cluster.authorize_epoch(remote).unwrap();
        cluster.reconcile(remote, 0, vec![]).unwrap();
        let s = scope("tenant", "alice");
        cluster
            .apply(RegistrationEvent {
                owner: remote,
                sequence: 1,
                registration: registration(1, s.clone(), 1, 100),
            })
            .unwrap();
        assert_eq!(cluster.contacts(remote, &s, 1).unwrap().len(), 1);
        cluster.revoke(remote).unwrap();
        assert_eq!(cluster.contacts(remote, &s, 2), Err(Error::StaleEpoch));
        assert_eq!(cluster.authorize_epoch(remote), Err(Error::StaleEpoch));
        cluster.authorize_epoch(owner(2, 2)).unwrap();
        assert_eq!(
            cluster.contacts(owner(2, 2), &s, 2),
            Err(Error::NeedsReconciliation)
        );
    }
}
