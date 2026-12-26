//! In-memory, caller-serialized registration wait index.
//!
//! This is an owner primitive, not a SIP branch implementation. The caller must
//! serialize every operation with its transaction engine, consume notifications,
//! recheck the committed registrar snapshot, and validate the transaction and
//! binding immediately before committing a branch. No callback may perform I/O.
//! Insertion followed by a registrar snapshot recheck, together with delivery
//! of every committed registration notification, prevents a lost wakeup.

use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Identity {
    pub tenant: String,
    pub aor: String,
}

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub max_waits: usize,
    pub max_per_tenant: usize,
    pub max_per_aor: usize,
    pub max_attempts_per_wait: usize,
    pub max_ttl: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    InvalidLimits,
    InvalidIdentity,
    InvalidDeadline,
    Capacity,
    AlreadyWaiting,
    Missing,
    Expired,
    StaleRevision,
    Duplicate,
    Rejected,
}

/// A generation pin is retained for the complete lifetime of a wait. Its concrete
/// type is supplied by the lifecycle owner and is dropped on removal.
struct Wait<G> {
    identity: Identity,
    deadline: u64,
    revision: u64,
    _generation_pin: G,
    attempts: BTreeSet<(String, u64)>,
}

/// All methods require exclusive access. Synchronize this owner and the native
/// transaction state with one event loop or an equivalent ordering mechanism.
pub struct Deferred<G> {
    limits: Limits,
    waits: BTreeMap<u64, Wait<G>>,
    index: BTreeMap<Identity, BTreeSet<u64>>,
}

impl<G> Deferred<G> {
    pub fn new(limits: Limits) -> Result<Self, Error> {
        if limits.max_waits == 0
            || limits.max_per_tenant == 0
            || limits.max_per_aor == 0
            || limits.max_attempts_per_wait == 0
            || limits.max_ttl == 0
        {
            return Err(Error::InvalidLimits);
        }
        Ok(Self {
            limits,
            waits: BTreeMap::new(),
            index: BTreeMap::new(),
        })
    }

    /// Insert before rechecking the registrar. `revision` is the revision of the
    /// snapshot used by policy, not a substitute for the mandatory recheck.
    #[allow(clippy::too_many_arguments)]
    pub fn watch(
        &mut self,
        transaction: u64,
        identity: Identity,
        revision: u64,
        deadline: u64,
        now: u64,
        generation_pin: G,
    ) -> Result<(), Error> {
        if !valid(&identity.tenant, 128) || !valid(&identity.aor, 512) {
            return Err(Error::InvalidIdentity);
        }
        if deadline <= now || deadline - now > self.limits.max_ttl {
            return Err(Error::InvalidDeadline);
        }
        if self.waits.contains_key(&transaction) {
            return Err(Error::AlreadyWaiting);
        }
        if self.waits.len() >= self.limits.max_waits
            || self
                .waits
                .values()
                .filter(|w| w.identity.tenant == identity.tenant)
                .count()
                >= self.limits.max_per_tenant
            || self.index.get(&identity).map_or(0, BTreeSet::len) >= self.limits.max_per_aor
        {
            return Err(Error::Capacity);
        }
        self.index
            .entry(identity.clone())
            .or_default()
            .insert(transaction);
        self.waits.insert(
            transaction,
            Wait {
                identity,
                deadline,
                revision,
                _generation_pin: generation_pin,
                attempts: BTreeSet::new(),
            },
        );
        Ok(())
    }

    /// Return candidates for a committed event or the post-watch snapshot. This
    /// is a bounded hint, not permission to append a branch. Expired waits are
    /// ignored; the owner must call `expire` to release their resources.
    pub fn notify(&self, identity: &Identity, revision: u64, now: u64) -> Vec<u64> {
        self.index
            .get(identity)
            .into_iter()
            .flatten()
            .filter_map(|id| {
                let w = &self.waits[id];
                (now < w.deadline && revision >= w.revision).then_some(*id)
            })
            .collect()
    }

    /// Commit one attempt after the caller rechecks the current binding. The
    /// callback must synchronously verify the native transaction is live and
    /// eligible, its expected revision still matches, the binding is current,
    /// and then append the branch as one serialized state transition. It must not
    /// execute guest code, perform network I/O, or replay an external effect.
    /// The stable binding identity and policy attempt revision form the dedupe key.
    #[allow(clippy::too_many_arguments)]
    pub fn commit<F>(
        &mut self,
        transaction: u64,
        identity: &Identity,
        snapshot_revision: u64,
        binding_id: &str,
        attempt: u64,
        now: u64,
        append: F,
    ) -> Result<(), Error>
    where
        F: FnOnce() -> bool,
    {
        let w = self.waits.get_mut(&transaction).ok_or(Error::Missing)?;
        if &w.identity != identity || !valid(binding_id, 512) {
            return Err(Error::InvalidIdentity);
        }
        if now >= w.deadline {
            return Err(Error::Expired);
        }
        if snapshot_revision < w.revision {
            return Err(Error::StaleRevision);
        }
        let key = (binding_id.to_owned(), attempt);
        if w.attempts.contains(&key) {
            return Err(Error::Duplicate);
        }
        if w.attempts.len() >= self.limits.max_attempts_per_wait {
            return Err(Error::Capacity);
        }
        if !append() {
            return Err(Error::Rejected);
        }
        w.attempts.insert(key);
        w.revision = snapshot_revision;
        Ok(())
    }

    /// Close on native cancellation, termination, policy closure, or timeout.
    /// Dropping the record releases its generation pin once.
    pub fn close(&mut self, transaction: u64) -> bool {
        let Some(wait) = self.waits.remove(&transaction) else {
            return false;
        };
        let ids = self
            .index
            .get_mut(&wait.identity)
            .expect("wait index invariant");
        ids.remove(&transaction);
        if ids.is_empty() {
            self.index.remove(&wait.identity);
        }
        true
    }

    pub fn expire(&mut self, now: u64) -> usize {
        let ids: Vec<_> = self
            .waits
            .iter()
            .filter_map(|(id, w)| (now >= w.deadline).then_some(*id))
            .collect();
        let count = ids.len();
        for id in ids {
            self.close(id);
        }
        count
    }

    pub fn len(&self) -> usize {
        self.waits.len()
    }
    pub fn is_empty(&self) -> bool {
        self.waits.is_empty()
    }
}

fn valid(value: &str, max: usize) -> bool {
    !value.is_empty()
        && value.len() <= max
        && value.is_ascii()
        && value.bytes().all(|b| (33..=126).contains(&b))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    struct Pin(Arc<AtomicUsize>);
    impl Drop for Pin {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }
    fn limits() -> Limits {
        Limits {
            max_waits: 3,
            max_per_tenant: 2,
            max_per_aor: 1,
            max_attempts_per_wait: 2,
            max_ttl: 100,
        }
    }
    fn id(tenant: &str) -> Identity {
        Identity {
            tenant: tenant.into(),
            aor: "sip:alice@example.test".into(),
        }
    }
    #[test]
    fn recheck_and_events_are_hints_with_stable_deduplication() {
        let mut d = Deferred::new(limits()).unwrap();
        let a = id("a");
        d.watch(1, a.clone(), 3, 20, 0, ()).unwrap();
        assert_eq!(d.notify(&a, 4, 1), vec![1]); // registration in lookup/watch gap
        assert_eq!(d.commit(1, &a, 4, "binding-1", 0, 1, || true), Ok(()));
        assert_eq!(
            d.commit(1, &a, 4, "binding-1", 0, 1, || panic!("duplicate")),
            Err(Error::Duplicate)
        );
        assert_eq!(
            d.commit(1, &a, 3, "binding-2", 0, 1, || true),
            Err(Error::StaleRevision)
        );
        assert_eq!(
            d.commit(1, &a, 4, "binding-2", 0, 1, || false),
            Err(Error::Rejected)
        );
        assert_eq!(d.commit(1, &a, 4, "binding-2", 0, 1, || true), Ok(()));
        assert_eq!(
            d.commit(1, &a, 5, "binding-3", 0, 1, || true),
            Err(Error::Capacity)
        );
    }
    #[test]
    fn tenant_quotas_and_terminal_cleanup_drop_pins_once() {
        let drops = Arc::new(AtomicUsize::new(0));
        let mut d = Deferred::new(limits()).unwrap();
        let a = id("a");
        let b = id("b");
        d.watch(1, a.clone(), 0, 10, 0, Pin(drops.clone())).unwrap();
        assert_eq!(
            d.watch(2, a.clone(), 0, 10, 0, Pin(drops.clone())),
            Err(Error::Capacity)
        );
        d.watch(3, b.clone(), 0, 10, 0, Pin(drops.clone())).unwrap();
        assert_eq!(d.notify(&a, 1, 1), vec![1]);
        assert_eq!(d.notify(&b, 1, 1), vec![3]);
        assert!(d.close(1));
        assert!(!d.close(1));
        assert_eq!(d.commit(1, &a, 1, "x", 0, 1, || true), Err(Error::Missing));
        assert_eq!(d.expire(10), 1);
        assert!(d.is_empty());
        assert_eq!(drops.load(Ordering::SeqCst), 3);
    }
    #[test]
    fn expiry_wins_at_deadline_and_rejects_late_append() {
        let mut d = Deferred::new(limits()).unwrap();
        let a = id("a");
        d.watch(1, a.clone(), 0, 10, 0, ()).unwrap();
        assert!(d.notify(&a, 1, 10).is_empty());
        assert_eq!(
            d.commit(1, &a, 1, "x", 0, 10, || panic!("expired")),
            Err(Error::Expired)
        );
        assert_eq!(d.expire(10), 1);
    }
}
