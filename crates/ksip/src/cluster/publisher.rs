//! Owner-side projection of authenticated, committed UDP registrations.
//! This metadata grants no send authority; recheck against the live registrar.
use super::{
    Cluster, Contact, Error, Limits, Owner, Registration, Scope,
    reconcile::{Checkpoint, Coordinator, Failure},
};
use std::{collections::BTreeMap, net::SocketAddr, num::NonZeroU64};

/// Supplied only by the native registrar after authentication and commit.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Binding {
    pub uri: String,
    pub peer: SocketAddr,
    /// Deadline in the registrar's monotonic seconds.
    pub expires_at: u64,
}

struct Entry {
    native_revision: u64,
    bindings: Vec<Binding>,
    record: Registration,
    flows: Vec<(NonZeroU64, SocketAddr)>,
}

/// One per externally fenced owner epoch. State and IDs are never restored.
pub struct Publisher {
    owner: Owner,
    wall_origin: u64,
    watermark: u64,
    next_flow: u64,
    records: BTreeMap<Scope, Entry>,
}
impl Publisher {
    pub fn new(owner: Owner, wall_origin: u64) -> Result<Self, Failure> {
        if wall_origin == 0 {
            return Err(Failure::Invalid);
        }
        Ok(Self {
            owner,
            wall_origin,
            watermark: 0,
            next_flow: 1,
            records: BTreeMap::new(),
        })
    }
    /// Replace exactly one configured scope with its current native snapshot.
    /// Call on the packet owner, never before the native commit.
    pub fn update(
        &mut self,
        scope: Scope,
        native_revision: u64,
        mut bindings: Vec<Binding>,
        now: u64,
    ) -> Result<bool, Failure> {
        if bindings.len() > 8
            || bindings
                .iter()
                .any(|b| b.expires_at <= now || b.uri.len() > 512)
        {
            return Err(Failure::Invalid);
        }
        bindings.sort();
        if bindings.windows(2).any(|w| w[0].uri == w[1].uri) {
            return Err(Failure::Invalid);
        }
        if let Some(entry) = self.records.get(&scope) {
            if native_revision < entry.native_revision {
                return Err(Failure::Stale);
            }
            if native_revision == entry.native_revision && bindings == entry.bindings {
                return Ok(false);
            }
            if native_revision == entry.native_revision
                && bindings
                    != entry
                        .bindings
                        .iter()
                        .filter(|b| b.expires_at > now)
                        .cloned()
                        .collect::<Vec<_>>()
            {
                return Err(Failure::Stale);
            }
        } else if self.records.len() >= 64 {
            return Err(Failure::Invalid);
        }
        let revision = self
            .records
            .get(&scope)
            .map_or(Some(1), |entry| entry.record.revision.checked_add(1))
            .ok_or(Failure::Invalid)?;
        let watermark = self.watermark.checked_add(1).ok_or(Failure::Invalid)?;
        let mut next_flow = self.next_flow;
        let mut contacts = Vec::with_capacity(bindings.len());
        let mut flows = Vec::with_capacity(bindings.len());
        for binding in &bindings {
            let flow_id = NonZeroU64::new(next_flow).ok_or(Failure::Invalid)?;
            next_flow = next_flow.checked_add(1).ok_or(Failure::Invalid)?;
            contacts.push(Contact {
                uri: binding.uri.clone(),
                flow_id,
                expires_at: self
                    .wall_origin
                    .checked_add(binding.expires_at)
                    .ok_or(Failure::Invalid)?,
            });
            flows.push((flow_id, binding.peer));
        }
        let record = Registration {
            scope: scope.clone(),
            revision,
            contacts,
        };
        self.records.insert(
            scope,
            Entry {
                native_revision,
                bindings,
                record,
                flows,
            },
        );
        self.next_flow = next_flow;
        self.watermark = watermark;
        Ok(true)
    }
    /// Build an independently validated full owner snapshot, including tombstones.
    pub fn checkpoint(&self) -> Result<Checkpoint, Failure> {
        let cluster = Cluster::new(self.owner, Limits::default()).map_err(Failure::Cluster)?;
        let mut coordinator = Coordinator::new(cluster);
        Ok(coordinator
            .stage_authoritative(
                self.owner,
                self.watermark,
                self.records
                    .values()
                    .map(|entry| entry.record.clone())
                    .collect(),
            )?
            .checkpoint)
    }
    /// Retrieve a candidate peer only for a matching projection revision and ID.
    /// Caller must also recheck the current native registrar on the packet owner.
    pub fn recheck(
        &self,
        scope: &Scope,
        revision: u64,
        flow_id: NonZeroU64,
        now: u64,
    ) -> Result<(&str, SocketAddr, u64), Error> {
        let entry = self.records.get(scope).ok_or(Error::NotLocal)?;
        if entry.record.revision != revision {
            return Err(Error::Stale);
        }
        let index = entry
            .flows
            .iter()
            .position(|(id, _)| *id == flow_id)
            .ok_or(Error::Stale)?;
        let binding = &entry.bindings[index];
        if binding.expires_at <= now {
            return Err(Error::Expired);
        }
        Ok((&binding.uri, entry.flows[index].1, entry.native_revision))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn owner() -> Owner {
        Owner {
            node: NonZeroU64::new(1).unwrap(),
            epoch: NonZeroU64::new(1).unwrap(),
        }
    }
    fn binding(peer: &str, expires_at: u64) -> Binding {
        Binding {
            uri: "sip:bob@192.0.2.2:5060".into(),
            peer: peer.parse().unwrap(),
            expires_at,
        }
    }
    #[test]
    fn revisions_revoke_flows_on_refresh_rebind_delete_and_expiry() {
        let scope = Scope::new("test", "sip:bob@sip.lab.invalid").unwrap();
        let mut p = Publisher::new(owner(), 1000).unwrap();
        assert!(p.update(scope.clone(), 0, vec![], 0).unwrap());
        assert!(
            p.update(scope.clone(), 1, vec![binding("192.0.2.2:5060", 20)], 1)
                .unwrap()
        );
        let cp = p.checkpoint().unwrap();
        let old = &cp.records()[0];
        let old_id = old.contacts[0].flow_id;
        assert_eq!(old.contacts[0].expires_at, 1020);
        assert_eq!(
            p.update(scope.clone(), 1, vec![binding("192.0.2.3:5061", 20)], 2),
            Err(Failure::Stale)
        );
        assert_eq!(p.update(scope.clone(), 0, vec![], 2), Err(Failure::Stale));
        assert!(
            !p.update(scope.clone(), 1, vec![binding("192.0.2.2:5060", 20)], 2)
                .unwrap()
        );
        assert!(
            p.update(scope.clone(), 2, vec![binding("192.0.2.2:5060", 30)], 2)
                .unwrap()
        );
        assert_eq!(
            p.recheck(&scope, old.revision, old_id, 2),
            Err(Error::Stale)
        );
        let cp2 = p.checkpoint().unwrap();
        let refreshed = &cp2.records()[0];
        assert_ne!(refreshed.contacts[0].flow_id, old_id);
        assert!(
            p.update(scope.clone(), 3, vec![binding("192.0.2.3:5061", 30)], 3)
                .unwrap()
        );
        assert_eq!(
            p.recheck(&scope, refreshed.revision, refreshed.contacts[0].flow_id, 3),
            Err(Error::Stale)
        );
        let cp3 = p.checkpoint().unwrap();
        let rebound = &cp3.records()[0];
        assert_eq!(
            p.recheck(&scope, rebound.revision, rebound.contacts[0].flow_id, 30),
            Err(Error::Expired)
        );
        assert!(p.update(scope.clone(), 3, vec![], 30).unwrap());
        let expired = p.checkpoint().unwrap();
        assert!(expired.records()[0].contacts.is_empty());
        assert!(expired.records()[0].revision > rebound.revision);
        assert!(
            p.update(scope.clone(), 4, vec![binding("192.0.2.2:5060", 40)], 31)
                .unwrap()
        );
        assert!(p.update(scope, 5, vec![], 32).unwrap());
        assert!(p.checkpoint().unwrap().records()[0].contacts.is_empty());
    }
}
