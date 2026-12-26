//! Tenant-scoped, in-memory device references for committed registrations.
//! Callers serialize this store, the registrar and flow liveness with the native
//! transaction owner. References are identifiers, never authorization secrets.
use ksip_registrar::Registrar;
use std::{
    collections::BTreeMap,
    num::NonZeroU64,
    sync::atomic::{AtomicU64, Ordering},
};
static NEXT_DEVICE: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeviceRef(NonZeroU64);
impl DeviceRef {
    pub fn get(self) -> NonZeroU64 {
        self.0
    }
}
#[derive(Clone, PartialEq, Eq)]
pub struct DeviceEvent {
    pub tenant: String,
    pub aor: String,
    pub device: DeviceRef,
    pub revision: u64,
    pub registration_revision: u64,
    pub active: bool,
}
/// Valid only while the caller retains the serialization boundary and flow liveness.
pub struct Claim<'a> {
    pub tenant: &'a str,
    pub aor: &'a str,
    pub device_key: &'a str,
    pub contact: &'a str,
    pub flow: NonZeroU64,
}
pub struct DeviceProof {
    pub event: DeviceEvent,
    pub flow: NonZeroU64,
}
#[derive(Clone)]
struct Entry {
    tenant: String,
    aor: String,
    device_key: String,
    contact: String,
    flow: NonZeroU64,
    expires_at: u64,
    revision: u64,
    registration_revision: u64,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Invalid,
    Full,
    Stale,
    Unavailable,
}
/// Stores no push token or credential. Private device keys and contact URIs are
/// deliberately not exposed by Debug implementations or events.
#[derive(Clone)]
pub struct Store {
    entries: BTreeMap<DeviceRef, Entry>,
    capacity: usize,
    revision: u64,
    last_now: u64,
}
fn valid(s: &str, n: usize) -> bool {
    !s.is_empty() && s.len() <= n && !s.chars().any(char::is_control)
}
impl Store {
    pub fn new(capacity: usize) -> Result<Self, Error> {
        if capacity == 0 || capacity > 4096 {
            return Err(Error::Invalid);
        }
        Ok(Self {
            entries: BTreeMap::new(),
            capacity,
            revision: 0,
            last_now: 0,
        })
    }
    /// Validate against already committed registrar state while the caller holds
    /// its owner boundary. With a candidate clone, publish both clones together.
    pub fn confirm(
        &mut self,
        now: u64,
        claim: Claim<'_>,
        registration_revision: u64,
        registrar: &mut Registrar,
    ) -> Result<DeviceEvent, Error> {
        let Claim {
            tenant,
            aor,
            device_key,
            contact,
            flow,
        } = claim;
        if now < self.last_now
            || !valid(tenant, 128)
            || !valid(aor, 512)
            || !valid(device_key, 256)
            || !valid(contact, 512)
        {
            return Err(Error::Invalid);
        }
        let snapshot = registrar
            .recheck(now, aor, registration_revision, None)
            .map_err(|_| Error::Stale)?;
        let binding = snapshot
            .bindings
            .iter()
            .find(|b| b.binding.uri == contact && b.metadata.flow_id == Some(flow))
            .ok_or(Error::Stale)?;
        let expiry = binding.binding.expires_at;
        self.entries.retain(|_, entry| entry.expires_at > now);
        let existing = self
            .entries
            .iter()
            .find(|(_, e)| e.tenant == tenant && e.aor == aor && e.device_key == device_key)
            .map(|(id, _)| *id);
        if existing.is_none() && self.entries.len() >= self.capacity {
            return Err(Error::Full);
        }
        let revision = self.revision.checked_add(1).ok_or(Error::Unavailable)?;
        let device = if let Some(id) = existing {
            id
        } else {
            let raw = NEXT_DEVICE
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
                .map_err(|_| Error::Unavailable)?;
            DeviceRef(NonZeroU64::new(raw).ok_or(Error::Unavailable)?)
        };
        self.entries.insert(
            device,
            Entry {
                tenant: tenant.to_owned(),
                aor: aor.to_owned(),
                device_key: device_key.to_owned(),
                contact: contact.to_owned(),
                flow,
                expires_at: expiry,
                revision,
                registration_revision,
            },
        );
        self.revision = revision;
        self.last_now = now;
        Ok(DeviceEvent {
            tenant: tenant.to_owned(),
            aor: aor.to_owned(),
            device,
            revision,
            registration_revision,
            active: true,
        })
    }
    /// Remove only an exact tenant/AoR/device key after the corresponding
    /// unregister is committed. A missing binding produces no wakeup event.
    pub fn remove(
        &mut self,
        now: u64,
        claim: Claim<'_>,
        registration_revision: u64,
    ) -> Result<Option<DeviceEvent>, Error> {
        let Claim {
            tenant,
            aor,
            device_key,
            contact,
            flow,
        } = claim;
        if now < self.last_now || !valid(tenant, 128) || !valid(aor, 512) || !valid(device_key, 256)
        {
            return Err(Error::Invalid);
        }
        let id = self
            .entries
            .iter()
            .find(|(_, e)| {
                e.tenant == tenant
                    && e.aor == aor
                    && e.device_key == device_key
                    && e.contact == contact
                    && e.flow == flow
            })
            .map(|(id, _)| *id);
        let Some(device) = id else {
            self.last_now = now;
            return Ok(None);
        };
        let revision = self.revision.checked_add(1).ok_or(Error::Unavailable)?;
        self.entries.remove(&device);
        self.revision = revision;
        self.last_now = now;
        Ok(Some(DeviceEvent {
            tenant: tenant.to_owned(),
            aor: aor.to_owned(),
            device,
            revision,
            registration_revision,
            active: false,
        }))
    }
    /// Remove all device references owned by a disconnected flow. The caller
    /// stages this together with registrar invalidation and publishes events later.
    pub fn invalidate_flow(
        &mut self,
        now: u64,
        flow: NonZeroU64,
        registrar: &mut Registrar,
    ) -> Result<Vec<DeviceEvent>, Error> {
        if now < self.last_now {
            return Err(Error::Invalid);
        }
        let affected: Vec<_> = self
            .entries
            .iter()
            .filter(|(_, e)| e.flow == flow)
            .map(|(id, e)| (*id, e.clone()))
            .collect();
        self.revision
            .checked_add(affected.len() as u64)
            .ok_or(Error::Unavailable)?;
        let mut events = Vec::with_capacity(affected.len());
        for (device, entry) in affected {
            let registration_revision = registrar
                .snapshot(now, &entry.aor, None)
                .map_err(|_| Error::Stale)?
                .revision;
            self.revision += 1;
            self.entries.remove(&device);
            events.push(DeviceEvent {
                tenant: entry.tenant,
                aor: entry.aor,
                device,
                revision: self.revision,
                registration_revision,
                active: false,
            });
        }
        self.last_now = now;
        Ok(events)
    }
    /// Revalidate immediately before a wake/branch commit, under the caller's
    /// serialization boundary. An event is only a hint, not proof or authority.
    pub fn recheck(
        &mut self,
        now: u64,
        event: &DeviceEvent,
        registrar: &mut Registrar,
        flow_live: impl FnOnce(NonZeroU64) -> bool,
    ) -> Result<DeviceProof, Error> {
        if now < self.last_now || !event.active {
            return Err(Error::Stale);
        }
        let entry = self.entries.get(&event.device).ok_or(Error::Stale)?;
        if entry.tenant != event.tenant
            || entry.aor != event.aor
            || entry.revision != event.revision
            || entry.registration_revision != event.registration_revision
            || entry.expires_at <= now
            || !flow_live(entry.flow)
        {
            return Err(Error::Stale);
        }
        let snapshot = registrar
            .recheck(now, &entry.aor, entry.registration_revision, None)
            .map_err(|_| Error::Stale)?;
        if !snapshot.bindings.iter().any(|b| {
            b.binding.uri == entry.contact
                && b.metadata.flow_id == Some(entry.flow)
                && b.binding.expires_at == entry.expires_at
        }) {
            return Err(Error::Stale);
        }
        let flow = entry.flow;
        self.last_now = now;
        Ok(DeviceProof {
            event: event.clone(),
            flow,
        })
    }
    pub fn expire(&mut self, now: u64) -> Result<(), Error> {
        if now < self.last_now {
            return Err(Error::Invalid);
        }
        self.entries.retain(|_, e| e.expires_at > now);
        self.last_now = now;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ksip_registrar::{Changes, ContactMetadata, ContactUpdate, Limits, Registration};
    fn register(
        registrar: &mut Registrar,
        aor: &str,
        contact: &str,
        flow: NonZeroU64,
        seq: u32,
        now: u64,
    ) -> u64 {
        let update = ContactUpdate {
            uri: contact.into(),
            expires: 10,
            q: 1000,
            flow: Some(flow.to_string()),
        };
        let metadata = BTreeMap::from([(
            contact.into(),
            ContactMetadata {
                flow_id: Some(flow),
                ..Default::default()
            },
        )]);
        let (_, event) = registrar
            .register_with_metadata(
                now,
                aor,
                Registration {
                    aor: aor.into(),
                    call_id: "lab".into(),
                    cseq: seq,
                    updates: Changes::Contacts(vec![update]),
                },
                metadata,
                |_| Ok::<_, ()>(()),
            )
            .unwrap();
        event.unwrap().revision
    }
    fn claim<'a>(
        tenant: &'a str,
        aor: &'a str,
        key: &'a str,
        contact: &'a str,
        flow: NonZeroU64,
    ) -> Claim<'a> {
        Claim {
            tenant,
            aor,
            device_key: key,
            contact,
            flow,
        }
    }
    #[test]
    fn proof_rechecks_scope_revision_expiry_and_flow() {
        let aor = "sip:a@lab.invalid";
        let uri = "sip:a@device.invalid";
        let flow = NonZeroU64::new(55).unwrap();
        let mut registrar = Registrar::new(Limits::default(), &[aor]).unwrap();
        let revision = register(&mut registrar, aor, uri, flow, 1, 1);
        let mut store = Store::new(2).unwrap();
        let event = store
            .confirm(
                1,
                claim("tenant", aor, "private-device", uri, flow),
                revision,
                &mut registrar,
            )
            .unwrap();
        assert!(
            store
                .recheck(2, &event, &mut registrar, |id| id == flow)
                .is_ok()
        );
        let mut forged = event.clone();
        forged.tenant = "other".into();
        assert!(matches!(
            store.recheck(2, &forged, &mut registrar, |_| true),
            Err(Error::Stale)
        ));
        assert!(matches!(
            store.recheck(2, &event, &mut registrar, |_| false),
            Err(Error::Stale)
        ));
        let next = register(&mut registrar, aor, uri, flow, 2, 2);
        assert!(matches!(
            store.recheck(2, &event, &mut registrar, |_| true),
            Err(Error::Stale)
        ));
        let refreshed = store
            .confirm(
                2,
                claim("tenant", aor, "private-device", uri, flow),
                next,
                &mut registrar,
            )
            .unwrap();
        assert!(event.device == refreshed.device);
        assert!(matches!(
            store.recheck(12, &refreshed, &mut registrar, |_| true),
            Err(Error::Stale)
        ));
    }
    #[test]
    fn capacity_and_removal_are_tenant_and_flow_scoped() {
        let a = "sip:a@lab.invalid";
        let b = "sip:b@lab.invalid";
        let ua = "sip:a@device.invalid";
        let ub = "sip:b@device.invalid";
        let f = NonZeroU64::new(10).unwrap();
        let g = NonZeroU64::new(11).unwrap();
        let mut registrar = Registrar::new(Limits::default(), &[a, b]).unwrap();
        let ra = register(&mut registrar, a, ua, f, 1, 1);
        let rb = register(&mut registrar, b, ub, g, 1, 1);
        let mut store = Store::new(1).unwrap();
        let first = store
            .confirm(1, claim("one", a, "same", ua, f), ra, &mut registrar)
            .unwrap();
        assert!(matches!(
            store.confirm(1, claim("two", b, "same", ub, g), rb, &mut registrar),
            Err(Error::Full)
        ));
        assert!(
            store
                .remove(1, claim("one", a, "same", ua, g), ra)
                .unwrap()
                .is_none()
        );
        assert!(store.recheck(1, &first, &mut registrar, |_| true).is_ok());
        let removed = store
            .remove(1, claim("one", a, "same", ua, f), ra)
            .unwrap()
            .unwrap();
        assert!(!removed.active);
        assert!(matches!(
            store.recheck(1, &first, &mut registrar, |_| true),
            Err(Error::Stale)
        ));
    }
}
