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
/// Maximum offline identity retention after disconnect, in caller seconds.
const IDENTITY_RETENTION: u64 = 24 * 60 * 60;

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
/// Browser identity is scoped to a native-owned flow and has no client key.
pub struct BrowserClaim<'a> {
    pub tenant: &'a str,
    pub aor: &'a str,
    pub contact: &'a str,
    pub flow: NonZeroU64,
}
pub struct DeviceProof {
    pub event: DeviceEvent,
    pub flow: NonZeroU64,
    /// Current registrar-validated contact; do not log or persist as a credential.
    pub contact: String,
}
#[derive(Clone)]
struct Entry {
    tenant: String,
    aor: String,
    device_key: DeviceKey,
    contact: String,
    flow: Option<NonZeroU64>,
    expires_at: u64,
    identity_expires_at: u64,
    revision: u64,
    confirmed_revision: u64,
    registration_revision: u64,
}
#[derive(Clone, PartialEq, Eq)]
enum DeviceKey {
    Mobile(String),
    Browser(NonZeroU64),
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
    /// its owner boundary. The caller must authenticate and authorize the exact
    /// tenant, AoR and stable device key. With a candidate clone, publish both
    /// clones together.
    pub fn confirm(
        &mut self,
        now: u64,
        claim: Claim<'_>,
        registration_revision: u64,
        registrar: &mut Registrar,
    ) -> Result<DeviceEvent, Error> {
        let key = DeviceKey::Mobile(claim.device_key.to_owned());
        self.confirm_key(now, claim, key, registration_revision, registrar)
    }
    /// Check an existing scoped mobile identity before sending an upstream
    /// refresh. An identity active on a different flow cannot be taken over.
    pub fn known_mobile(
        &self,
        now: u64,
        tenant: &str,
        aor: &str,
        device_key: &str,
        flow: NonZeroU64,
    ) -> bool {
        now >= self.last_now
            && valid(tenant, 128)
            && valid(aor, 512)
            && valid(device_key, 256)
            && self.entries.values().any(|entry| {
                entry.identity_expires_at > now
                    && entry.tenant == tenant
                    && entry.aor == aor
                    && matches!(&entry.device_key, DeviceKey::Mobile(key) if key == device_key)
                    && entry.flow.is_none_or(|existing| existing == flow)
            })
    }
    /// Tokenless refresh may revive an existing mobile identity, never create one.
    pub fn confirm_existing_mobile(
        &mut self,
        now: u64,
        claim: Claim<'_>,
        registration_revision: u64,
        registrar: &mut Registrar,
    ) -> Result<DeviceEvent, Error> {
        if !self.known_mobile(now, claim.tenant, claim.aor, claim.device_key, claim.flow) {
            return Err(Error::Stale);
        }
        self.confirm(now, claim, registration_revision, registrar)
    }
    /// Check the exact mobile key and revision. The caller must also perform
    /// `recheck` against registrar state and the live native flow.
    pub fn matches_mobile_event(&self, event: &DeviceEvent, device_key: &str) -> bool {
        event.active
            && self.entries.get(&event.device).is_some_and(|entry| {
                entry.tenant == event.tenant
                    && entry.aor == event.aor
                    && entry.revision == event.revision
                    && entry.registration_revision == event.registration_revision
                    && matches!(&entry.device_key, DeviceKey::Mobile(key) if key == device_key)
            })
    }
    /// Confirm a browser binding under an opaque, host-assigned flow ID.
    pub fn confirm_browser(
        &mut self,
        now: u64,
        claim: BrowserClaim<'_>,
        registration_revision: u64,
        registrar: &mut Registrar,
    ) -> Result<DeviceEvent, Error> {
        let key = DeviceKey::Browser(claim.flow);
        self.confirm_key(
            now,
            Claim {
                tenant: claim.tenant,
                aor: claim.aor,
                device_key: "native-browser",
                contact: claim.contact,
                flow: claim.flow,
            },
            key,
            registration_revision,
            registrar,
        )
    }
    fn confirm_key(
        &mut self,
        now: u64,
        claim: Claim<'_>,
        key: DeviceKey,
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
        let identity_expires_at = match &key {
            DeviceKey::Mobile(_) => now
                .checked_add(IDENTITY_RETENTION)
                .ok_or(Error::Unavailable)?
                .max(expiry),
            DeviceKey::Browser(_) => expiry,
        };
        self.entries
            .retain(|_, entry| entry.identity_expires_at > now);
        let existing = self
            .entries
            .iter()
            .find(|(_, e)| e.tenant == tenant && e.aor == aor && e.device_key == key)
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
                device_key: key,
                contact: contact.to_owned(),
                flow: Some(flow),
                expires_at: expiry,
                identity_expires_at,
                revision,
                confirmed_revision: revision,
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
        let key = DeviceKey::Mobile(claim.device_key.to_owned());
        self.remove_key(now, claim, key, registration_revision)
    }
    /// Remove the browser binding belonging to the exact native flow.
    pub fn remove_browser(
        &mut self,
        now: u64,
        claim: BrowserClaim<'_>,
        registration_revision: u64,
    ) -> Result<Option<DeviceEvent>, Error> {
        let key = DeviceKey::Browser(claim.flow);
        self.remove_key(
            now,
            Claim {
                tenant: claim.tenant,
                aor: claim.aor,
                device_key: "native-browser",
                contact: claim.contact,
                flow: claim.flow,
            },
            key,
            registration_revision,
        )
    }
    fn remove_key(
        &mut self,
        now: u64,
        claim: Claim<'_>,
        key: DeviceKey,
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
                    && e.device_key == key
                    && e.contact == contact
                    && e.flow == Some(flow)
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
    /// Revoke an identity even while disconnected. The caller must authorize the
    /// exact tenant, AoR and device key before invoking this host-only operation.
    pub fn revoke(
        &mut self,
        now: u64,
        tenant: &str,
        aor: &str,
        device_key: &str,
    ) -> Result<Option<DeviceEvent>, Error> {
        if now < self.last_now || !valid(tenant, 128) || !valid(aor, 512) || !valid(device_key, 256)
        {
            return Err(Error::Invalid);
        }
        let found = self
            .entries
            .iter()
            .find(|(_, entry)| {
                entry.identity_expires_at > now
                    && entry.tenant == tenant
                    && entry.aor == aor
                    && matches!(&entry.device_key, DeviceKey::Mobile(key) if key == device_key)
            })
            .map(|(id, entry)| (*id, entry.registration_revision));
        let Some((device, registration_revision)) = found else {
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
    /// Deactivate a disconnected flow but retain its bounded stable identities.
    /// The caller stages this with registrar invalidation and publishes events later.
    pub fn invalidate_flow(
        &mut self,
        now: u64,
        flow: NonZeroU64,
        registrar: &mut Registrar,
    ) -> Result<Vec<DeviceEvent>, Error> {
        if now < self.last_now {
            return Err(Error::Invalid);
        }
        let offline_expiry = now
            .checked_add(IDENTITY_RETENTION)
            .ok_or(Error::Unavailable)?;
        let affected: Vec<_> = self
            .entries
            .iter()
            .filter(|(_, e)| e.flow == Some(flow) && e.identity_expires_at > now)
            .map(|(id, e)| (*id, e.clone()))
            .collect();
        self.revision
            .checked_add(affected.len() as u64)
            .ok_or(Error::Unavailable)?;
        let mut revisions = Vec::with_capacity(affected.len());
        for (_, entry) in &affected {
            revisions.push(
                registrar
                    .snapshot(now, &entry.aor, None)
                    .map_err(|_| Error::Stale)?
                    .revision,
            );
        }
        self.entries
            .retain(|_, entry| entry.identity_expires_at > now);
        let mut events = Vec::with_capacity(affected.len());
        for ((device, entry), registration_revision) in affected.into_iter().zip(revisions) {
            self.revision += 1;
            if matches!(entry.device_key, DeviceKey::Browser(_)) {
                self.entries.remove(&device).ok_or(Error::Stale)?;
            } else {
                let retained = self.entries.get_mut(&device).ok_or(Error::Stale)?;
                retained.flow = None;
                retained.identity_expires_at = offline_expiry;
                retained.revision = self.revision;
                retained.registration_revision = registration_revision;
            }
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
    /// Return the current inactive event for the most recently confirmed eligible
    /// mobile identity in scope. The caller must separately verify registrar
    /// state and pin the selected event under its serialization boundary.
    pub fn latest_inactive(&self, now: u64, tenant: &str, aor: &str) -> Option<DeviceEvent> {
        if now < self.last_now || !valid(tenant, 128) || !valid(aor, 512) {
            return None;
        }
        self.entries
            .iter()
            .filter(|(_, entry)| {
                entry.tenant == tenant
                    && entry.aor == aor
                    && entry.flow.is_none()
                    && entry.identity_expires_at > now
                    && matches!(&entry.device_key, DeviceKey::Mobile(key) if valid(key, 256))
            })
            .max_by_key(|(_, entry)| entry.confirmed_revision)
            .map(|(device, entry)| DeviceEvent {
                tenant: entry.tenant.clone(),
                aor: entry.aor.clone(),
                device: *device,
                revision: entry.revision,
                registration_revision: entry.registration_revision,
                active: false,
            })
    }
    /// Verify an exact retained offline mobile event. This checks the stored
    /// registration revision only; callers must separately recheck any registrar
    /// state needed for their operation under the same owner boundary.
    pub fn recheck_inactive(&self, now: u64, event: &DeviceEvent) -> bool {
        now >= self.last_now
            && !event.active
            && self.entries.get(&event.device).is_some_and(|entry| {
                entry.flow.is_none()
                    && entry.identity_expires_at > now
                    && entry.tenant == event.tenant
                    && entry.aor == event.aor
                    && entry.revision == event.revision
                    && entry.registration_revision == event.registration_revision
                    && matches!(&entry.device_key, DeviceKey::Mobile(key) if valid(key, 256))
            })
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
        self.recheck_inner(now, event, registrar, flow_live, true, None)
    }
    /// Recheck a route against the current exact binding. An unrelated Contact
    /// may advance the AoR revision without invalidating this device or flow.
    pub fn recheck_route(
        &mut self,
        now: u64,
        event: &DeviceEvent,
        registrar: &mut Registrar,
        flow_live: impl FnOnce(NonZeroU64) -> bool,
    ) -> Result<DeviceProof, Error> {
        self.recheck_inner(now, event, registrar, flow_live, false, None)
    }
    /// A usable registration is not necessarily an INVITE destination.
    /// A wake can require an exact AoR revision, while direct routing permits
    /// unrelated siblings to refresh without invalidating this Contact.
    pub fn recheck_invite(
        &mut self,
        now: u64,
        event: &DeviceEvent,
        registrar: &mut Registrar,
        flow_live: impl FnOnce(NonZeroU64) -> bool,
        allow_siblings: bool,
    ) -> Result<DeviceProof, Error> {
        self.recheck_inner(
            now,
            event,
            registrar,
            flow_live,
            !allow_siblings,
            Some("INVITE"),
        )
    }
    fn recheck_inner(
        &mut self,
        now: u64,
        event: &DeviceEvent,
        registrar: &mut Registrar,
        flow_live: impl FnOnce(NonZeroU64) -> bool,
        exact_aor_revision: bool,
        method: Option<&str>,
    ) -> Result<DeviceProof, Error> {
        if now < self.last_now || !event.active {
            return Err(Error::Stale);
        }
        let entry = self.entries.get(&event.device).ok_or(Error::Stale)?;
        let flow = entry.flow.ok_or(Error::Stale)?;
        if entry.tenant != event.tenant
            || entry.aor != event.aor
            || entry.revision != event.revision
            || entry.registration_revision != event.registration_revision
            || entry.expires_at <= now
            || entry.identity_expires_at <= now
            || !flow_live(flow)
        {
            return Err(Error::Stale);
        }
        let snapshot = if exact_aor_revision {
            registrar.recheck(now, &entry.aor, entry.registration_revision, method)
        } else {
            registrar.snapshot(now, &entry.aor, method)
        }
        .map_err(|_| Error::Stale)?;
        if !snapshot.bindings.iter().any(|b| {
            b.binding.uri == entry.contact
                && b.metadata.flow_id == Some(flow)
                && b.binding.expires_at == entry.expires_at
        }) {
            return Err(Error::Stale);
        }
        self.last_now = now;
        Ok(DeviceProof {
            event: event.clone(),
            flow,
            contact: entry.contact.clone(),
        })
    }
    pub fn expire(&mut self, now: u64) -> Result<(), Error> {
        if now < self.last_now {
            return Err(Error::Invalid);
        }
        self.entries.retain(|_, e| e.identity_expires_at > now);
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
    fn latest_inactive_uses_confirmation_order_and_current_scoped_proof() {
        let aor = "sip:a@lab.invalid";
        let first_contact = "sip:a@one.invalid";
        let second_contact = "sip:a@two.invalid";
        let first_flow = NonZeroU64::new(401).unwrap();
        let second_flow = NonZeroU64::new(402).unwrap();
        let refreshed_flow = NonZeroU64::new(403).unwrap();
        let mut registrar = Registrar::new(Limits::default(), &[aor]).unwrap();
        let mut store = Store::new(4).unwrap();
        let rev = register(&mut registrar, aor, first_contact, first_flow, 1, 1);
        let first = store
            .confirm(
                1,
                claim("t", aor, "one", first_contact, first_flow),
                rev,
                &mut registrar,
            )
            .unwrap();
        let rev = register(&mut registrar, aor, second_contact, second_flow, 2, 2);
        let second = store
            .confirm(
                2,
                claim("t", aor, "two", second_contact, second_flow),
                rev,
                &mut registrar,
            )
            .unwrap();
        assert!(store.latest_inactive(2, "t", aor).is_none());
        registrar.invalidate_flow(3, second_flow).unwrap();
        let second_offline = store
            .invalidate_flow(3, second_flow, &mut registrar)
            .unwrap()
            .remove(0);
        registrar.invalidate_flow(4, first_flow).unwrap();
        let first_offline = store
            .invalidate_flow(4, first_flow, &mut registrar)
            .unwrap()
            .remove(0);
        let selected = store.latest_inactive(4, "t", aor).unwrap();
        assert!(selected == second_offline && selected.device == second.device);
        assert!(store.recheck_inactive(4, &selected));
        assert!(store.latest_inactive(3, "t", aor).is_none());
        assert!(store.latest_inactive(4, "other", aor).is_none());
        assert!(store.latest_inactive(4, "t", "sip:b@lab.invalid").is_none());
        assert!(store.latest_inactive(4, "", aor).is_none());

        let rev = register(&mut registrar, aor, first_contact, refreshed_flow, 3, 5);
        let refreshed = store
            .confirm_existing_mobile(
                5,
                claim("t", aor, "one", first_contact, refreshed_flow),
                rev,
                &mut registrar,
            )
            .unwrap();
        assert!(refreshed.device == first.device);
        assert!(!store.recheck_inactive(5, &first_offline));
        registrar.invalidate_flow(6, refreshed_flow).unwrap();
        let refreshed_offline = store
            .invalidate_flow(6, refreshed_flow, &mut registrar)
            .unwrap()
            .remove(0);
        let selected = store.latest_inactive(6, "t", aor).unwrap();
        assert!(selected == refreshed_offline && store.recheck_inactive(6, &selected));
        store.revoke(7, "t", aor, "one").unwrap();
        assert!(!store.recheck_inactive(7, &selected));
        assert!(store.latest_inactive(7, "t", aor).unwrap() == second_offline);
        assert!(
            store
                .latest_inactive(3 + IDENTITY_RETENTION, "t", aor)
                .is_none()
        );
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
    fn route_recheck_preserves_other_live_contacts_and_rejects_replaced_device() {
        let aor = "sip:a@lab.invalid";
        let first_contact = "sip:a@one.invalid;transport=ws";
        let second_contact = "sip:a@two.invalid;transport=ws";
        let first_flow = NonZeroU64::new(201).unwrap();
        let second_flow = NonZeroU64::new(202).unwrap();
        let replacement_flow = NonZeroU64::new(203).unwrap();
        let mut registrar = Registrar::new(Limits::default(), &[aor]).unwrap();
        let mut store = Store::new(4).unwrap();
        let first_revision = register(&mut registrar, aor, first_contact, first_flow, 1, 1);
        let first = store
            .confirm(
                1,
                claim("tenant", aor, "device-one", first_contact, first_flow),
                first_revision,
                &mut registrar,
            )
            .unwrap();
        let second_revision = register(&mut registrar, aor, second_contact, second_flow, 2, 2);
        let second = store
            .confirm(
                2,
                claim("tenant", aor, "device-two", second_contact, second_flow),
                second_revision,
                &mut registrar,
            )
            .unwrap();
        assert!(store.recheck(2, &first, &mut registrar, |_| true).is_err());
        assert_eq!(
            store
                .recheck_route(2, &first, &mut registrar, |id| id == first_flow)
                .unwrap()
                .flow,
            first_flow
        );
        assert_eq!(
            store
                .recheck_route(2, &second, &mut registrar, |id| id == second_flow)
                .unwrap()
                .flow,
            second_flow
        );
        let replacement_revision =
            register(&mut registrar, aor, first_contact, replacement_flow, 3, 3);
        let replacement = store
            .confirm(
                3,
                claim("tenant", aor, "device-one", first_contact, replacement_flow),
                replacement_revision,
                &mut registrar,
            )
            .unwrap();
        assert!(
            store
                .recheck_route(3, &first, &mut registrar, |_| true)
                .is_err()
        );
        assert_eq!(
            store
                .recheck_route(3, &replacement, &mut registrar, |id| id == replacement_flow)
                .unwrap()
                .flow,
            replacement_flow
        );
        assert_eq!(
            store
                .recheck_route(3, &second, &mut registrar, |id| id == second_flow)
                .unwrap()
                .flow,
            second_flow
        );
        assert!(
            store
                .recheck_route(3, &replacement, &mut registrar, |_| false)
                .is_err()
        );
        let mut forged = replacement.clone();
        forged.registration_revision = second.registration_revision;
        assert!(
            store
                .recheck_route(3, &forged, &mut registrar, |_| true)
                .is_err()
        );
        assert!(
            store
                .recheck_route(13, &replacement, &mut registrar, |_| true)
                .is_err()
        );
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
    #[test]
    fn disconnected_identity_reconnects_only_with_fresh_scoped_registration() {
        let a = "sip:a@lab.invalid";
        let b = "sip:b@lab.invalid";
        let contact = "sip:a@device.invalid";
        let old_flow = NonZeroU64::new(111).unwrap();
        let new_flow = NonZeroU64::new(112).unwrap();
        let mut registrar = Registrar::new(Limits::default(), &[a, b]).unwrap();
        let rev = register(&mut registrar, a, contact, old_flow, 1, 1);
        let mut store = Store::new(4).unwrap();
        let original = store
            .confirm(
                1,
                claim("t", a, "key", contact, old_flow),
                rev,
                &mut registrar,
            )
            .unwrap();
        assert!(store.known_mobile(1, "t", a, "key", old_flow));
        assert!(!store.known_mobile(1, "other", a, "key", old_flow));
        assert!(!store.known_mobile(1, "t", b, "key", old_flow));
        assert!(!store.known_mobile(1, "t", a, "key", new_flow));
        assert!(store.matches_mobile_event(&original, "key"));
        assert!(!store.matches_mobile_event(&original, "wrong"));
        assert!(!store.recheck_inactive(1, &original));
        registrar.invalidate_flow(2, old_flow).unwrap();
        let closed = store.invalidate_flow(2, old_flow, &mut registrar).unwrap();
        assert!(store.known_mobile(2, "t", a, "key", new_flow));
        assert!(!store.known_mobile(2 + IDENTITY_RETENTION, "t", a, "key", new_flow));
        assert!(!store.matches_mobile_event(&original, "key"));
        assert_eq!(closed.len(), 1);
        assert!(store.recheck_inactive(2, &closed[0]));
        assert!(!store.recheck_inactive(1, &closed[0]));
        assert!(!store.recheck_inactive(2 + IDENTITY_RETENTION, &closed[0]));
        let mut forged = closed[0].clone();
        forged.tenant = "other".into();
        assert!(!store.recheck_inactive(2, &forged));
        forged = closed[0].clone();
        forged.aor = b.into();
        assert!(!store.recheck_inactive(2, &forged));
        forged = closed[0].clone();
        forged.revision += 1;
        assert!(!store.recheck_inactive(2, &forged));
        forged = closed[0].clone();
        forged.registration_revision += 1;
        assert!(!store.recheck_inactive(2, &forged));
        forged = closed[0].clone();
        forged.active = true;
        assert!(!store.recheck_inactive(2, &forged));
        assert!(!closed[0].active);
        assert!(closed[0].device == original.device);
        assert!(closed[0].revision > original.revision);
        assert!(matches!(
            store.recheck(2, &original, &mut registrar, |_| true),
            Err(Error::Stale)
        ));
        assert!(matches!(
            store.recheck(2, &closed[0], &mut registrar, |_| true),
            Err(Error::Stale)
        ));
        assert!(
            store
                .invalidate_flow(2, old_flow, &mut registrar)
                .unwrap()
                .is_empty()
        );
        let new_rev = register(&mut registrar, a, contact, new_flow, 2, 3);
        let revived = store
            .confirm(
                3,
                claim("t", a, "key", contact, new_flow),
                new_rev,
                &mut registrar,
            )
            .unwrap();
        assert!(!store.recheck_inactive(3, &closed[0]));
        assert!(revived.device == original.device);
        let proof = store
            .recheck(3, &revived, &mut registrar, |flow| flow == new_flow)
            .unwrap();
        assert_eq!(proof.contact, contact);
        assert_eq!(proof.flow, new_flow);
        assert!(matches!(
            store.recheck(3, &original, &mut registrar, |_| true),
            Err(Error::Stale)
        ));
        let other_tenant = store
            .confirm(
                3,
                claim("other", a, "key", contact, new_flow),
                new_rev,
                &mut registrar,
            )
            .unwrap();
        let other_key = store
            .confirm(
                3,
                claim("t", a, "different", contact, new_flow),
                new_rev,
                &mut registrar,
            )
            .unwrap();
        assert!(other_tenant.device != original.device);
        assert!(other_key.device != original.device);
        let b_rev = register(&mut registrar, b, contact, new_flow, 1, 3);
        let other_aor = store
            .confirm(
                3,
                claim("t", b, "key", contact, new_flow),
                b_rev,
                &mut registrar,
            )
            .unwrap();
        assert!(other_aor.device != original.device);
    }
    #[test]
    fn inactive_identity_is_quota_bounded_expiring_and_revocable() {
        let a = "sip:a@lab.invalid";
        let contact = "sip:a@device.invalid";
        let flow = NonZeroU64::new(221).unwrap();
        let mut registrar = Registrar::new(Limits::default(), &[a]).unwrap();
        let rev = register(&mut registrar, a, contact, flow, 1, 1);
        let mut store = Store::new(1).unwrap();
        let original = store
            .confirm(1, claim("t", a, "key", contact, flow), rev, &mut registrar)
            .unwrap();
        registrar.invalidate_flow(2, flow).unwrap();
        let offline = store.invalidate_flow(2, flow, &mut registrar).unwrap();
        assert!(store.recheck_inactive(2, &offline[0]));
        assert!(store.revoke(2, "other", a, "key").unwrap().is_none());
        let removed = store.revoke(2, "t", a, "key").unwrap().unwrap();
        assert!(!store.recheck_inactive(2, &offline[0]));
        assert!(removed.device == original.device && !removed.active);
        let next_flow = NonZeroU64::new(222).unwrap();
        let rev = register(&mut registrar, a, contact, next_flow, 2, 3);
        let next = store
            .confirm(
                3,
                claim("t", a, "key", contact, next_flow),
                rev,
                &mut registrar,
            )
            .unwrap();
        assert!(next.device != original.device);
        registrar.invalidate_flow(4, next_flow).unwrap();
        store.invalidate_flow(4, next_flow, &mut registrar).unwrap();
        let new_flow = NonZeroU64::new(223).unwrap();
        let rev = register(&mut registrar, a, contact, new_flow, 3, 4);
        assert!(matches!(
            store.confirm(
                4,
                claim("t", a, "different", contact, new_flow),
                rev,
                &mut registrar
            ),
            Err(Error::Full)
        ));
        store.expire(4 + IDENTITY_RETENTION).unwrap();
        let fresh = register(
            &mut registrar,
            a,
            contact,
            new_flow,
            4,
            4 + IDENTITY_RETENTION,
        );
        let replaced = store
            .confirm(
                4 + IDENTITY_RETENTION,
                claim("t", a, "key", contact, new_flow),
                fresh,
                &mut registrar,
            )
            .unwrap();
        assert!(replaced.device != next.device);
    }
    #[test]
    fn browser_flow_is_ephemeral_and_cannot_alias_a_mobile_key() {
        let aor = "sip:a@lab.invalid";
        let contact = "sip:a@device.invalid";
        let flow = NonZeroU64::new(301).unwrap();
        let next_flow = NonZeroU64::new(302).unwrap();
        let mut registrar = Registrar::new(Limits::default(), &[aor]).unwrap();
        let rev = register(&mut registrar, aor, contact, flow, 1, 1);
        let mut store = Store::new(4).unwrap();
        let browser = store
            .confirm_browser(
                1,
                BrowserClaim {
                    tenant: "t",
                    aor,
                    contact,
                    flow,
                },
                rev,
                &mut registrar,
            )
            .unwrap();
        let mobile = store
            .confirm(
                1,
                claim("t", aor, "native-browser", contact, flow),
                rev,
                &mut registrar,
            )
            .unwrap();
        assert!(browser.device != mobile.device);
        assert!(!store.matches_mobile_event(&browser, "native-browser"));
        assert!(store.matches_mobile_event(&mobile, "native-browser"));
        assert!(
            store
                .recheck(1, &browser, &mut registrar, |f| f == flow)
                .is_ok()
        );
        let refreshed = store
            .confirm_browser(
                1,
                BrowserClaim {
                    tenant: "t",
                    aor,
                    contact,
                    flow,
                },
                rev,
                &mut registrar,
            )
            .unwrap();
        assert!(refreshed.device == browser.device && refreshed.revision > browser.revision);
        assert!(matches!(
            store.recheck(1, &browser, &mut registrar, |_| true),
            Err(Error::Stale)
        ));
        registrar.invalidate_flow(2, flow).unwrap();
        let events = store.invalidate_flow(2, flow, &mut registrar).unwrap();
        assert_eq!(events.len(), 2);
        let browser_offline = events
            .iter()
            .find(|event| event.device == browser.device)
            .unwrap();
        let mobile_offline = events
            .iter()
            .find(|event| event.device == mobile.device)
            .unwrap();
        assert!(!store.recheck_inactive(2, browser_offline));
        assert!(store.recheck_inactive(2, mobile_offline));
        assert!(store.latest_inactive(2, "t", aor).unwrap() == *mobile_offline);
        assert!(!store.entries.contains_key(&browser.device));
        assert!(store.entries.contains_key(&mobile.device));
        assert!(matches!(
            store.recheck(2, &refreshed, &mut registrar, |_| true),
            Err(Error::Stale)
        ));
        let rev2 = register(&mut registrar, aor, contact, next_flow, 2, 3);
        let next = store
            .confirm_browser(
                3,
                BrowserClaim {
                    tenant: "t",
                    aor,
                    contact,
                    flow: next_flow,
                },
                rev2,
                &mut registrar,
            )
            .unwrap();
        assert!(next.device != browser.device && next.device != mobile.device);
        assert!(
            store
                .revoke(3, "t", aor, "native-browser")
                .unwrap()
                .unwrap()
                .device
                == mobile.device
        );
        assert!(store.latest_inactive(3, "t", aor).is_none());
        assert!(
            store
                .recheck(3, &next, &mut registrar, |f| f == next_flow)
                .is_ok()
        );
    }
}
