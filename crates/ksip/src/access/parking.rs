//! Coordinator for a single native PBX INVITE waiting on a committed device.
//! The caller serializes this, the engine, registrar and device store together.
//! Returned actions are intents; perform network and push I/O only after commit.
use super::device::{DeviceEvent, Store};
use ksip_registrar::Registrar;
use ksip_sip::StartLine;
use ksip_transaction::{
    Action, Engine, TransactionId,
    deferred::{Error, Identity, Limits},
    flow::{Endpoint, ReliableTransport},
    parking::{Correlation, Parking},
};
use std::{collections::BTreeMap, num::NonZeroU64};

struct Wait {
    identity: Identity,
    correlation: Correlation,
    revision: u64,
}

pub enum ParkResult {
    /// The wait is committed; only now may the caller dispatch ringing and push.
    Parked {
        revision: u64,
        deadline: u64,
        actions: Vec<Action>,
    },
    /// Staging failed; send the committed native failure response, if any.
    Rejected(Vec<Action>),
}

pub struct Owner<G> {
    waits: Parking<G>,
    records: BTreeMap<u64, Wait>,
}
impl<G> Owner<G> {
    pub fn new(limits: Limits) -> Result<Self, Error> {
        Ok(Self {
            waits: Parking::new(limits)?,
            records: BTreeMap::new(),
        })
    }

    /// The identity and opaque device/push references must already be authorized
    /// by the host. Exact AoR matching prevents alias or tenant collapse.
    #[allow(clippy::too_many_arguments)]
    pub fn park(
        &mut self,
        engine: &mut Engine,
        id: TransactionId,
        revision: u64,
        identity: Identity,
        correlation: Correlation,
        registration_revision: u64,
        now_ms: u64,
        pin: G,
    ) -> ParkResult {
        let Some(staged) = engine.park_invite(id, revision, now_ms) else {
            return ParkResult::Rejected(vec![]);
        };
        let exact_target = matches!(staged.original.start_line(), StartLine::Request { uri, .. } if uri == &identity.aor);
        if !exact_target
            || self
                .waits
                .park(
                    id.0,
                    identity.clone(),
                    correlation,
                    staged.revision,
                    registration_revision,
                    now_ms,
                    staged.deadline,
                    staged.original,
                    pin,
                )
                .is_err()
        {
            return ParkResult::Rejected(engine.abort_parked_invite(id, staged.revision, now_ms));
        }
        self.records.insert(
            id.0,
            Wait {
                identity,
                correlation,
                revision: staged.revision,
            },
        );
        ParkResult::Parked {
            revision: staged.revision,
            deadline: staged.deadline,
            actions: staged.actions,
        }
    }

    /// Claim one parked INVITE only after matching the authenticated wake
    /// correlation and rechecking the current committed device and flow. No
    /// asynchronous work or I/O may run within this serialization boundary.
    #[allow(clippy::too_many_arguments)]
    pub fn registered(
        &mut self,
        engine: &mut Engine,
        id: TransactionId,
        event: &DeviceEvent,
        push_reference: u64,
        endpoint: Endpoint,
        now_ms: u64,
        devices: &mut Store,
        registrar: &mut Registrar,
        flow_live: impl FnOnce(NonZeroU64) -> bool,
    ) -> Result<Vec<Action>, Error> {
        let wait = self.records.get(&id.0).ok_or(Error::Missing)?;
        if wait.identity.tenant != event.tenant
            || wait.identity.aor != event.aor
            || wait.correlation.device != event.device.get().get()
            || wait.correlation.push != push_reference
            || push_reference == 0
        {
            return Err(Error::InvalidIdentity);
        }
        if !engine.parked_invite_pending(id, wait.revision, now_ms) {
            self.close(id);
            return Err(Error::Expired);
        }
        let identity = wait.identity.clone();
        let result = self.waits.claim(
            id.0,
            &identity,
            event.device.get().get(),
            event.registration_revision,
            now_ms,
            |_, revision| {
                // A second device may have advanced the AoR after preflight.
                // The event revision, binding, expiry and flow must still
                // match this precise device, independent of other contacts.
                let proof = devices
                    .recheck_invite(now_ms / 1000, event, registrar, flow_live, true)
                    .ok()?;
                let Endpoint::Reliable {
                    transport: ReliableTransport::Ws | ReliableTransport::Wss,
                    id: flow,
                    ..
                } = endpoint
                else {
                    return None;
                };
                if flow.get() != proof.flow.get() {
                    return None;
                }
                let actions =
                    engine.claim_parked_invite(id, revision, endpoint, &proof.contact, now_ms);
                (!actions.is_empty()).then_some(actions)
            },
        );
        if result.is_ok() {
            self.records.remove(&id.0);
        }
        result
    }

    /// Run immediately after a correlated CANCEL or other native terminal event.
    pub fn reconcile(&mut self, engine: &Engine, id: TransactionId, now_ms: u64) {
        if self
            .records
            .get(&id.0)
            .is_some_and(|w| !engine.parked_invite_pending(id, w.revision, now_ms))
        {
            self.close(id);
        }
    }

    pub fn decline(
        &mut self,
        engine: &mut Engine,
        id: TransactionId,
        identity: &Identity,
        correlation: Correlation,
        now_ms: u64,
    ) -> Result<Vec<Action>, Error> {
        let result = self
            .waits
            .decline(id.0, identity, correlation, now_ms, |_, revision| {
                let actions = engine.decline_parked_invite(id, revision, now_ms);
                (!actions.is_empty()).then_some(actions)
            });
        if result.is_ok() {
            self.records.remove(&id.0);
        }
        result
    }
    pub fn close(&mut self, id: TransactionId) {
        self.waits.close(id.0);
        self.records.remove(&id.0);
    }
    /// Advance the engine first, then expire parked records at the same instant.
    pub fn expire(&mut self, engine: &Engine, now_ms: u64) {
        let ids: Vec<_> = self
            .records
            .iter()
            .filter_map(|(id, wait)| {
                (!engine.parked_invite_pending(TransactionId(*id), wait.revision, now_ms))
                    .then_some(*id)
            })
            .collect();
        for id in ids {
            self.close(TransactionId(id));
        }
        self.waits.expire(now_ms);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::access::device::Claim;
    use ksip_registrar::{Changes, ContactMetadata, ContactUpdate, Registration};
    use ksip_sip::{Message, ParseLimits};
    use ksip_transaction::{Config, flow::FlowId};
    use std::{collections::BTreeMap, net::SocketAddr};
    const AOR: &str = "sip:100@sip.lab.invalid";
    const CONTACT: &str = "sip:100@client.invalid;transport=ws";
    fn addr(value: &str) -> SocketAddr {
        value.parse().unwrap()
    }
    fn invite() -> Message {
        Message::parse_datagram(b"INVITE sip:100@sip.lab.invalid SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:5061;branch=z9hG4bK-client\r\nFrom: <sip:a@client.invalid>;tag=caller\r\nTo: <sip:100@sip.lab.invalid>\r\nCall-ID: park-test\r\nCSeq: 1 INVITE\r\nMax-Forwards: 70\r\nContact: <sip:a@client.invalid>\r\nContent-Length: 0\r\n\r\n", &ParseLimits::default()).unwrap()
    }
    fn engine() -> Engine {
        Engine::new(Config {
            advertised: addr("127.0.0.1:5060"),
            trusted_ingress: addr("127.0.0.1:5061"),
            upstream: addr("127.0.0.1:5070"),
            alternate: None,
            domain: "sip.lab.invalid".into(),
            target_domain: "asterisk-a.invalid".into(),
            max_transactions: 8,
        })
    }
    fn endpoint(flow: u64) -> Endpoint {
        Endpoint::Reliable {
            peer: addr("127.0.0.1:50000"),
            transport: ReliableTransport::Ws,
            id: FlowId::new(flow).unwrap(),
        }
    }
    fn register(
        registrar: &mut Registrar,
        devices: &mut Store,
        sequence: u32,
        flow: u64,
        now: u64,
    ) -> DeviceEvent {
        let flow = NonZeroU64::new(flow).unwrap();
        let registration = Registration {
            aor: AOR.into(),
            call_id: "reg".into(),
            cseq: sequence,
            updates: Changes::Contacts(vec![ContactUpdate {
                uri: CONTACT.into(),
                expires: 60,
                q: 1000,
                flow: Some(flow.to_string()),
            }]),
        };
        let metadata = BTreeMap::from([(
            CONTACT.into(),
            ContactMetadata {
                flow_id: Some(flow),
                ..Default::default()
            },
        )]);
        let (_, event) = registrar
            .register_with_metadata(now, AOR, registration, metadata, |_| Ok::<_, ()>(()))
            .unwrap();
        devices
            .confirm(
                now,
                Claim {
                    tenant: "tenant-a",
                    aor: AOR,
                    device_key: "device-1",
                    contact: CONTACT,
                    flow,
                },
                event.unwrap().revision,
                registrar,
            )
            .unwrap()
    }
    fn begin(engine: &mut Engine, owner: &mut Owner<()>, event: &DeviceEvent) -> TransactionId {
        let out = engine.receive(invite(), addr("127.0.0.1:5061"), 1_000);
        let (id, revision) = out
            .actions
            .iter()
            .find_map(|a| {
                if let Action::Route { id, revision, .. } = a {
                    Some((*id, *revision))
                } else {
                    None
                }
            })
            .unwrap();
        let result = owner.park(
            engine,
            id,
            revision,
            Identity {
                tenant: "tenant-a".into(),
                aor: AOR.into(),
            },
            Correlation {
                device: event.device.get().get(),
                push: 42,
            },
            event.registration_revision,
            1_001,
            (),
        );
        let ParkResult::Parked { actions, .. } = result else {
            panic!("parking failed")
        };
        assert_eq!(actions.len(), 1);
        id
    }
    #[test]
    fn confirmed_registration_rechecks_binding_and_commits_one_ws_branch() {
        let mut registrar = Registrar::new(ksip_registrar::Limits::default(), &[AOR]).unwrap();
        let mut devices = Store::new(8).unwrap();
        let old = register(&mut registrar, &mut devices, 1, 7, 1);
        let mut engine = engine();
        let mut owner = Owner::new(Limits {
            max_waits: 8,
            max_per_tenant: 4,
            max_per_aor: 2,
            max_attempts_per_wait: 1,
            max_ttl: 30_000,
        })
        .unwrap();
        let id = begin(&mut engine, &mut owner, &old);
        let mut wrong_tenant = old.clone();
        wrong_tenant.tenant = "tenant-b".into();
        assert_eq!(
            owner
                .registered(
                    &mut engine,
                    id,
                    &wrong_tenant,
                    42,
                    endpoint(7),
                    1_002,
                    &mut devices,
                    &mut registrar,
                    |_| true
                )
                .err(),
            Some(Error::InvalidIdentity)
        );
        assert_eq!(
            owner
                .registered(
                    &mut engine,
                    id,
                    &old,
                    42,
                    endpoint(7),
                    1_002,
                    &mut devices,
                    &mut registrar,
                    |_| false
                )
                .err(),
            Some(Error::Rejected)
        );
        let updated = register(&mut registrar, &mut devices, 2, 7, 2);
        assert_eq!(
            owner
                .registered(
                    &mut engine,
                    id,
                    &old,
                    42,
                    endpoint(7),
                    2_000,
                    &mut devices,
                    &mut registrar,
                    |_| true
                )
                .err(),
            Some(Error::Rejected)
        );
        assert_eq!(
            owner
                .registered(
                    &mut engine,
                    id,
                    &updated,
                    43,
                    endpoint(7),
                    2_000,
                    &mut devices,
                    &mut registrar,
                    |_| true
                )
                .err(),
            Some(Error::InvalidIdentity)
        );
        assert_eq!(
            owner
                .registered(
                    &mut engine,
                    id,
                    &updated,
                    42,
                    endpoint(8),
                    2_000,
                    &mut devices,
                    &mut registrar,
                    |_| true
                )
                .err(),
            Some(Error::Rejected)
        );
        let actions = owner
            .registered(
                &mut engine,
                id,
                &updated,
                42,
                endpoint(7),
                2_000,
                &mut devices,
                &mut registrar,
                |_| true,
            )
            .unwrap();
        assert_eq!(actions.len(), 1);
        let Action::Send { peer, bytes } = &actions[0] else {
            panic!("send")
        };
        assert_eq!(*peer, addr("127.0.0.1:50000"));
        let forwarded = Message::parse_datagram(bytes, &ParseLimits::default()).unwrap();
        assert!(
            matches!(forwarded.start_line(), StartLine::Request { method, uri } if method == "INVITE" && uri == CONTACT)
        );
        assert_eq!(
            owner
                .registered(
                    &mut engine,
                    id,
                    &updated,
                    42,
                    endpoint(7),
                    2_001,
                    &mut devices,
                    &mut registrar,
                    |_| true
                )
                .err(),
            Some(Error::Missing)
        );
    }
    #[test]
    fn native_cancel_wins_against_late_registration() {
        let mut registrar = Registrar::new(ksip_registrar::Limits::default(), &[AOR]).unwrap();
        let mut devices = Store::new(8).unwrap();
        let event = register(&mut registrar, &mut devices, 1, 7, 1);
        let mut engine = engine();
        let mut owner = Owner::new(Limits {
            max_waits: 8,
            max_per_tenant: 4,
            max_per_aor: 2,
            max_attempts_per_wait: 1,
            max_ttl: 30_000,
        })
        .unwrap();
        let id = begin(&mut engine, &mut owner, &event);
        assert_eq!(
            engine
                .receive(
                    invite().derive_cancel().unwrap(),
                    addr("127.0.0.1:5061"),
                    1_002
                )
                .actions
                .len(),
            2
        );
        owner.reconcile(&engine, id, 1_002);
        assert_eq!(
            owner
                .registered(
                    &mut engine,
                    id,
                    &event,
                    42,
                    endpoint(7),
                    1_003,
                    &mut devices,
                    &mut registrar,
                    |_| true
                )
                .err(),
            Some(Error::Missing)
        );
    }
}
