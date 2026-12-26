//! Bounded host-owned parked-call path. Each entry retains its original native
//! engine through the transaction/dialog lifetime; no INVITE is replayed into
//! another engine. The access server must route correlated packets here first.
use ksip::{
    access::{
        device::{DeviceEvent, Store},
        parking::{Owner, ParkResult},
    },
    push,
};
use ksip_registrar::Registrar;
use ksip_sip::{Message, ParseLimits};
use ksip_transaction::{
    Action, Engine, Outcome, TransactionId,
    deferred::{Identity, Limits},
    flow::{Endpoint, Send},
};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, num::NonZeroU64, sync::Arc};

struct Entry<G> {
    engine: Engine,
    owner: Owner<Arc<G>>,
    transaction: TransactionId,
    revision: u64,
    call_id: String,
    cancel_attempted: bool,
    wake_submitted: bool,
    identity: Identity,
    fingerprint: Option<String>,
    correlation: ksip_transaction::parking::Correlation,
    _pin: Arc<G>,
}
pub struct Path<G> {
    entries: BTreeMap<u64, Entry<G>>,
    fingerprints: BTreeMap<String, u64>,
    capacity: usize,
    next: u64,
}
/// Actions are committed native state, but the caller performs I/O and must
/// recheck exact WS flow liveness before delivering them.
#[must_use]
pub struct Staged {
    pub id: u64,
    pub call_id: String,
    pub deadline_ms: u64,
    pub ringing: Vec<Action>,
}
pub struct StageFailure {
    pub error: Error,
    pub engine: Box<Engine>,
    pub actions: Vec<Action>,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Invalid,
    Capacity,
    Duplicate,
    Missing,
    Rejected,
    Ambiguous,
}

/// Authorized policy data prepared from the trusted PBX INVITE. The callee is
/// always the exact identity AoR; caller/display must be validated by the host.
pub struct WakeDetails {
    pub caller: String,
    pub display: String,
    pub timeout: std::time::Duration,
}
pub enum Begin {
    Existing {
        id: u64,
        outcome: Outcome,
    },
    Started {
        staged: Staged,
        submit: Result<(), push::worker::SubmitError>,
    },
    Rejected(StageFailure),
    Invalid,
}
pub struct Routed {
    pub id: u64,
    pub outcome: Outcome,
    pub cancel: Option<Result<(), push::worker::SubmitError>>,
}
pub struct Claimed {
    pub id: u64,
    pub actions: Vec<Action>,
    pub cancel: Option<Result<(), push::worker::SubmitError>>,
}
pub struct Timed {
    pub id: u64,
    pub actions: Vec<Action>,
    pub cancel: Option<Result<(), push::worker::SubmitError>>,
}
fn fingerprint(call_id: &str) -> String {
    let digest = Sha256::digest(call_id.as_bytes());
    let mut out = String::with_capacity(64);
    use std::fmt::Write;
    for b in digest {
        write!(&mut out, "{b:02x}").expect("string write");
    }
    out
}
fn valid_fingerprint(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
impl<G> Path<G> {
    pub fn new(capacity: usize) -> Result<Self, Error> {
        if capacity == 0 || capacity > 4096 {
            return Err(Error::Invalid);
        }
        Ok(Self {
            entries: BTreeMap::new(),
            fingerprints: BTreeMap::new(),
            capacity,
            next: 1,
        })
    }

    /// Handle one already-authorized PBX INVITE. Native retransmission matching
    /// happens before admission, so duplicates never enqueue another wake.
    #[allow(clippy::too_many_arguments)]
    pub fn begin<A: push::Authenticator + 'static>(
        &mut self,
        config: ksip_transaction::Config,
        peer: std::net::SocketAddr,
        message: Message,
        identity: Identity,
        device: NonZeroU64,
        registration_revision: u64,
        now_ms: u64,
        pin: Arc<G>,
        details: WakeDetails,
        worker: &push::worker::Worker<A>,
    ) -> Begin {
        if !matches!(message.start_line(), ksip_sip::StartLine::Request { method, .. } if method == "INVITE")
        {
            return Begin::Invalid;
        }
        match self.receive(message.clone(), Endpoint::Udp(peer), now_ms) {
            Ok(Some((id, outcome))) => return Begin::Existing { id, outcome },
            Err(_) => return Begin::Invalid,
            Ok(None) => {}
        }
        if peer != config.trusted_ingress {
            return Begin::Invalid;
        }
        let mut engine = Engine::new(config);
        let initial = engine.receive(message, peer, now_ms);
        let Some((transaction, revision)) = initial.actions.iter().find_map(|a| match a {
            Action::Route { id, revision, .. } => Some((*id, *revision)),
            _ => None,
        }) else {
            return Begin::Invalid;
        };
        let tenant = identity.tenant.clone();
        let callee = identity.aor.clone();
        let staged = match self.stage(
            engine,
            transaction,
            revision,
            identity,
            device,
            registration_revision,
            now_ms,
            pin,
        ) {
            Ok(staged) => staged,
            Err(failure) => return Begin::Rejected(failure),
        };
        let effect_id = format!("wake:{}", fingerprint(&staged.call_id));
        let submit = worker.submit_call(
            &tenant,
            &effect_id,
            push::worker::CallEvent::Wake {
                call_id: staged.call_id.clone(),
                callee,
                caller: details.caller,
                display: details.display,
            },
            details.timeout,
        );
        if submit.is_ok() {
            self.entries
                .get_mut(&staged.id)
                .expect("staged entry")
                .wake_submitted = true;
            return Begin::Started { staged, submit };
        }
        let entry = self.entries.get_mut(&staged.id).expect("staged entry");
        entry.owner.close(entry.transaction);
        let actions = entry
            .engine
            .abort_parked_invite(entry.transaction, entry.revision, now_ms);
        if let Some(key) = entry.fingerprint.take() {
            self.fingerprints.remove(&key);
        }
        Begin::Started {
            staged: Staged {
                ringing: actions,
                ..staged
            },
            submit,
        }
    }

    fn cancel_push<A: push::Authenticator + 'static>(
        &mut self,
        id: u64,
        worker: &push::worker::Worker<A>,
        timeout: std::time::Duration,
    ) -> Option<Result<(), push::worker::SubmitError>> {
        let entry = self.entries.get_mut(&id)?;
        if !entry.wake_submitted || entry.cancel_attempted {
            return None;
        }
        entry.cancel_attempted = true;
        let effect_id = format!("cancel:{}", fingerprint(&entry.call_id));
        Some(worker.submit_call(
            &entry.identity.tenant,
            &effect_id,
            push::worker::CallEvent::Cancel {
                call_id: entry.call_id.clone(),
                callee: entry.identity.aor.clone(),
            },
            timeout,
        ))
    }

    /// The server calls this before its ordinary call owner for each packet.
    pub fn receive_and_notify<A: push::Authenticator + 'static>(
        &mut self,
        message: Message,
        endpoint: Endpoint,
        now_ms: u64,
        worker: &push::worker::Worker<A>,
        timeout: std::time::Duration,
    ) -> Result<Option<Routed>, Error> {
        let Some((id, outcome)) = self.receive(message, endpoint, now_ms)? else {
            return Ok(None);
        };
        let terminal = self
            .entries
            .get(&id)
            .is_some_and(|entry| entry.fingerprint.is_none());
        let cancel = if terminal {
            self.cancel_push(id, worker, timeout)
        } else {
            None
        };
        Ok(Some(Routed {
            id,
            outcome,
            cancel,
        }))
    }

    /// The server calls this on an authenticated, committed REGISTER wake.
    #[allow(clippy::too_many_arguments)]
    pub fn registered_and_notify<A: push::Authenticator + 'static>(
        &mut self,
        wake: &push::contact::Wake,
        event: &DeviceEvent,
        endpoint: Endpoint,
        now_ms: u64,
        devices: &mut Store,
        registrar: &mut Registrar,
        flow_live: impl FnOnce(NonZeroU64) -> bool,
        worker: &push::worker::Worker<A>,
        timeout: std::time::Duration,
    ) -> Result<Claimed, Error> {
        let (id, actions) =
            self.registered(wake, event, endpoint, now_ms, devices, registrar, flow_live)?;
        let cancel = self.cancel_push(id, worker, timeout);
        Ok(Claimed {
            id,
            actions,
            cancel,
        })
    }

    pub fn tick_and_notify<A: push::Authenticator + 'static>(
        &mut self,
        now_ms: u64,
        worker: &push::worker::Worker<A>,
        timeout: std::time::Duration,
    ) -> Vec<Timed> {
        let actions = self.tick(now_ms);
        let terminal: Vec<_> = self
            .entries
            .iter()
            .filter_map(|(id, entry)| {
                (entry.fingerprint.is_none() && entry.wake_submitted && !entry.cancel_attempted)
                    .then_some(*id)
            })
            .collect();
        let mut output: Vec<_> = actions
            .into_iter()
            .map(|(id, actions)| Timed {
                id,
                actions,
                cancel: None,
            })
            .collect();
        for id in terminal {
            let cancel = self.cancel_push(id, worker, timeout);
            if let Some(event) = output.iter_mut().find(|event| event.id == id) {
                event.cancel = cancel;
            } else {
                output.push(Timed {
                    id,
                    actions: vec![],
                    cancel,
                });
            }
        }
        output
    }
    /// `engine` already contains the trusted PBX's admitted initial INVITE.
    /// This consumes and retains it, so no other owner may process that call.
    /// Return the Call-ID for the gateway wake event. The journal and bounded
    /// wait are committed before the caller sends either ringing or push.
    #[allow(clippy::too_many_arguments)]
    pub fn stage(
        &mut self,
        mut engine: Engine,
        transaction: TransactionId,
        revision: u64,
        identity: Identity,
        device: NonZeroU64,
        registration_revision: u64,
        now_ms: u64,
        pin: Arc<G>,
    ) -> Result<Staged, StageFailure> {
        let tenant_count = self
            .entries
            .values()
            .filter(|e| e.identity.tenant == identity.tenant)
            .count();
        let aor_count = self
            .entries
            .values()
            .filter(|e| e.identity == identity)
            .count();
        if self.entries.len() >= self.capacity
            || tenant_count >= 64
            || aor_count >= 4
            || self.next == u64::MAX
        {
            let actions = engine.complete_route(
                transaction,
                revision,
                ksip_transaction::RouteDecision::Reply {
                    status: 503,
                    reason: "Service Unavailable".into(),
                },
                now_ms,
            );
            return Err(StageFailure {
                error: Error::Capacity,
                engine: Box::new(engine),
                actions,
            });
        }
        let id = self.next;
        let correlation = ksip_transaction::parking::Correlation {
            device: device.get(),
            push: id,
        };
        let mut owner = Owner::new(Limits {
            max_waits: 1,
            max_per_tenant: 1,
            max_per_aor: 1,
            max_attempts_per_wait: 1,
            max_ttl: 30_000,
        })
        .expect("valid fixed limits");
        let (parked_revision, deadline_ms, ringing) = match owner.park(
            &mut engine,
            transaction,
            revision,
            identity.clone(),
            correlation,
            registration_revision,
            now_ms,
            pin.clone(),
        ) {
            ParkResult::Parked {
                revision,
                deadline,
                actions,
            } => (revision, deadline, actions),
            ParkResult::Rejected(actions) => {
                return Err(StageFailure {
                    error: Error::Rejected,
                    engine: Box::new(engine),
                    actions,
                });
            }
        };
        let call_id = ringing
            .first()
            .and_then(|action| match action {
                Action::Send { bytes, .. } => {
                    Message::parse_datagram(bytes, &ParseLimits::default()).ok()
                }
                _ => None,
            })
            .and_then(|message| {
                message
                    .transaction_fields()
                    .ok()
                    .map(|fields| fields.call_id.to_owned())
            });
        let Some(call_id) = call_id else {
            owner.close(transaction);
            let actions = engine.abort_parked_invite(transaction, parked_revision, now_ms);
            return Err(StageFailure {
                error: Error::Invalid,
                engine: Box::new(engine),
                actions,
            });
        };
        let key = fingerprint(&call_id);
        if self.fingerprints.contains_key(&key) {
            owner.close(transaction);
            let actions = engine.abort_parked_invite(transaction, parked_revision, now_ms);
            return Err(StageFailure {
                error: Error::Duplicate,
                engine: Box::new(engine),
                actions,
            });
        }
        self.next += 1;
        self.fingerprints.insert(key.clone(), id);
        self.entries.insert(
            id,
            Entry {
                engine,
                owner,
                transaction,
                revision: parked_revision,
                call_id: call_id.clone(),
                cancel_attempted: false,
                wake_submitted: false,
                identity,
                fingerprint: Some(key),
                correlation,
                _pin: pin,
            },
        );
        Ok(Staged {
            id,
            call_id,
            deadline_ms,
            ringing,
        })
    }

    /// Invoke only for a post-commit authenticated REGISTER wake. A fingerprint
    /// is a lookup hint, not authority: Owner performs all scope, binding, flow,
    /// revision and native-transaction checks immediately before branch commit.
    #[allow(clippy::too_many_arguments)]
    pub fn registered(
        &mut self,
        wake: &push::contact::Wake,
        event: &DeviceEvent,
        endpoint: Endpoint,
        now_ms: u64,
        devices: &mut Store,
        registrar: &mut Registrar,
        flow_live: impl FnOnce(NonZeroU64) -> bool,
    ) -> Result<(u64, Vec<Action>), Error> {
        if !valid_fingerprint(&wake.fingerprint) {
            return Err(Error::Invalid);
        }
        let id = *self
            .fingerprints
            .get(&wake.fingerprint)
            .ok_or(Error::Missing)?;
        let entry = self.entries.get_mut(&id).ok_or(Error::Missing)?;
        if wake.decline {
            // Decline requires exactly the same fresh device/flow proof as claim.
            let proof = devices
                .recheck(now_ms / 1000, event, registrar, flow_live)
                .map_err(|_| Error::Rejected)?;
            let Endpoint::Reliable {
                id: flow,
                transport:
                    ksip_transaction::flow::ReliableTransport::Ws
                    | ksip_transaction::flow::ReliableTransport::Wss,
                ..
            } = endpoint
            else {
                return Err(Error::Rejected);
            };
            if flow.get() != proof.flow.get()
                || event.device.get().get() != entry.correlation.device
            {
                return Err(Error::Rejected);
            }
            let identity = Identity {
                tenant: event.tenant.clone(),
                aor: event.aor.clone(),
            };
            let actions = entry
                .owner
                .decline(
                    &mut entry.engine,
                    entry.transaction,
                    &identity,
                    entry.correlation,
                    now_ms,
                )
                .map_err(|_| Error::Rejected)?;
            self.fingerprints.remove(&wake.fingerprint);
            entry.fingerprint = None;
            return Ok((id, actions));
        }
        let actions = entry
            .owner
            .registered(
                &mut entry.engine,
                entry.transaction,
                event,
                entry.correlation.push,
                endpoint,
                now_ms,
                devices,
                registrar,
                flow_live,
            )
            .map_err(|_| Error::Rejected)?;
        self.fingerprints.remove(&wake.fingerprint);
        entry.fingerprint = None;
        Ok((id, actions))
    }

    /// Route only messages correlated by native transaction/dialog state and the
    /// exact flow lease. Multiple matches fail closed rather than guessing.
    pub fn receive(
        &mut self,
        message: Message,
        endpoint: Endpoint,
        now_ms: u64,
    ) -> Result<Option<(u64, Outcome)>, Error> {
        let mut matches = self.entries.iter().filter_map(|(id, e)| {
            e.engine
                .is_correlated_endpoint(&message, endpoint)
                .then_some(*id)
        });
        let Some(id) = matches.next() else {
            return Ok(None);
        };
        if matches.next().is_some() {
            return Err(Error::Ambiguous);
        }
        let entry = self.entries.get_mut(&id).expect("selected entry");
        let outcome = entry.engine.receive_endpoint(message, endpoint, now_ms);
        entry
            .owner
            .reconcile(&entry.engine, entry.transaction, now_ms);
        if !entry
            .engine
            .parked_invite_pending(entry.transaction, entry.revision, now_ms)
            && let Some(key) = entry.fingerprint.take()
        {
            self.fingerprints.remove(&key);
        }
        Ok(Some((id, outcome)))
    }

    /// Advance native timers first, then release terminal waits. The caller
    /// dispatches actions before invoking `reap` so endpoint leases remain valid.
    pub fn tick(&mut self, now_ms: u64) -> Vec<(u64, Vec<Action>)> {
        let mut output = Vec::new();
        for (id, entry) in &mut self.entries {
            let actions = entry.engine.tick(now_ms);
            entry.owner.expire(&entry.engine, now_ms);
            if !entry
                .engine
                .parked_invite_pending(entry.transaction, entry.revision, now_ms)
                && let Some(key) = entry.fingerprint.take()
            {
                self.fingerprints.remove(&key);
            }
            if !actions.is_empty() {
                output.push((*id, actions));
            }
        }
        output
    }

    /// Call only after all returned actions have been dispatched. Dialog and
    /// transaction state keep the original engine and generation pin alive.
    pub fn reap(&mut self) -> usize {
        let before = self.entries.len();
        self.entries
            .retain(|_, entry| !entry.engine.live_generations().is_empty());
        before - self.entries.len()
    }
    pub fn resolve_send(
        &self,
        id: u64,
        peer: std::net::SocketAddr,
        bytes: Vec<u8>,
    ) -> Result<Send, Error> {
        Ok(self
            .entries
            .get(&id)
            .ok_or(Error::Missing)?
            .engine
            .resolve_send(peer, bytes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ksip::{access::device::Claim, push::contact::Wake};
    use ksip_registrar::{Changes, ContactMetadata, ContactUpdate, Registration};
    use ksip_transaction::{
        Config,
        flow::{FlowId, ReliableTransport},
    };
    use std::{collections::BTreeMap, net::SocketAddr};
    const AOR: &str = "sip:100@sip.lab.invalid";
    const CONTACT: &str = "sip:100@client.invalid;transport=ws";
    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }
    fn invite() -> Message {
        Message::parse_datagram(b"INVITE sip:100@sip.lab.invalid SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:5061;branch=z9hG4bK-client\r\nFrom: <sip:a@client.invalid>;tag=caller\r\nTo: <sip:100@sip.lab.invalid>\r\nCall-ID: park-test\r\nCSeq: 1 INVITE\r\nMax-Forwards: 70\r\nContact: <sip:a@client.invalid>\r\nContent-Length: 0\r\n\r\n", &ParseLimits::default()).unwrap()
    }
    fn endpoint() -> Endpoint {
        Endpoint::Reliable {
            peer: addr("127.0.0.1:50000"),
            transport: ReliableTransport::Ws,
            id: FlowId::new(7).unwrap(),
        }
    }
    fn engine() -> (Engine, TransactionId, u64) {
        let mut e = Engine::new(Config {
            advertised: addr("127.0.0.1:5060"),
            trusted_ingress: addr("127.0.0.1:5061"),
            upstream: addr("127.0.0.1:5070"),
            alternate: None,
            domain: "sip.lab.invalid".into(),
            target_domain: "asterisk-a.invalid".into(),
            max_transactions: 8,
        });
        let out = e.receive(invite(), addr("127.0.0.1:5061"), 1_000);
        let (id, rev) = out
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
        (e, id, rev)
    }
    fn register() -> (Registrar, Store, DeviceEvent) {
        let mut registrar = Registrar::new(ksip_registrar::Limits::default(), &[AOR]).unwrap();
        let mut devices = Store::new(8).unwrap();
        let flow = NonZeroU64::new(7).unwrap();
        let registration = Registration {
            aor: AOR.into(),
            call_id: "reg".into(),
            cseq: 1,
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
            .register_with_metadata(1, AOR, registration, metadata, |_| Ok::<_, ()>(()))
            .unwrap();
        let event = devices
            .confirm(
                1,
                Claim {
                    tenant: "tenant-a",
                    aor: AOR,
                    device_key: "device-1",
                    contact: CONTACT,
                    flow,
                },
                event.unwrap().revision,
                &mut registrar,
            )
            .unwrap();
        (registrar, devices, event)
    }
    fn stage(path: &mut Path<()>, event: &DeviceEvent) -> Staged {
        let (engine, id, rev) = engine();
        match path.stage(
            engine,
            id,
            rev,
            Identity {
                tenant: "tenant-a".into(),
                aor: AOR.into(),
            },
            event.device.get(),
            event.registration_revision,
            1_001,
            Arc::new(()),
        ) {
            Ok(x) => x,
            Err(_) => panic!("stage failed"),
        }
    }
    #[test]
    fn lookup_claim_and_route_retains_the_native_engine() {
        assert_eq!(
            fingerprint("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let (mut registrar, mut devices, event) = register();
        let mut path = Path::new(4).unwrap();
        let staged = stage(&mut path, &event);
        assert_eq!(staged.call_id, "park-test");
        let wake = Wake {
            fingerprint: fingerprint(&staged.call_id),
            decline: false,
        };
        assert!(matches!(
            path.registered(
                &wake,
                &event,
                endpoint(),
                1_002,
                &mut devices,
                &mut registrar,
                |_| false
            ),
            Err(Error::Rejected)
        ));
        let (id, actions) = path
            .registered(
                &wake,
                &event,
                endpoint(),
                1_002,
                &mut devices,
                &mut registrar,
                |_| true,
            )
            .unwrap();
        assert_eq!(id, staged.id);
        assert_eq!(actions.len(), 1);
        assert!(matches!(
            path.registered(
                &wake,
                &event,
                endpoint(),
                1_003,
                &mut devices,
                &mut registrar,
                |_| true
            ),
            Err(Error::Missing)
        ));
        let Action::Send { bytes, .. } = &actions[0] else {
            panic!("send")
        };
        let invite = Message::parse_datagram(bytes, &ParseLimits::default()).unwrap();
        let raw = String::from_utf8(invite.local_response(200, "OK").unwrap())
            .unwrap()
            .replace(
                "Content-Length:",
                "Contact: <sip:100@client.invalid;transport=ws>\r\nContent-Length:",
            );
        let response = Message::parse_datagram(raw.as_bytes(), &ParseLimits::default()).unwrap();
        let (_, outcome) = path.receive(response, endpoint(), 1_004).unwrap().unwrap();
        assert_eq!(outcome.actions.len(), 1);
        assert!(
            matches!(&outcome.actions[0], Action::Send {peer, ..} if *peer == addr("127.0.0.1:5061"))
        );
    }
    #[test]
    fn rejected_push_admission_fails_closed_and_retains_native_transaction() {
        let (_, _, event) = register();
        let mut path = Path::new(4).unwrap();
        let client = push::PushClient::new(
            addr("127.0.0.1:1"),
            "different-tenant",
            push::GatewayAuth::new(b"01234567890123456789012345678901").unwrap(),
        )
        .unwrap();
        let worker = push::worker::Worker::new(client).unwrap();
        let config = Config {
            advertised: addr("127.0.0.1:5060"),
            trusted_ingress: addr("127.0.0.1:5061"),
            upstream: addr("127.0.0.1:5070"),
            alternate: None,
            domain: "sip.lab.invalid".into(),
            target_domain: "asterisk-a.invalid".into(),
            max_transactions: 8,
        };
        let begin = path.begin(
            config,
            addr("127.0.0.1:5061"),
            invite(),
            Identity {
                tenant: "tenant-a".into(),
                aor: AOR.into(),
            },
            event.device.get(),
            event.registration_revision,
            1_000,
            Arc::new(()),
            WakeDetails {
                caller: "sip:a@client.invalid".into(),
                display: "Caller".into(),
                timeout: std::time::Duration::from_secs(1),
            },
            &worker,
        );
        let Begin::Started { staged, submit } = begin else {
            panic!("expected completed admission")
        };
        assert_eq!(submit, Err(push::worker::SubmitError::Denied));
        assert_eq!(staged.ringing.len(), 1);
        let Action::Send { bytes, .. } = &staged.ringing[0] else {
            panic!("send")
        };
        let response = Message::parse_datagram(bytes, &ParseLimits::default()).unwrap();
        assert!(matches!(
            response.start_line(),
            ksip_sip::StartLine::Response { status: 503, .. }
        ));
        assert!(path.fingerprints.is_empty());
        let (_, retransmit) = path
            .receive(invite(), Endpoint::Udp(addr("127.0.0.1:5061")), 1_001)
            .unwrap()
            .unwrap();
        assert_eq!(retransmit.actions.len(), 1);
    }
    #[test]
    fn duplicate_and_cancel_remove_wake_and_release_bounded_capacity() {
        let (mut registrar, mut devices, event) = register();
        let mut path = Path::new(4).unwrap();
        let staged = stage(&mut path, &event);
        let (engine, id, revision) = engine();
        let failure = path
            .stage(
                engine,
                id,
                revision,
                Identity {
                    tenant: "tenant-a".into(),
                    aor: AOR.into(),
                },
                event.device.get(),
                event.registration_revision,
                1_002,
                Arc::new(()),
            )
            .err()
            .unwrap();
        assert_eq!(failure.error, Error::Duplicate);
        assert_eq!(failure.actions.len(), 1);
        let cancel = invite().derive_cancel().unwrap();
        let (_, outcome) = path
            .receive(cancel, Endpoint::Udp(addr("127.0.0.1:5061")), 1_003)
            .unwrap()
            .unwrap();
        assert_eq!(outcome.actions.len(), 2);
        let wake = Wake {
            fingerprint: fingerprint(&staged.call_id),
            decline: false,
        };
        assert!(matches!(
            path.registered(
                &wake,
                &event,
                endpoint(),
                1_004,
                &mut devices,
                &mut registrar,
                |_| true
            ),
            Err(Error::Missing)
        ));
        let _ = path.tick(33_004);
        path.reap();
        assert!(path.entries.is_empty());
    }
}
