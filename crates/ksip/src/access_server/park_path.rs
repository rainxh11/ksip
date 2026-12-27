//! Bounded host-owned parked-call path. Each entry retains its original native
//! engine through the transaction/dialog lifetime; no INVITE is replayed into
//! another engine. The access server must route correlated packets here first.
use ksip::{
    access::{
        call_wire::via::Mapper,
        device::{DeviceEvent, Store},
        parking::{Owner, ParkResult},
    },
    push,
};
use ksip_registrar::Registrar;
use ksip_sip::{Message, ParseLimits, StartLine};
use ksip_transaction::{
    Action, Engine, Outcome, TransactionId,
    deferred::{Identity, Limits},
    flow::{Endpoint, Send},
};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, num::NonZeroU64, sync::Arc};

struct Entry<G> {
    via: Option<Mapper>,
    engine: Engine,
    parked: Option<Parked<G>>,
    transaction: TransactionId,
    revision: u64,
    call_id: String,
    identity: Identity,
    fingerprint: Option<String>,
    watching_second: bool,
    deadline_ms: u64,
    pin: Arc<G>,
}
struct Parked<G> {
    owner: Owner<Arc<G>>,
    correlation: ksip_transaction::parking::Correlation,
    registration_revision: u64,
}
pub struct Path<G> {
    sent_by: Option<String>,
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
/// Snapshot for policy evaluation. The owner must recheck with `registered`
/// after asynchronous policy completes; this snapshot does not reserve a claim.
pub struct Resume<G> {
    pub id: u64,
    pub revision: u64,
    pub generation: Arc<G>,
    pub request: Message,
    pub user: String,
    pub deadline_ms: u64,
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
fn active_wait<G>(entry: &Entry<G>, now_ms: u64) -> bool {
    entry.fingerprint.is_some()
        && entry
            .engine
            .parked_invite_pending(entry.transaction, entry.revision, now_ms)
}
fn late_open<G>(entry: &Entry<G>, now_ms: u64) -> bool {
    entry.watching_second
        && now_ms < entry.deadline_ms
        && entry
            .engine
            .parked_append_pending(entry.transaction, now_ms)
}
impl<G> Path<G> {
    #[cfg(test)]
    pub(super) fn test_resource_counts(&self) -> [usize; 3] {
        [
            self.entries.len(),
            self.fingerprints.len(),
            self.live_generations().len(),
        ]
    }

    pub fn new(capacity: usize) -> Result<Self, Error> {
        if capacity == 0 || capacity > 4096 {
            return Err(Error::Invalid);
        }
        Ok(Self {
            sent_by: None,
            entries: BTreeMap::new(),
            fingerprints: BTreeMap::new(),
            capacity,
            next: 1,
        })
    }

    pub fn with_via_privacy(mut self, advertised: std::net::SocketAddr) -> Self {
        self.sent_by = Some(advertised.to_string());
        self
    }

    // A parked engine has four native transaction slots and up to two
    // fork legs. Reserve before publishing a wake or committing a live fork.
    // Each incarnation drops its own mappings when the native engine reaps.
    fn reserve_via(&self) -> Result<Option<Mapper>, Error> {
        if self.sent_by.is_none() {
            return Ok(None);
        }
        let mut mapper = Mapper::new(8).map_err(|_| Error::Capacity)?;
        mapper.reserve(self.next, 8).map_err(|_| Error::Capacity)?;
        Ok(Some(mapper))
    }

    /// Retain an already admitted live fork in the same correlation map as
    /// parked calls. The host must recheck both contacts and endpoints first.
    #[allow(clippy::too_many_arguments)]
    pub fn fork_live(
        &mut self,
        mut engine: Engine,
        transaction: TransactionId,
        revision: u64,
        identity: Identity,
        legs: [(Endpoint, &str, std::net::SocketAddr); 2],
        now_ms: u64,
        pin: Arc<G>,
    ) -> Result<(u64, Vec<Action>), StageFailure> {
        let failure = |mut engine: Engine, error| {
            let actions = engine.complete_route(
                transaction,
                revision,
                ksip_transaction::RouteDecision::Reply {
                    status: 503,
                    reason: "Service Unavailable".into(),
                },
                now_ms,
            );
            StageFailure {
                error,
                engine: Box::new(engine),
                actions,
            }
        };
        if self.entries.len() >= self.capacity || self.next == u64::MAX {
            return Err(failure(engine, Error::Capacity));
        }
        let Ok(via) = self.reserve_via() else {
            return Err(failure(engine, Error::Capacity));
        };
        let Some((qualified, mobile)) = ksip_sip::SipUri::parse(&identity.aor)
            .ok()
            .and_then(|uri| uri.user)
            .and_then(|qualified| {
                qualified
                    .strip_suffix(&format!(".{}", identity.tenant))
                    .filter(|user| user.starts_with("m-") && user.len() > 2)
                    .map(|mobile| (qualified, mobile))
            })
        else {
            return Err(failure(engine, Error::Invalid));
        };
        let actions =
            engine.fork_live_invite(transaction, revision, qualified, mobile, legs, now_ms);
        if actions.is_empty() {
            return Err(failure(engine, Error::Rejected));
        }
        // Successful native commits produce parseable INVITEs retaining Call-ID.
        let call_id = match &actions[0] {
            Action::Send { bytes, .. } => Message::parse_datagram(bytes, &ParseLimits::default())
                .ok()
                .and_then(|message| {
                    message
                        .transaction_fields()
                        .ok()
                        .map(|fields| fields.call_id.to_owned())
                }),
            _ => None,
        }
        .expect("live fork committed a valid INVITE with Call-ID");
        let id = self.next;
        self.next += 1;
        self.entries.insert(
            id,
            Entry {
                via,
                engine,
                parked: None,
                transaction,
                revision,
                call_id,
                identity,
                fingerprint: None,
                watching_second: false,
                deadline_ms: 0,
                pin,
            },
        );
        Ok((id, actions))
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
            .filter(|e| {
                e.identity.tenant == identity.tenant
                    && (active_wait(e, now_ms) || late_open(e, now_ms))
            })
            .count();
        let aor_count = self
            .entries
            .values()
            .filter(|e| e.identity == identity && (active_wait(e, now_ms) || late_open(e, now_ms)))
            .count();
        let via = self.reserve_via();
        if via.is_err()
            || self.entries.len() >= self.capacity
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
                via: via.expect("checked parked capacity"),
                engine,
                parked: Some(Parked {
                    owner,
                    correlation,
                    registration_revision,
                }),
                transaction,
                revision: parked_revision,
                call_id: call_id.clone(),
                identity,
                fingerprint: Some(key),
                watching_second: false,
                deadline_ms,
                pin,
            },
        );
        Ok(Staged {
            id,
            call_id,
            deadline_ms,
            ringing,
        })
    }

    /// Authorize a non-decline wake without consuming the wait or creating a
    /// branch. The returned generation and message belong to the original
    /// transaction. A later policy result must still pass `registered`.
    #[allow(clippy::too_many_arguments)]
    pub fn preflight(
        &self,
        wake: &push::contact::Wake,
        event: &DeviceEvent,
        endpoint: Endpoint,
        now_ms: u64,
        devices: &mut Store,
        registrar: &mut Registrar,
        flow_live: impl FnOnce(NonZeroU64) -> bool,
    ) -> Result<Resume<G>, Error> {
        if !valid_fingerprint(&wake.fingerprint) || wake.decline {
            return Err(Error::Invalid);
        }
        let id = *self
            .fingerprints
            .get(&wake.fingerprint)
            .ok_or(Error::Missing)?;
        let entry = self.entries.get(&id).ok_or(Error::Missing)?;
        let parked = entry.parked.as_ref().ok_or(Error::Missing)?;
        if !active_wait(entry, now_ms)
            || entry.identity.tenant != event.tenant
            || entry.identity.aor != event.aor
            || parked.correlation.device != event.device.get().get()
            || event.registration_revision < parked.registration_revision
        {
            return Err(Error::Rejected);
        }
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
        let proof = devices
            .recheck_invite(now_ms / 1000, event, registrar, flow_live, false)
            .map_err(|_| Error::Rejected)?;
        if flow.get() != proof.flow.get() {
            return Err(Error::Rejected);
        }
        let request = entry
            .engine
            .parked_original(entry.transaction)
            .ok_or(Error::Missing)?;
        let user = match request.start_line() {
            ksip_sip::StartLine::Request { method, uri }
                if method == "INVITE" && uri == &entry.identity.aor =>
            {
                ksip_sip::SipUri::parse(uri).ok().and_then(|uri| uri.user)
            }
            _ => None,
        }
        .map(str::to_owned)
        .ok_or(Error::Invalid)?;
        Ok(Resume {
            id,
            revision: entry.revision,
            generation: Arc::clone(&entry.pin),
            request,
            user,
            deadline_ms: entry.deadline_ms,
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
        let parked = entry.parked.as_mut().ok_or(Error::Missing)?;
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
                || event.device.get().get() != parked.correlation.device
            {
                return Err(Error::Rejected);
            }
            let identity = Identity {
                tenant: event.tenant.clone(),
                aor: event.aor.clone(),
            };
            let actions = parked
                .owner
                .decline(
                    &mut entry.engine,
                    entry.transaction,
                    &identity,
                    parked.correlation,
                    now_ms,
                )
                .map_err(|_| Error::Rejected)?;
            self.fingerprints.remove(&wake.fingerprint);
            entry.fingerprint = None;
            return Ok((id, actions));
        }
        let actions = parked
            .owner
            .registered(
                &mut entry.engine,
                entry.transaction,
                event,
                parked.correlation.push,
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

    /// Transform the locally committed branch before dispatch, and retain that
    /// exact form as the native CANCEL/ACK source. Fail closed with a native 503.
    pub fn transform_claim(
        &mut self,
        id: u64,
        endpoint: Endpoint,
        ws_advertised: std::net::SocketAddr,
        now_ms: u64,
    ) -> Result<Vec<Action>, Error> {
        let entry = self.entries.get_mut(&id).ok_or(Error::Missing)?;
        let Some(qualified) = ksip_sip::SipUri::parse(&entry.identity.aor)
            .ok()
            .and_then(|uri| uri.user)
        else {
            return Ok(entry.engine.abort_unsent_parked_branch(
                entry.transaction,
                entry.revision,
                now_ms,
            ));
        };
        let suffix = format!(".{}", entry.identity.tenant);
        let Some(mobile) = qualified
            .strip_suffix(&suffix)
            .filter(|u| u.starts_with("m-") && !u.is_empty())
        else {
            return Ok(entry.engine.abort_unsent_parked_branch(
                entry.transaction,
                entry.revision,
                now_ms,
            ));
        };
        let actions = entry.engine.transform_parked_branch(
            entry.transaction,
            entry.revision,
            endpoint,
            qualified,
            mobile,
            ws_advertised,
        );
        if actions.is_empty() {
            return Ok(entry.engine.abort_unsent_parked_branch(
                entry.transaction,
                entry.revision,
                now_ms,
            ));
        }
        Ok(actions)
    }
    pub fn original_invite(&self, id: u64) -> Option<Message> {
        let entry = self.entries.get(&id)?;
        entry
            .engine
            .parked_original(entry.transaction)
            .or_else(|| entry.engine.live_fork_original(entry.transaction))
    }
    /// Transfer the existing wait quota to a single, bounded second-device
    /// watch. Called by the same owner that just committed the first leg.
    pub fn arm_second(&mut self, id: u64, now_ms: u64, enabled: impl FnOnce(&G) -> bool) -> bool {
        let Some(entry) = self.entries.get_mut(&id) else {
            return false;
        };
        if entry.parked.is_none()
            || entry.fingerprint.is_some()
            || entry.watching_second
            || now_ms >= entry.deadline_ms
            || !enabled(&entry.pin)
            || !entry
                .engine
                .parked_append_pending(entry.transaction, now_ms)
        {
            return false;
        }
        entry.watching_second = true;
        true
    }
    pub fn second_open(&self, id: u64, now_ms: u64) -> bool {
        self.entries
            .get(&id)
            .is_some_and(|entry| late_open(entry, now_ms))
    }
    pub fn close_second(&mut self, id: u64) {
        if let Some(entry) = self.entries.get_mut(&id) {
            entry.watching_second = false;
        }
    }
    pub fn second_resume(&self, id: u64, now_ms: u64) -> Option<Resume<G>> {
        let entry = self
            .entries
            .get(&id)
            .filter(|entry| late_open(entry, now_ms))?;
        Some(Resume {
            id,
            revision: entry.revision,
            request: entry.engine.parked_original(entry.transaction)?,
            generation: entry.pin.clone(),
            user: ksip_sip::SipUri::parse(&entry.identity.aor)
                .ok()?
                .user?
                .to_owned(),
            deadline_ms: entry.deadline_ms,
        })
    }
    /// The caller holds the owner and has just rechecked the exact binding,
    /// transport and worker result. Consume the opportunity before dispatch.
    pub fn append_second(
        &mut self,
        id: u64,
        proof: &ksip::access::device::DeviceProof,
        endpoint: Endpoint,
        primary_advertised: std::net::SocketAddr,
        advertised: std::net::SocketAddr,
        now_ms: u64,
    ) -> Option<Vec<Action>> {
        let entry = self.entries.get_mut(&id)?;
        let parked = entry.parked.as_ref()?;
        if !late_open(entry, now_ms)
            || !proof.event.active
            || proof.event.tenant != entry.identity.tenant
            || proof.event.aor != entry.identity.aor
            || proof.event.device.get().get() == parked.correlation.device
            || proof.event.registration_revision <= parked.registration_revision
            || !matches!(endpoint, Endpoint::Reliable { id, .. } if id.get() == proof.flow.get())
        {
            return None;
        }
        let qualified = ksip_sip::SipUri::parse(&entry.identity.aor).ok()?.user?;
        let mobile = qualified
            .strip_suffix(&format!(".{}", entry.identity.tenant))
            .filter(|user| user.starts_with("m-") && user.len() > 2)?;
        entry.watching_second = false;
        let actions = entry.engine.append_parked_branch(
            entry.transaction,
            endpoint,
            &proof.contact,
            qualified,
            mobile,
            primary_advertised,
            advertised,
            now_ms,
        );
        (!actions.is_empty()).then_some(actions)
    }
    pub fn dialog_target(
        &self,
        id: u64,
        message: &Message,
        endpoint: Endpoint,
        exposed_uri: &str,
        now_ms: u64,
    ) -> Option<String> {
        self.entries.get(&id)?.engine.resolve_exposed_dialog_target(
            message,
            endpoint,
            exposed_uri,
            now_ms,
        )
    }
    /// Route only messages correlated by native transaction/dialog state and the
    /// exact flow lease. Multiple matches fail closed rather than guessing.
    pub fn receive(
        &mut self,
        message: Message,
        endpoint: Endpoint,
        now_ms: u64,
    ) -> Result<Option<(u64, Outcome)>, Error> {
        if self.sent_by.is_some() {
            super::topology::State::check_initial(&message).map_err(|_| Error::Invalid)?;
        }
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
        // Correlation above uses the native branch and exact endpoint. Restore
        // the lower hops before transaction validation. Locally derived CANCEL
        // has only the native Via and is checked against the retained CANCEL.
        let mut message = message;
        if let Some(via) = &entry.via
            && matches!(message.start_line(), StartLine::Response { .. })
            && message
                .transaction_fields()
                .map_err(|_| Error::Invalid)?
                .cseq_method
                != "CANCEL"
        {
            let (owner, restored) = via
                .restore(endpoint, &message)
                .map_err(|_| Error::Rejected)?;
            if owner != id {
                return Err(Error::Ambiguous);
            }
            message = restored;
        }
        let outcome = entry.engine.receive_endpoint(message, endpoint, now_ms);
        if let Some(parked) = &mut entry.parked {
            parked
                .owner
                .reconcile(&entry.engine, entry.transaction, now_ms);
        }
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
            if let Some(parked) = &mut entry.parked {
                parked.owner.expire(&entry.engine, now_ms);
            }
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
    pub fn contains_id(&self, id: u64) -> bool {
        self.entries.contains_key(&id)
    }
    /// Native transaction/dialog references held by this owner, including
    /// terminal response retention and active dialogs.
    pub fn live_generations(&self) -> Vec<u64> {
        let mut ids: Vec<_> = self
            .entries
            .values()
            .flat_map(|entry| entry.engine.live_generations())
            .collect();
        ids.sort_unstable();
        ids.dedup();
        ids
    }
    /// A known Call-ID is retained even when a dialog URI is unsupported, so
    /// the server can fail closed instead of handing it to another engine.
    pub fn owns_message(&self, message: &Message) -> bool {
        message.transaction_fields().is_ok_and(|fields| {
            self.entries
                .values()
                .any(|entry| entry.call_id == fields.call_id)
        })
    }
    pub(super) fn wait_id(&self, fingerprint: &str) -> Option<u64> {
        self.fingerprints.get(fingerprint).copied()
    }

    /// Check a journal reservation immediately before submitting its wake.
    pub fn is_waiting(&self, id: u64, now_ms: u64) -> bool {
        self.entries
            .get(&id)
            .is_some_and(|entry| active_wait(entry, now_ms))
    }

    /// A definite asynchronous wake failure may end only the original wait.
    /// Release the index after the transaction has committed its cached final.
    pub fn fail_wake(&mut self, id: u64, now_ms: u64, no_targets: bool) -> Vec<Action> {
        let Some(entry) = self.entries.get_mut(&id).filter(|e| active_wait(e, now_ms)) else {
            return Vec::new();
        };
        let Some(parked) = entry.parked.as_mut() else {
            return Vec::new();
        };
        let actions =
            entry
                .engine
                .fail_parked_wake(entry.transaction, entry.revision, now_ms, no_targets);
        if !actions.is_empty() {
            parked.owner.close(entry.transaction);
            if let Some(key) = entry.fingerprint.take() {
                self.fingerprints.remove(&key);
            }
        }
        actions
    }

    /// Abort a wait when a local durable-intent reservation was not accepted.
    pub fn abort_staged(&mut self, id: u64, now_ms: u64) -> Result<Vec<Action>, Error> {
        let entry = self.entries.get_mut(&id).ok_or(Error::Missing)?;
        entry
            .parked
            .as_mut()
            .ok_or(Error::Missing)?
            .owner
            .close(entry.transaction);
        let actions = entry
            .engine
            .abort_parked_invite(entry.transaction, entry.revision, now_ms);
        if let Some(key) = entry.fingerprint.take() {
            self.fingerprints.remove(&key);
        }
        Ok(actions)
    }
    pub fn resolve_send(
        &mut self,
        id: u64,
        peer: std::net::SocketAddr,
        bytes: Vec<u8>,
    ) -> Result<Send, Error> {
        let entry = self.entries.get_mut(&id).ok_or(Error::Missing)?;
        let mut send = entry.engine.resolve_send(peer, bytes);
        let Some(sent_by) = &self.sent_by else {
            return Ok(send);
        };
        let mapper = entry.via.as_mut().ok_or(Error::Missing)?;
        let (endpoint, bytes) = match &mut send {
            Send::Datagram { peer, bytes } => (Endpoint::Udp(*peer), bytes),
            Send::Reliable { endpoint, bytes } => (*endpoint, bytes),
        };
        let message =
            Message::parse_datagram(bytes, &ParseLimits::default()).map_err(|_| Error::Invalid)?;
        if let StartLine::Request { method, .. } = message.start_line() {
            let chain = message.via_chain().map_err(|_| Error::Invalid)?;
            if !chain
                .first()
                .is_some_and(|v| v.sent_by.eq_ignore_ascii_case(sent_by))
            {
                return Err(Error::Invalid);
            }
            if chain.len() > 1 {
                let hidden = if method == "ACK" {
                    mapper.hide_ack(sent_by, &message)
                } else {
                    mapper.hide(id, endpoint, sent_by, &message)
                }
                .map_err(|_| Error::Rejected)?;
                *bytes = hidden.serialize();
            }
        }
        Ok(send)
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
    #[test]
    #[ignore = "requires lab/parking/build-generations.sh components"]
    fn real_generations_remain_pinned_until_cancelled_native_state_drains() {
        use ksip::generation::{Generation, Manager};
        use ksip_runtime::Initialization;
        let allow = std::fs::read(std::env::var_os("KSIP_PARK_ALLOW_COMPONENT").unwrap()).unwrap();
        let deny = std::fs::read(std::env::var_os("KSIP_PARK_DENY_COMPONENT").unwrap()).unwrap();
        let init = Initialization {
            generation: 1,
            config_json: b"{}".to_vec(),
            config_digest: "fixture".into(),
            state_schema: 1,
        };
        let old = Generation::stage(&allow, &init, 1).unwrap();
        let weak = Arc::downgrade(&old);
        let mut manager = Manager::new(old.clone());
        let mut path = Path::<Generation>::new(8).unwrap();
        let (_, _, event) = register();
        let (engine, transaction, revision) = engine();
        let staged = path
            .stage(
                engine,
                transaction,
                revision,
                Identity {
                    tenant: "tenant-a".into(),
                    aor: AOR.into(),
                },
                event.device.get(),
                event.registration_revision,
                1_001,
                old.clone(),
            )
            .ok()
            .unwrap();
        drop(old);
        manager
            .activate(1, Generation::stage(&deny, &init, 2).unwrap())
            .unwrap();
        manager
            .activate(2, Generation::stage(&allow, &init, 3).unwrap())
            .unwrap();
        assert_eq!(manager.collect(&path.live_generations()), vec![2]);
        assert!(
            weak.upgrade().is_some(),
            "parked wait must pin generation 1"
        );
        let (_, cancelled) = path
            .receive(
                invite().derive_cancel().unwrap(),
                Endpoint::Udp(addr("127.0.0.1:5061")),
                1_002,
            )
            .unwrap()
            .unwrap();
        assert_eq!(cancelled.actions.len(), 2);
        assert!(!path.is_waiting(staged.id, 1_002));
        assert!(
            manager.collect(&path.live_generations()).is_empty(),
            "cached native response still pins generation"
        );
        path.tick(34_000);
        assert_eq!(path.reap(), 1);
        assert_eq!(manager.collect(&path.live_generations()), vec![1]);
        assert!(
            weak.upgrade().is_none(),
            "drained generation must release its runtime"
        );
    }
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
    fn stage_named(
        path: &mut Path<()>,
        event: &DeviceEvent,
        name: &str,
        now_ms: u64,
    ) -> (Result<Staged, StageFailure>, Message) {
        let wire = String::from_utf8(invite().serialize())
            .unwrap()
            .replace("park-test", name)
            .replace("z9hG4bK-client", &format!("z9hG4bK-{name}"));
        let request = Message::parse_datagram(wire.as_bytes(), &ParseLimits::default()).unwrap();
        let mut engine = Engine::new(Config {
            advertised: addr("127.0.0.1:5060"),
            trusted_ingress: addr("127.0.0.1:5061"),
            upstream: addr("127.0.0.1:5070"),
            alternate: None,
            domain: "sip.lab.invalid".into(),
            target_domain: "asterisk-a.invalid".into(),
            max_transactions: 8,
        });
        let admission = engine.receive(request.clone(), addr("127.0.0.1:5061"), now_ms);
        let (id, revision) = admission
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
        let result = path.stage(
            engine,
            id,
            revision,
            Identity {
                tenant: "tenant-a".into(),
                aor: AOR.into(),
            },
            event.device.get(),
            event.registration_revision,
            now_ms,
            Arc::new(()),
        );
        (result, request)
    }
    #[test]
    fn failed_wakes_release_quota_once_and_retain_the_native_response() {
        let (_, _, event) = register();
        let mut path = Path::new(16).unwrap();
        for n in 0..6 {
            let now = 1_001 + n;
            let (staged, request) = stage_named(&mut path, &event, &format!("failed-{n}"), now);
            let id = staged.ok().unwrap().id;
            let actions = path.fail_wake(id, now, n % 2 == 0);
            assert_eq!(actions.len(), 1);
            assert!(path.fail_wake(id, now, n % 2 != 0).is_empty());
            assert!(!path.is_waiting(id, now));
            assert!(path.fingerprints.is_empty());
            let (key, replay) = path
                .receive(request, Endpoint::Udp(addr("127.0.0.1:5061")), now)
                .unwrap()
                .unwrap();
            assert_eq!(key, id);
            let [Action::Send { peer, bytes }] = actions.as_slice() else {
                panic!("expected one final")
            };
            assert!(matches!(replay.actions.as_slice(),
                [Action::Send { peer: dest, bytes: cached }] if dest == peer && cached == bytes));
        }
        assert_eq!(path.entries.len(), 6);
    }

    #[test]
    fn cancelled_waits_release_aor_quota_while_native_state_remains() {
        let (_, _, event) = register();
        let mut path = Path::new(16).unwrap();
        for n in 0..6 {
            let (staged, invite) =
                stage_named(&mut path, &event, &format!("cancel-{n}"), 1_001 + n);
            let staged = staged.ok().expect("sequential wait admitted");
            let (_, result) = path
                .receive(
                    invite.derive_cancel().unwrap(),
                    Endpoint::Udp(addr("127.0.0.1:5061")),
                    1_002 + n,
                )
                .unwrap()
                .unwrap();
            assert_eq!(result.actions.len(), 2);
            assert!(!path.is_waiting(staged.id, 1_002 + n));
        }
        assert_eq!(path.entries.len(), 6); // SIP transaction retention is separate.
    }
    #[test]
    fn concurrent_waits_are_bounded_and_expiry_releases_wait_quota() {
        let (_, _, event) = register();
        let mut path = Path::new(16).unwrap();
        for n in 0..4 {
            let (result, _) = stage_named(&mut path, &event, &format!("pending-{n}"), 1_001);
            assert!(result.is_ok());
        }
        let (result, _) = stage_named(&mut path, &event, "fifth", 1_002);
        assert!(matches!(
            result,
            Err(StageFailure {
                error: Error::Capacity,
                ..
            })
        ));
        assert_eq!(path.tick(31_001).len(), 4);
        assert_eq!(path.entries.len(), 4); // Native final responses remain replayable.
        let (result, _) = stage_named(&mut path, &event, "after-expiry", 31_002);
        assert!(result.is_ok());
    }
    #[test]
    fn claimed_branch_releases_wait_quota_but_total_capacity_still_applies() {
        let (mut registrar, mut devices, event) = register();
        let mut path = Path::new(5).unwrap();
        let (first, _) = stage_named(&mut path, &event, "claimed", 1_001);
        let first = first.ok().unwrap();
        let wake = Wake {
            fingerprint: fingerprint(&first.call_id),
            decline: false,
        };
        assert!(
            path.registered(
                &wake,
                &event,
                endpoint(),
                1_002,
                &mut devices,
                &mut registrar,
                |_| true
            )
            .is_ok()
        );
        for n in 0..4 {
            let (result, _) = stage_named(&mut path, &event, &format!("live-{n}"), 1_003);
            assert!(result.is_ok());
        }
        let (result, _) = stage_named(&mut path, &event, "over-total", 1_004);
        assert!(matches!(
            result,
            Err(StageFailure {
                error: Error::Capacity,
                ..
            })
        ));
    }
    #[test]
    fn preflight_is_non_consuming_and_claim_still_rechecks() {
        let (mut registrar, mut devices, event) = register();
        let mut path = Path::new(4).unwrap();
        let staged = stage(&mut path, &event);
        let wake = Wake {
            fingerprint: fingerprint(&staged.call_id),
            decline: false,
        };
        let first = path
            .preflight(
                &wake,
                &event,
                endpoint(),
                1_002,
                &mut devices,
                &mut registrar,
                |_| true,
            )
            .ok()
            .unwrap();
        assert_eq!(first.id, staged.id);
        assert_eq!(first.deadline_ms, staged.deadline_ms);
        assert_eq!(first.request.serialize(), invite().serialize());
        assert_eq!(first.user, "100");
        let second = path
            .preflight(
                &wake,
                &event,
                endpoint(),
                1_002,
                &mut devices,
                &mut registrar,
                |_| true,
            )
            .ok()
            .unwrap();
        assert_eq!(first.revision, second.revision);
        assert!(Arc::ptr_eq(&first.generation, &second.generation));
        assert!(path.is_waiting(staged.id, 1_002));
        // Losing the exact flow while policy executes must invalidate an
        // otherwise allowed completion without consuming the parked wait.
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
        assert!(path.is_waiting(staged.id, 1_002));
        assert!(
            path.registered(
                &wake,
                &event,
                endpoint(),
                1_002,
                &mut devices,
                &mut registrar,
                |_| true
            )
            .is_ok()
        );
        assert!(matches!(
            path.preflight(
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
    }

    #[test]
    fn policy_allow_after_cancel_or_timeout_cannot_release_a_branch() {
        for cancel in [false, true] {
            let (mut registrar, mut devices, event) = register();
            let mut path = Path::new(4).unwrap();
            let staged = stage(&mut path, &event);
            let wake = Wake {
                fingerprint: fingerprint(&staged.call_id),
                decline: false,
            };
            let pending = path
                .preflight(
                    &wake,
                    &event,
                    endpoint(),
                    1_002,
                    &mut devices,
                    &mut registrar,
                    |_| true,
                )
                .unwrap();
            let now = if cancel {
                path.receive(
                    invite().derive_cancel().unwrap(),
                    Endpoint::Udp(addr("127.0.0.1:5061")),
                    1_003,
                )
                .unwrap()
                .unwrap();
                1_004
            } else {
                pending.deadline_ms
            };
            assert!(!path.is_waiting(pending.id, now));
            assert!(
                path.registered(
                    &wake,
                    &event,
                    endpoint(),
                    now,
                    &mut devices,
                    &mut registrar,
                    |_| true
                )
                .is_err()
            );
        }
    }

    #[test]
    fn preflight_rejects_wrong_device_stale_flow_cancel_and_expiry() {
        let (mut registrar, mut devices, event) = register();
        let (_, _, other) = register();
        let mut path = Path::new(4).unwrap();
        let staged = stage(&mut path, &event);
        let wake = Wake {
            fingerprint: fingerprint(&staged.call_id),
            decline: false,
        };
        assert!(
            path.preflight(
                &wake,
                &other,
                endpoint(),
                1_002,
                &mut devices,
                &mut registrar,
                |_| true
            )
            .is_err()
        );
        let mut stale = event.clone();
        stale.registration_revision += 1;
        assert!(
            path.preflight(
                &wake,
                &stale,
                endpoint(),
                1_002,
                &mut devices,
                &mut registrar,
                |_| true
            )
            .is_err()
        );
        assert!(
            path.preflight(
                &wake,
                &event,
                endpoint(),
                1_002,
                &mut devices,
                &mut registrar,
                |_| false
            )
            .is_err()
        );
        assert!(
            path.preflight(
                &wake,
                &event,
                Endpoint::Udp(addr("127.0.0.1:50000")),
                1_002,
                &mut devices,
                &mut registrar,
                |_| true
            )
            .is_err()
        );
        assert!(
            path.preflight(
                &wake,
                &event,
                endpoint(),
                staged.deadline_ms,
                &mut devices,
                &mut registrar,
                |_| true
            )
            .is_err()
        );
        assert!(path.is_waiting(staged.id, 1_002));
        path.receive(
            invite().derive_cancel().unwrap(),
            Endpoint::Udp(addr("127.0.0.1:5061")),
            1_003,
        )
        .unwrap()
        .unwrap();
        assert!(
            path.preflight(
                &wake,
                &event,
                endpoint(),
                1_004,
                &mut devices,
                &mut registrar,
                |_| true
            )
            .is_err()
        );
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
    fn quota_failure_returns_native_engine_and_response() {
        let (_, _, event) = register();
        let mut path = Path::new(1).unwrap();
        let _first = stage(&mut path, &event);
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
        assert_eq!(failure.error, Error::Capacity);
        assert_eq!(failure.actions.len(), 1);
        let Action::Send { bytes, .. } = &failure.actions[0] else {
            panic!("send")
        };
        let response = Message::parse_datagram(bytes, &ParseLimits::default()).unwrap();
        assert!(matches!(
            response.start_line(),
            ksip_sip::StartLine::Response { status: 503, .. }
        ));
        let mut engine = *failure.engine;
        assert_eq!(
            engine
                .receive(invite(), addr("127.0.0.1:5061"), 1_003)
                .actions
                .len(),
            1
        );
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
