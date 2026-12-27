//! Replica-only routing proof retained from admission through dialog teardown.
//! The remote Contact is never used as a socket destination by this server.
use ksip::cluster::{Owner, RemoteContact, Scope, delivery::Request, session::Session};
use ksip::registration::Server;
use ksip_sip::{Message, ParseLimits};
use ksip_transaction::{
    Action, Engine, RegisteredAdmission, TransactionId,
    cluster_hop::{Identity, OfflineIdentity},
};
use std::{
    cell::{Cell, RefCell},
    collections::HashMap,
    net::SocketAddr,
    time::{SystemTime, UNIX_EPOCH},
};

const MAX_ROUTES: usize = 1024;
const MAX_WAITS: usize = 64;
const MAX_PER_AOR: usize = 8;

#[derive(PartialEq, Eq)]
enum Target {
    Online(RemoteContact),
    Offline(Owner, u64),
}

struct Wait {
    revision: u64,
    admission: RegisteredAdmission,
    caller: SocketAddr,
}

#[derive(PartialEq, Eq)]
pub(super) struct Candidate {
    scope: Scope,
    target: Target,
    source_revision: u64,
}

impl Candidate {
    fn follows(&self, prior: &Self) -> bool {
        if self == prior {
            return true;
        }
        // The destination may register while WASM is deciding whether the
        // original logical location is allowed. Never replace an active flow.
        self.scope == prior.scope
            && self.source_revision == prior.source_revision
            && matches!((&prior.target, &self.target),
                (Target::Offline(owner, revision), Target::Online(now))
                if *owner == now.owner && now.revision > *revision)
    }
}

fn identity(scope: &Scope, target: &RemoteContact) -> Option<Identity> {
    Identity::new(
        target.owner.node.get(),
        target.owner.epoch.get(),
        scope.tenant(),
        scope.aor(),
        target.revision,
        target.contact.flow_id.get(),
    )
}

struct Pin {
    candidate: Candidate,
    generation: u64,
    revision: u64,
}

pub(super) struct Routes {
    peer: SocketAddr,
    tenant: String,
    remote: Vec<String>,
    pins: RefCell<HashMap<TransactionId, Pin>>,
    wait_ms: u64,
    waits: RefCell<HashMap<TransactionId, Wait>>,
    next_poll: Cell<u64>,
}

impl Routes {
    pub(super) fn new(config: Option<&ksip_config::Config>) -> Option<Self> {
        let settings = config?.registrar.as_ref()?.cluster.as_ref()?;
        (settings.role == "replica").then(|| Self {
            peer: settings.peer_sip,
            tenant: settings.tenant.clone(),
            remote: settings.aors.clone(),
            pins: RefCell::new(HashMap::new()),
            wait_ms: settings.registration_wait_ms,
            waits: RefCell::new(HashMap::new()),
            next_poll: Cell::new(0),
        })
    }

    pub(super) fn owns(&self, aor: &str) -> bool {
        self.remote.iter().any(|r| r == aor)
    }

    pub(super) fn pin(
        &self,
        engine: &Engine,
        id: TransactionId,
        revision: u64,
        candidate: Candidate,
    ) -> Option<()> {
        let generation = engine.transaction_generation(id)?;
        let mut pins = self.pins.borrow_mut();
        if pins.len() >= MAX_ROUTES {
            pins.retain(|key, pin| engine.transaction_generation(*key) == Some(pin.generation));
        }
        if pins.len() >= MAX_ROUTES || pins.contains_key(&id) {
            return None;
        }
        pins.insert(
            id,
            Pin {
                candidate,
                generation,
                revision,
            },
        );
        Some(())
    }
}

#[derive(Clone, Copy)]
pub(super) struct Relay<'a> {
    pub routes: &'a Routes,
    pub session: Option<&'a RefCell<Session>>,
}

impl<'a> Relay<'a> {
    pub(super) fn new(
        routes: &'a Option<Routes>,
        session: &'a Option<RefCell<Session>>,
    ) -> Option<Self> {
        Some(Self {
            routes: routes.as_ref()?,
            session: session.as_ref(),
        })
    }

    pub(super) fn peer(self) -> SocketAddr {
        self.routes.peer
    }

    pub(super) fn lookup(
        self,
        registrar: &mut Server,
        source: &str,
        destination: &str,
        monotonic: u64,
    ) -> Option<Candidate> {
        if !self.routes.owns(destination) || self.routes.owns(source) {
            return None;
        }
        let (source_revision, _) = registrar.cluster_snapshot(source, monotonic).ok()?;
        let scope = Scope::new(&self.routes.tenant, destination).ok()?;
        let wall = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
        let mut session = self.session?.borrow_mut();
        let contacts = session.contacts(&scope, wall).ok()?;
        let target = match contacts.as_slice() {
            [one] => Target::Online(one.clone()),
            [] if self.routes.wait_ms != 0 => {
                let (owner, revision) = session.offline(&scope, wall).ok()??;
                Target::Offline(owner, revision)
            }
            _ => return None,
        };
        Some(Candidate {
            scope,
            target,
            source_revision,
        })
    }

    /// A fresh binding for the same URI cannot inherit pending policy work.
    pub(super) fn complete(
        self,
        engine: &mut Engine,
        registrar: &mut Server,
        result: &ksip::proxy::Completion,
        admission: &ksip_transaction::RegisteredAdmission,
        now: u64,
    ) -> Vec<ksip_transaction::Action> {
        use ksip::proxy::WorkDecision;
        use ksip_transaction::RouteDecision;
        let fail = |engine: &mut Engine| {
            engine.complete_route(
                result.id,
                result.revision,
                RouteDecision::Reply {
                    status: 480,
                    reason: "Temporarily Unavailable".into(),
                },
                now,
            )
        };
        let Some(pin) = self.routes.pins.borrow_mut().remove(&result.id) else {
            return fail(engine);
        };
        if pin.generation != result.generation.id
            || pin.revision != result.revision
            || !registrar.source_active(
                &admission.source_aor,
                &admission.source_contact,
                result.peer,
                now / 1000,
            )
        {
            engine.abandon_pending(result.id, result.revision);
            return Vec::new();
        }
        let Some(current) = self.lookup(
            registrar,
            &admission.source_aor,
            &admission.recipient_aor,
            now / 1000,
        ) else {
            return fail(engine);
        };
        if !current.follows(&pin.candidate) {
            return fail(engine);
        }

        match &result.decision {
            WorkDecision::Location(uri) => {
                let Target::Online(target) = &current.target else {
                    return self
                        .park(engine, result, admission, uri, &current, now)
                        .unwrap_or_else(|| fail(engine));
                };
                let Some(identity) = identity(&current.scope, target) else {
                    return fail(engine);
                };
                engine.complete_cluster_replica(
                    result.id,
                    result.revision,
                    uri,
                    admission,
                    identity,
                    &target.contact.uri,
                    now,
                )
            }
            WorkDecision::Native(decision @ RouteDecision::Reply { .. }) => {
                engine.complete_route(result.id, result.revision, decision.clone(), now)
            }
            _ => engine.complete_route(result.id, result.revision, RouteDecision::Failed, now),
        }
    }

    fn park(
        self,
        engine: &mut Engine,
        result: &ksip::proxy::Completion,
        admission: &RegisteredAdmission,
        uri: &str,
        candidate: &Candidate,
        now: u64,
    ) -> Option<Vec<Action>> {
        let Target::Offline(owner, revision) = candidate.target else {
            return None;
        };
        let mut waits = self.routes.waits.borrow_mut();
        if waits.len() >= MAX_WAITS
            || waits.contains_key(&result.id)
            || waits
                .values()
                .filter(|w| w.admission.recipient_aor == admission.recipient_aor)
                .count()
                >= MAX_PER_AOR
        {
            return None;
        }
        let proof = OfflineIdentity::new(
            owner.node.get(),
            owner.epoch.get(),
            candidate.scope.tenant(),
            candidate.scope.aor(),
            candidate.source_revision,
            revision,
        )?;
        let parked = engine.park_cluster_registered(
            result.id,
            result.revision,
            uri,
            admission,
            proof,
            now,
            self.routes.wait_ms,
        )?;
        waits.insert(
            result.id,
            Wait {
                revision: parked.revision,
                admission: admission.clone(),
                caller: result.peer,
            },
        );
        Some(parked.actions)
    }

    /// The packet owner reads only durable in-memory projections. No guest
    /// execution or external I/O can intervene between recheck and resume.
    pub(super) fn poll(self, engine: &mut Engine, registrar: &mut Server, now: u64) -> Vec<Action> {
        let mut actions = Vec::new();
        let mut waits = self.routes.waits.borrow_mut();
        if waits.is_empty() || now < self.routes.next_poll.get() {
            return actions;
        }
        self.routes.next_poll.set(now.saturating_add(25));
        waits.retain(|&id, wait| {
            if !engine.cluster_wait_pending(id, wait.revision, now) {
                return false;
            }
            let from = &wait.admission.source_aor;
            let to = &wait.admission.recipient_aor;
            let Some(candidate) = self.lookup(registrar, from, to, now / 1000) else {
                return true;
            };
            let Target::Online(target) = candidate.target else {
                return true;
            };
            if !registrar.source_active(
                from,
                &wait.admission.source_contact,
                wait.caller,
                now / 1000,
            ) {
                return true;
            }
            let Some(identity) = identity(&candidate.scope, &target) else {
                return true;
            };
            actions.extend(engine.resume_cluster_wait(
                id,
                wait.revision,
                candidate.source_revision,
                &wait.admission,
                identity,
                &target.contact.uri,
                now,
            ));
            engine.cluster_wait_pending(id, wait.revision, now)
        });
        actions
    }

    /// Only actions produced by native transactions for the reserved peer
    /// reach this method. Never fall back to raw UDP after a failed submit.
    pub(super) fn submit(self, engine: &Engine, packet: Vec<u8>) -> Option<()> {
        let msg = Message::parse_datagram(&packet, &ParseLimits::default()).ok()?;
        let identity = engine.cluster_identity_for_message(&msg)?;
        let owner = ksip::cluster::Owner {
            node: identity.owner_node().try_into().ok()?,
            epoch: identity.owner_epoch().try_into().ok()?,
        };
        let request = Request::new(
            owner,
            Scope::new(identity.tenant(), identity.aor()).ok()?,
            identity.revision(),
            identity.flow_id().try_into().ok()?,
            packet,
        )
        .ok()?;
        let outcome = self.session?.borrow_mut().submit_delivery(request).ok();
        if ksip_observe::trace::enabled() {
            ksip_observe::trace::Context::from_message(&msg).emit(
                if outcome.is_some() {
                    "ksip.cluster.submit"
                } else {
                    "ksip.cluster.rejected"
                },
                ksip_observe::trace::Facts {
                    owner_node: identity.owner_node(),
                    owner_epoch: identity.owner_epoch(),
                    flow_id: identity.flow_id(),
                    revision: identity.revision(),
                    ..Default::default()
                },
            );
        }
        outcome
    }
}
