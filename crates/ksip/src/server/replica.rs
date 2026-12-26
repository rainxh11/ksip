//! Replica-only routing proof retained from admission through dialog teardown.
//! The remote Contact is never used as a socket destination by this server.
use ksip::cluster::{RemoteContact, Scope, delivery::Request, session::Session};
use ksip::registration::Server;
use ksip_sip::{Message, ParseLimits};
use ksip_transaction::{Engine, TransactionId};
use std::{
    cell::RefCell,
    collections::HashMap,
    net::SocketAddr,
    time::{SystemTime, UNIX_EPOCH},
};

const MAX_ROUTES: usize = 1024;

#[derive(Clone, PartialEq, Eq)]
pub(super) struct Candidate {
    scope: Scope,
    target: RemoteContact,
    source_revision: u64,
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
}

impl Routes {
    pub(super) fn new(config: Option<&ksip_config::Config>) -> Option<Self> {
        let settings = config?.registrar.as_ref()?.cluster.as_ref()?;
        (settings.role == "replica").then(|| Self {
            peer: settings.peer_sip,
            tenant: settings.tenant.clone(),
            remote: settings.aors.clone(),
            pins: RefCell::new(HashMap::new()),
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
        let contacts = self.session?.borrow_mut().contacts(&scope, wall).ok()?;
        let [target] = contacts.as_slice() else {
            return None;
        };
        Some(Candidate {
            scope,
            target: target.clone(),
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
        if current != pin.candidate {
            return fail(engine);
        }

        match &result.decision {
            WorkDecision::Location(uri) => {
                let target = current.target;
                let Some(identity) = ksip_transaction::cluster_hop::Identity::new(
                    target.owner.node.get(),
                    target.owner.epoch.get(),
                    current.scope.tenant(),
                    current.scope.aor(),
                    target.revision,
                    target.contact.flow_id.get(),
                ) else {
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
        self.session?.borrow_mut().submit_delivery(request).ok()
    }
}
