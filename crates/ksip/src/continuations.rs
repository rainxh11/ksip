//! Ingress-owned continuation coordinator for bounded host service operations.
//! The broker owns I/O; all transaction decisions remain on the ingress thread.
use ksip::generation::Generation;
use ksip::services::{self, Broker};
use ksip_runtime::{Completion, Suspension};
use ksip_transaction::{Action, Engine, RouteDecision, TransactionId};
use std::sync::{
    Arc, OnceLock,
    atomic::{AtomicBool, Ordering},
};

// The signal grant is irrevocable for the life of the process, including across
// coordinator recreation. An in-flight network request cannot be recalled.
static REVOCATION: OnceLock<std::io::Result<Arc<AtomicBool>>> = OnceLock::new();

const MAX_PENDING: usize = 20;
struct Pending {
    id: TransactionId,
    revision: u64,
    generation: Arc<Generation>,
    user: String,
    continuation: Vec<u8>,
}
pub struct Submission {
    pub id: TransactionId,
    pub revision: u64,
    pub generation: Arc<Generation>,
    pub user: String,
    pub suspension: Suspension,
}
pub struct Resume {
    pub action: Action,
    pub completion: Completion,
    pub user: String,
    pub generation: Arc<Generation>,
}
pub enum Event {
    Native(Vec<Action>),
    Resume(Box<Resume>),
}
pub struct Coordinator {
    broker: Broker,
    domain: String,
    pending: Vec<Pending>,
    next_poll_ms: u64,
    revoked: Arc<AtomicBool>,
}
impl Coordinator {
    pub fn new(config: ksip_config::Services, domain: String) -> std::io::Result<Self> {
        let revoked = REVOCATION
            .get_or_init(|| {
                let flag = Arc::new(AtomicBool::new(false));
                signal_hook::flag::register(signal_hook::consts::SIGUSR1, Arc::clone(&flag))?;
                Ok(flag)
            })
            .as_ref()
            .map_err(|error| std::io::Error::new(error.kind(), error.to_string()))?;
        Self::with_revocation(config, domain, Arc::clone(revoked))
    }
    fn with_revocation(
        config: ksip_config::Services,
        domain: String,
        revoked: Arc<AtomicBool>,
    ) -> std::io::Result<Self> {
        Ok(Self {
            broker: Broker::with_revocation(config, Arc::clone(&revoked))?,
            domain,
            pending: Vec::new(),
            next_poll_ms: 0,
            revoked,
        })
    }
    pub fn revoked(&self) -> bool {
        self.revoked.load(Ordering::Acquire)
    }
    /// Verify both original SIP target and operation path before committing an I/O intent.
    pub fn begin(&mut self, engine: &mut Engine, submission: Submission, now: u64) -> Vec<Action> {
        let Submission {
            id,
            revision,
            generation,
            user,
            suspension,
        } = submission;
        let failure =
            |engine: &mut Engine| engine.complete_route(id, revision, RouteDecision::Failed, now);
        if self.revoked() {
            return engine.complete_route(id, revision, deny(), now);
        }
        if !valid_operation(engine, id, &self.domain, &user, &suspension)
            || self.pending.len() >= MAX_PENDING
            || self.pending.try_reserve(1).is_err()
        {
            return failure(engine);
        }
        let Some(next_revision) = engine.begin_operation(
            id,
            revision,
            generation.id,
            now,
            u64::from(suspension.operation.timeout_ms),
        ) else {
            return failure(engine);
        };
        let continuation = suspension.continuation.clone();
        if self
            .broker
            .submit(id, next_revision, generation.id, suspension)
            .is_err()
        {
            return finish_failed(
                engine,
                id,
                next_revision,
                generation.id,
                now,
                self.revoked(),
            );
        }
        self.pending.push(Pending {
            id,
            revision: next_revision,
            generation,
            user,
            continuation,
        });
        Vec::new()
    }
    /// Signal cancellation without waiting for remote I/O, after the engine processes CANCEL/timers.
    pub fn cancel_stale(&mut self, engine: &Engine) {
        let mut index = 0;
        while index < self.pending.len() {
            let item = &self.pending[index];
            if !engine.operation_pending(item.id, item.revision, item.generation.id) {
                self.broker
                    .cancel(item.id, item.revision, item.generation.id);
                self.pending.swap_remove(index);
            } else {
                index += 1;
            }
        }
    }
    /// Call only after ticking the engine at `now` so timed-out operations cannot resume.
    pub fn poll(&mut self, engine: &mut Engine, now: u64) -> Vec<Event> {
        if self.revoked() {
            let mut events = Vec::new();
            for item in self.pending.drain(..) {
                self.broker
                    .cancel(item.id, item.revision, item.generation.id);
                events.push(Event::Native(finish_failed(
                    engine,
                    item.id,
                    item.revision,
                    item.generation.id,
                    now,
                    true,
                )));
            }
            while self.broker.try_recv().is_some() {}
            return events;
        }
        if now < self.next_poll_ms {
            return Vec::new();
        }
        self.next_poll_ms = now.saturating_add(10);
        self.cancel_stale(engine);
        let mut events = Vec::new();
        for _ in 0..MAX_PENDING {
            let Some(output) = self.broker.try_recv() else {
                break;
            };
            let Some(index) = self.pending.iter().position(|item| {
                item.id == output.id
                    && item.revision == output.revision
                    && item.generation.id == output.generation
            }) else {
                continue;
            };
            let pending = self.pending.swap_remove(index);
            if !engine.operation_pending(pending.id, pending.revision, pending.generation.id) {
                continue;
            }
            if self.revoked() {
                events.push(Event::Native(finish_failed(
                    engine,
                    pending.id,
                    pending.revision,
                    pending.generation.id,
                    now,
                    true,
                )));
                continue;
            }
            if !correlated(
                &output,
                pending.id,
                pending.revision,
                pending.generation.id,
                &pending.continuation,
            ) || !matches_user(engine, pending.id, &self.domain, &pending.user)
            {
                events.push(Event::Native(fail_operation(
                    engine,
                    pending.id,
                    pending.revision,
                    pending.generation.id,
                    now,
                )));
                continue;
            }
            if let Some(action) =
                engine.finish_operation(pending.id, pending.revision, pending.generation.id, now)
            {
                events.push(Event::Resume(Box::new(Resume {
                    action,
                    completion: output.completion,
                    user: pending.user,
                    generation: pending.generation,
                })));
            }
        }
        events
    }
    /// Recheck the immutable transaction target again after the resumed guest returns.
    pub fn matches_user(&self, engine: &Engine, id: TransactionId, user: &str) -> bool {
        !self.revoked() && matches_user(engine, id, &self.domain, user)
    }
}
fn valid_operation(
    engine: &Engine,
    id: TransactionId,
    domain: &str,
    user: &str,
    suspension: &Suspension,
) -> bool {
    let operation = &suspension.operation;
    matches_user(engine, id, domain, user)
        && operation.path == format!("/route/{user}")
        && matches!(
            operation.service.as_str(),
            "route-rest" | "route-postgres" | "route-mariadb"
        )
        && operation.method == "GET"
        && operation.headers.is_empty()
        && operation.body.is_empty()
        && (1..=2000).contains(&operation.timeout_ms)
        && suspension.continuation.len() <= 256
}
fn correlated(
    output: &services::Output,
    id: TransactionId,
    revision: u64,
    generation: u64,
    continuation: &[u8],
) -> bool {
    output.id == id
        && output.revision == revision
        && output.generation == generation
        && output.completion.operation_id == services::operation_id(id, revision, generation)
        && output.completion.continuation == continuation
}
fn matches_user(engine: &Engine, id: TransactionId, domain: &str, user: &str) -> bool {
    !user.is_empty()
        && user.len() <= 16
        && user.bytes().all(|b| b.is_ascii_digit())
        && engine
            .transaction_request_uri(id)
            .is_some_and(|uri| uri == format!("sip:{user}@{domain}"))
}
fn fail_operation(
    engine: &mut Engine,
    id: TransactionId,
    revision: u64,
    generation: u64,
    now: u64,
) -> Vec<Action> {
    finish_failed(engine, id, revision, generation, now, false)
}
fn deny() -> RouteDecision {
    RouteDecision::Reply {
        status: 403,
        reason: "Forbidden".into(),
    }
}
fn finish_failed(
    engine: &mut Engine,
    id: TransactionId,
    revision: u64,
    generation: u64,
    now: u64,
    revoked: bool,
) -> Vec<Action> {
    match engine.finish_operation(id, revision, generation, now) {
        Some(Action::Route { id, revision, .. }) => engine.complete_route(
            id,
            revision,
            if revoked {
                deny()
            } else {
                RouteDecision::Failed
            },
            now,
        ),
        _ => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ksip_runtime::{HttpOperation, HttpOutcome, HttpResponse};
    use ksip_sip::{Message, ParseLimits};
    use ksip_transaction::Config;

    fn transaction() -> (Engine, TransactionId, u64) {
        let mut engine = Engine::new(Config {
            advertised: "127.0.0.1:5060".parse().unwrap(),
            trusted_ingress: "127.0.0.1:5061".parse().unwrap(),
            upstream: "127.0.0.1:5070".parse().unwrap(),
            alternate: None,
            domain: "sip.lab.invalid".into(),
            target_domain: "asterisk-a.invalid".into(),
            max_transactions: 8,
        });
        let message = Message::parse_datagram(b"INVITE sip:100@sip.lab.invalid SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:5061;branch=z9hG4bK-test\r\nFrom: <sip:a@localhost>;tag=caller\r\nTo: <sip:100@sip.lab.invalid>\r\nCall-ID: synthetic\r\nCSeq: 1 INVITE\r\nMax-Forwards: 70\r\nContact: <sip:a@127.0.0.1:5061>\r\nContent-Length: 0\r\n\r\n", &ParseLimits::default()).unwrap();
        let actions = engine
            .receive(message, "127.0.0.1:5061".parse().unwrap(), 0)
            .actions;
        let (id, revision) = actions
            .into_iter()
            .find_map(|action| match action {
                Action::Route { id, revision, .. } => Some((id, revision)),
                _ => None,
            })
            .unwrap();
        (engine, id, revision)
    }
    fn suspension(path: &str) -> Suspension {
        Suspension {
            operation: HttpOperation {
                service: "route-rest".into(),
                method: "GET".into(),
                path: path.into(),
                headers: vec![],
                body: vec![],
                timeout_ms: 1000,
            },
            continuation: b"opaque".to_vec(),
        }
    }
    fn output(id: TransactionId, revision: u64, generation: u64) -> services::Output {
        services::Output {
            id,
            revision,
            generation,
            completion: Completion {
                operation_id: services::operation_id(id, revision, generation),
                continuation: b"opaque".to_vec(),
                outcome: HttpOutcome::Success(HttpResponse {
                    status: 200,
                    body: b"allow".to_vec(),
                }),
            },
        }
    }
    #[test]
    fn operation_is_bound_to_original_user_and_fixed_profile() {
        let (engine, id, _) = transaction();
        assert!(valid_operation(
            &engine,
            id,
            "sip.lab.invalid",
            "100",
            &suspension("/route/100")
        ));
        assert!(!valid_operation(
            &engine,
            id,
            "sip.lab.invalid",
            "100",
            &suspension("/route/101")
        ));
        assert!(!valid_operation(
            &engine,
            id,
            "sip.lab.invalid",
            "101",
            &suspension("/route/101")
        ));
        assert!(!valid_operation(
            &engine,
            id,
            "sip.lab.invalid",
            "100",
            &suspension("/route/100?x=1")
        ));
        let mut invalid = suspension("/route/100");
        invalid.operation.method = "POST".into();
        assert!(!valid_operation(
            &engine,
            id,
            "sip.lab.invalid",
            "100",
            &invalid
        ));
        invalid.operation.method = "GET".into();
        invalid.operation.service = "arbitrary".into();
        assert!(!valid_operation(
            &engine,
            id,
            "sip.lab.invalid",
            "100",
            &invalid
        ));
    }
    #[test]
    fn output_correlation_and_engine_one_shot_block_duplicates() {
        let (mut engine, id, revision) = transaction();
        let pending = engine.begin_operation(id, revision, 1, 1, 1000).unwrap();
        let mut result = output(id, pending, 1);
        assert!(correlated(&result, id, pending, 1, b"opaque"));
        result.completion.operation_id.push('x');
        assert!(!correlated(&result, id, pending, 1, b"opaque"));
        result.completion.operation_id = services::operation_id(id, pending, 1);
        assert!(!correlated(&result, id, pending, 1, b"different"));
        assert!(!correlated(&result, id, pending, 2, b"opaque"));
        let Action::Route {
            revision: resumed, ..
        } = engine.finish_operation(id, pending, 1, 2).unwrap()
        else {
            panic!("expected resume")
        };
        assert!(!engine.operation_pending(id, pending, 1));
        assert!(engine.finish_operation(id, pending, 1, 2).is_none());
        assert!(engine.begin_operation(id, resumed, 1, 2, 1000).is_none());
    }
    #[test]
    fn cancelled_operation_cannot_finish() {
        let (mut engine, id, revision) = transaction();
        let pending = engine.begin_operation(id, revision, 1, 1, 1000).unwrap();
        let cancel = Message::parse_datagram(b"CANCEL sip:100@sip.lab.invalid SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:5061;branch=z9hG4bK-test\r\nFrom: <sip:a@localhost>;tag=caller\r\nTo: <sip:100@sip.lab.invalid>\r\nCall-ID: synthetic\r\nCSeq: 1 CANCEL\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n", &ParseLimits::default()).unwrap();
        engine.receive(cancel, "127.0.0.1:5061".parse().unwrap(), 2);
        assert!(!engine.operation_pending(id, pending, 1));
        assert!(engine.finish_operation(id, pending, 1, 2).is_none());
    }
    #[test]
    fn revocation_rejects_target_and_finishes_held_operation_once() {
        let (mut engine, id, revision) = transaction();
        let address = "127.0.0.1:12345".parse().unwrap();
        let flag = Arc::new(AtomicBool::new(false));
        let coordinator = Coordinator::with_revocation(
            ksip_config::Services {
                rest: address,
                postgres: address,
                mariadb: address,
            },
            "sip.lab.invalid".into(),
            Arc::clone(&flag),
        )
        .unwrap();
        assert!(coordinator.matches_user(&engine, id, "100"));
        let pending = engine.begin_operation(id, revision, 1, 1, 1000).unwrap();
        flag.store(true, Ordering::Release);
        assert!(coordinator.revoked());
        assert!(!coordinator.matches_user(&engine, id, "100"));
        let actions = finish_failed(&mut engine, id, pending, 1, 2, true);
        assert!(actions.iter().any(|action| matches!(action, Action::Send { bytes, .. } if bytes.starts_with(b"SIP/2.0 403 "))));
        assert!(finish_failed(&mut engine, id, pending, 1, 2, true).is_empty());
    }
}
