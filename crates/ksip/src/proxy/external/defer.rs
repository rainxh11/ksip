//! Single-owner continuations. A oneshot binds each completion to its job.
use super::*;
use ksip_transaction::Action;

pub struct DeferredRequest {
    pub id: TransactionId,
    pub revision: u64,
    pub generation: Arc<Generation>,
    pub user: String,
    pub suspension: Suspension,
    pub trace: ksip_observe::trace::Context,
}
pub(super) struct Deferred {
    id: TransactionId,
    revision: u64,
    generation: Arc<Generation>,
    user: String,
    operation: String,
    continuation: Vec<u8>,
    control: Arc<Control>,
    reply: tokio::sync::oneshot::Receiver<Option<ksip_runtime::Completion>>,
}
impl Drop for Deferred {
    fn drop(&mut self) {
        self.control.cancel();
    }
}
impl Lane {
    pub(super) fn cancel_deferred(&self, engine: &Engine) {
        self.deferred
            .borrow_mut()
            .retain(|d| engine.operation_pending(d.id, d.revision, d.generation.id));
    }
}
impl Workers {
    pub fn begin_deferred(
        &self,
        engine: &mut Engine,
        request: DeferredRequest,
        now: u64,
    ) -> Vec<Action> {
        let DeferredRequest {
            id,
            revision,
            generation,
            user,
            suspension,
            trace,
        } = request;
        let failed =
            |engine: &mut Engine| engine.complete_route(id, revision, RouteDecision::Failed, now);
        let (Some(lane), Some(runtime), Some(remaining)) = (
            &self.external,
            generation.external(),
            engine.external_route_remaining(id, revision, generation.id, now),
        ) else {
            return failed(engine);
        };
        let mut pending = lane.deferred.borrow_mut();
        if pending.len() >= lane.max
            || pending.try_reserve(1).is_err()
            || engine
                .transaction_request_uri(id)
                .and_then(|uri| numeric_user(uri, &self.policy.domain))
                != Some(user.as_str())
        {
            return failed(engine);
        }
        let registry = runtime.registry.clone();
        let (Ok(permit), Some(operation)) = (
            lane.jobs.clone().try_acquire_owned(),
            registry.prepare_defer(&suspension),
        ) else {
            return failed(engine);
        };
        let limit = u64::from(suspension.operation.timeout_ms).min(remaining);
        let deadline = Instant::now() + Duration::from_millis(limit);
        let Some(next) = engine.begin_operation(id, revision, generation.id, now, limit) else {
            return failed(engine);
        };
        let (tx, reply) = tokio::sync::oneshot::channel();
        let gen_id = generation.id;
        let op_id = u64::from_str_radix(&operation[..16], 16).unwrap_or_default();
        let control = Arc::new(Control::observed(ksip_observe::external::Correlation {
            trace,
            facts: ksip_observe::trace::Facts {
                transaction: id.0,
                revision: next,
                generation: gen_id,
                ..Default::default()
            },
        }));
        pending.push(Deferred {
            id,
            revision: next,
            generation,
            user,
            operation: operation.clone(),
            continuation: suspension.continuation.clone(),
            control: control.clone(),
            reply,
        });
        let notify = self.notify.clone();
        lane.executor.spawn(async move {
            let _permit = permit;
            let start = Instant::now();
            let result = registry
                .deferred(control, operation, suspension, deadline)
                .await;
            trace.emit(
                "ksip.defer.operation",
                ksip_observe::trace::Facts {
                    transaction: id.0,
                    revision: next,
                    generation: gen_id,
                    operation: op_id,
                    elapsed: start.elapsed(),
                    ..Default::default()
                },
            );
            if tx.send(result).is_ok() {
                notify.signal();
            }
        });
        vec![]
    }

    /// Called after ticking the native transaction owner and prioritizing queued CANCELs.
    pub fn poll_deferred(&self, engine: &mut Engine, now: u64) -> Vec<Action> {
        let Some(lane) = &self.external else {
            return vec![];
        };
        let mut actions = vec![];
        let mut pending = lane.deferred.borrow_mut();
        for i in (0..pending.len()).rev() {
            let d = &mut pending[i];
            let live = d
                .generation
                .external()
                .is_some_and(|r| !r.registry.revoked());
            let response = match d.reply.try_recv() {
                Err(tokio::sync::oneshot::error::TryRecvError::Empty) if live => continue,
                value => value.ok().flatten(),
            };
            let d = pending.swap_remove(i);
            let Some(Action::Route {
                id,
                revision,
                message,
                peer,
                admission,
            }) = engine.finish_operation(d.id, d.revision, d.generation.id, now)
            else {
                continue;
            };
            if let Some(completion) = response
                && live
                && admission.is_none()
                && completion.operation_id == d.operation
                && completion.continuation == d.continuation
                && engine
                    .transaction_request_uri(id)
                    .and_then(|uri| numeric_user(uri, &self.policy.domain))
                    == Some(d.user.as_str())
            {
                let started_at = Instant::now();
                let job = Job {
                    web: None,
                    id,
                    revision,
                    message,
                    peer,
                    admission: None,
                    queued_at: started_at,
                    started_at,
                    executor: d.generation.clone(),
                    generation: d.generation.clone(),
                    fallback: None,
                    resume: Some(ServiceResume {
                        user: d.user.clone(),
                        completion,
                    }),
                };
                if self.submit_route(job, engine, now).is_ok() {
                    continue;
                }
            }
            actions.extend(engine.complete_route(id, revision, RouteDecision::Failed, now));
        }
        actions
    }
}
