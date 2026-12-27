//! Single-ingress ownership of bounded async policy calls. No SIP locks cross await.
use super::*;
use ksip_runtime::external::Control;
use ksip_transaction::Engine;
use std::cell::RefCell;
mod defer;
pub use defer::DeferredRequest;

struct Active {
    id: TransactionId,
    revision: u64,
    generation: u64,
    control: Arc<Control>,
}

pub(super) struct Lane {
    executor: tokio::runtime::Runtime,
    tasks: Arc<tokio::sync::Semaphore>,
    max: usize,
    active: RefCell<Vec<Active>>,
    deferred: RefCell<Vec<defer::Deferred>>,
    jobs: Arc<tokio::sync::Semaphore>,
}

impl Lane {
    pub(super) fn has_deferred(&self) -> bool {
        !self.deferred.borrow().is_empty()
    }
    pub(super) fn complete(&self, result: &mut Completion) {
        let mut active = self.active.borrow_mut();
        let pos = active.iter().position(|a| {
            a.id == result.id
                && a.revision == result.revision
                && a.generation == result.generation.id
        });
        if let Some(index) = pos {
            active.swap_remove(index);
        }
        if pos.is_none()
            || result
                .generation
                .external()
                .is_none_or(|runtime| runtime.registry.revoked())
        {
            result.decision = WorkDecision::Native(RouteDecision::Failed);
            result.fallback = None;
        }
    }
}

impl Drop for Lane {
    fn drop(&mut self) {
        for job in self.active.get_mut() {
            job.control.cancel();
        }
    }
}

impl Workers {
    pub fn enable_external(&mut self, max: usize) -> std::io::Result<()> {
        self.external = Some(Lane {
            tasks: Arc::new(tokio::sync::Semaphore::new(max)),
            executor: tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .thread_name("ksip-external")
                .enable_all()
                .build()?,
            max,
            active: RefCell::default(),
            deferred: RefCell::default(),
            jobs: Arc::new(tokio::sync::Semaphore::new(max)),
        });
        Ok(())
    }

    pub fn cancel_stale(&self, engine: &Engine, now: u64) {
        if let Some(lane) = &self.external {
            lane.cancel_deferred(engine);
            lane.active.borrow_mut().retain(|a| {
                let current = engine
                    .external_route_remaining(a.id, a.revision, a.generation, now)
                    .is_some();
                if !current {
                    a.control.cancel();
                }
                current
            });
        }
    }

    pub fn submit_route(
        &self,
        job: Job,
        engine: &Engine,
        now: u64,
    ) -> Result<(), (TransactionId, u64)> {
        let Some(lane) = &self.external else {
            return self.submit(job);
        };
        let key = (job.id, job.revision);
        let remaining = engine
            .external_route_remaining(job.id, job.revision, job.generation.id, now)
            .ok_or(key)?;
        let deadline = (Instant::now() + Duration::from_millis(remaining))
            .min(job.started_at + Duration::from_millis(500));
        let StartLine::Request { method, uri } = job.message.start_line() else {
            return Err(key);
        };
        let user = numeric_user(uri, &self.policy.domain)
            .ok_or(key)?
            .to_owned();
        if job.executor.external().is_none()
            || job.web.is_some()
            || job.admission.is_some()
            || job.resume.as_ref().is_some_and(|r| {
                r.user != user
                    || job.fallback.is_some()
                    || !Arc::ptr_eq(&job.generation, &job.executor)
            })
            || self.policy.trusted != Some(job.peer)
            || method != "INVITE"
            || deadline <= Instant::now()
        {
            return Err(key);
        }
        let mut active = lane.active.borrow_mut();
        if active.len() >= lane.max || active.iter().any(|a| a.id == job.id) {
            self.stats.queue_full.fetch_add(1, Ordering::Relaxed);
            return Err(key);
        }
        // Include canceled jobs until their futures have actually been dropped.
        let permit = lane.tasks.clone().try_acquire_owned().map_err(|_| key)?;
        let request = snapshot(&self.policy, &job, method, uri);
        let trace = ksip_observe::trace::Context::from_message(&job.message);
        let control = Arc::new(Control::observed(ksip_observe::external::Correlation {
            trace,
            facts: ksip_observe::trace::Facts {
                transaction: job.id.0,
                revision: job.revision,
                generation: job.executor.id,
                ..Default::default()
            },
        }));
        active.push(Active {
            id: job.id,
            revision: job.revision,
            generation: job.generation.id,
            control: control.clone(),
        });
        let policy = self.policy.clone();
        let results = self.results.clone();
        let notify = self.notify.clone();
        let stats = self.stats.clone();
        lane.executor.spawn(async move {
            let _permit = permit;
            let runtime = job.executor.external().unwrap();
            let started = Instant::now();
            let result = runtime
                .invoke_event(
                    &job.executor.init,
                    request,
                    control.clone(),
                    deadline,
                    job.resume.map(|r| r.completion),
                )
                .await;
            let decision = match result {
                Ok(Decision::Suspend(suspension)) => WorkDecision::Suspend {
                    user,
                    suspension,
                    trace,
                },
                Ok(decision) => {
                    WorkDecision::Native(translate(decision, &user, &policy.target_domain, None))
                }
                Err(ksip_runtime::ProxyFailure::GuestTrap)
                    if !control.attempted() && job.fallback.is_some() =>
                {
                    WorkDecision::GuestTrap
                }
                _ => WorkDecision::Native(RouteDecision::Failed),
            };
            trace.emit(
                "ksip.wasm.invoke",
                ksip_observe::trace::Facts {
                    transaction: job.id.0,
                    revision: job.revision,
                    generation: job.executor.id,
                    elapsed: started.elapsed(),
                    ..Default::default()
                },
            );
            stats.pending.fetch_add(1, Ordering::Release);
            if results
                .try_send(Completion {
                    web: None,
                    id: job.id,
                    revision: job.revision,
                    decision,
                    peer: job.peer,
                    admission: None,
                    generation: job.generation,
                    fallback: job.fallback,
                    resumed_user: None,
                    started_at: job.started_at,
                })
                .is_err()
            {
                stats.pending.fetch_sub(1, Ordering::AcqRel);
                stats.lost_completions.fetch_add(1, Ordering::Relaxed);
            } else {
                notify.signal();
            }
        });
        Ok(())
    }
}
