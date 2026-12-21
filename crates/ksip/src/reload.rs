//! Signed, bounded single-flight reload orchestration. No network control plane.
use ksip::generation::{Generation, Manager};
use ksip::logging::{Level, Logger};
use ksip_config::ReloadConfig;
use ksip_runtime::Initialization;
use std::{
    collections::BTreeSet,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, TryRecvError},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

struct Candidate {
    expected: u64,
    generation: Arc<Generation>,
    allow_fallback: bool,
}
struct Pending {
    result: Receiver<Option<Candidate>>,
    thread: JoinHandle<()>,
}
/// Owned by the ingress loop; compilation and validation run in one worker.
pub struct Controller {
    config: ReloadConfig,
    initialization: Arc<Initialization>,
    signal: Arc<AtomicBool>,
    pending: Option<Pending>,
    draining: Vec<u64>,
    next_collect: Instant,
    fallback: Option<Arc<Generation>>,
    approved: BTreeSet<u64>,
}
impl Controller {
    pub fn new(
        config: ReloadConfig,
        initialization: Arc<Initialization>,
        signal: Arc<AtomicBool>,
        initial: Arc<Generation>,
    ) -> Self {
        let fallback = config.fallback_on_trap.then_some(initial);
        Self {
            config,
            initialization,
            signal,
            pending: None,
            draining: Vec::new(),
            next_collect: Instant::now(),
            fallback,
            approved: BTreeSet::new(),
        }
    }
    /// Return the explicitly approved bootstrap lease for this pinned generation.
    pub fn fallback_for(&self, generation: u64) -> Option<Arc<Generation>> {
        self.approved
            .contains(&generation)
            .then(|| self.fallback.as_ref().cloned())
            .flatten()
    }
    /// Called only by the ingress owner, before receiving the next datagram.
    pub fn poll(
        &mut self,
        manager: &mut Manager,
        engine: &mut ksip_transaction::Engine,
        logger: &Logger,
    ) {
        let result = self
            .pending
            .as_ref()
            .map(|pending| pending.result.try_recv());
        match result {
            Some(Ok(candidate)) => {
                if let Some(pending) = self.pending.take() {
                    let _ = pending.thread.join();
                }
                if let Some(candidate) = candidate {
                    let old = manager.active().id;
                    let id = candidate.generation.id;
                    if manager
                        .activate(candidate.expected, candidate.generation)
                        .is_ok()
                    {
                        engine.set_active_generation(id);
                        if candidate.allow_fallback {
                            self.approved.insert(id);
                        }
                        self.draining.push(old);
                        self.next_collect = Instant::now();
                        event(logger, "Routing generation activated", Some(id));
                    } else {
                        event(logger, "Routing generation rejected", None);
                    }
                } else {
                    event(logger, "Routing generation rejected", None);
                }
            }
            Some(Err(TryRecvError::Disconnected)) => {
                if let Some(pending) = self.pending.take() {
                    let _ = pending.thread.join();
                }
                event(logger, "Routing generation rejected", None);
            }
            _ => {}
        }
        if self.signal.swap(false, Ordering::AcqRel) {
            if self.pending.is_some() {
                event(logger, "Routing generation rejected", None);
            } else {
                let config = self.config.clone();
                let initialization = Arc::clone(&self.initialization);
                let active = manager.active().id;
                let (sender, result) = mpsc::sync_channel(1);
                match thread::Builder::new()
                    .name("ksip-reload".into())
                    .spawn(move || {
                        let candidate = config
                            .candidate(&initialization.config_digest, active)
                            .ok()
                            .and_then(|candidate| {
                                Generation::stage(
                                    &candidate.component,
                                    &initialization,
                                    candidate.generation,
                                )
                                .ok()
                                .map(|generation| Candidate {
                                    expected: candidate.expected,
                                    generation,
                                    allow_fallback: candidate.allow_fallback,
                                })
                            });
                        let _ = sender.try_send(candidate);
                    }) {
                    Ok(thread) => self.pending = Some(Pending { result, thread }),
                    Err(_) => event(logger, "Routing generation rejected", None),
                }
            }
        }
        if !self.draining.is_empty() && Instant::now() >= self.next_collect {
            let retired = manager.collect(&engine.live_generations());
            for id in &retired {
                event(logger, "Routing generation retired", Some(*id));
            }
            self.draining.retain(|id| !retired.contains(id));
            for id in retired {
                self.approved.remove(&id);
            }
            self.next_collect = Instant::now() + Duration::from_secs(1);
        }
    }
}
impl Drop for Controller {
    fn drop(&mut self) {
        // Shutdown joins the sole staging worker; ingress never waits for compilation.
        if let Some(pending) = self.pending.take() {
            let _ = pending.thread.join();
        }
    }
}
fn event(logger: &Logger, message: &str, generation: Option<u64>) {
    if let Some(generation) = generation {
        logger.emit(
            Level::Info,
            "SIP",
            None,
            message,
            &[("generation", generation.into())],
        );
    } else {
        logger.emit(Level::Warn, "SIP", None, message, &[]);
    }
}
