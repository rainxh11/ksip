//! Signed, bounded single-flight reload orchestration. No network control plane.
use ksip::generation::{Generation, Manager, RoutingProfile};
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
    // Keeps a verified fence lease until this candidate is accepted or rejected.
    _verified: ksip_config::Candidate,
}
struct Pending {
    result: Receiver<Option<Candidate>>,
    thread: JoinHandle<()>,
}
/// Owned by the ingress loop; compilation and validation run in one worker.
pub struct Controller {
    config: ReloadConfig,
    initialization: Arc<Initialization>,
    profile: RoutingProfile,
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
        let profile = initial.profile();
        let fallback = (config.fallback_on_trap
            && matches!(profile, RoutingProfile::Legacy | RoutingProfile::External))
        .then_some(initial);
        Self {
            config,
            initialization,
            profile,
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
    /// The serialized owner supplies a current snapshot only when retirement
    /// is due. Apply any returned generation before processing further events.
    pub fn poll_with(
        &mut self,
        manager: &mut Manager,
        live_generations: impl FnOnce() -> Vec<u64>,
        logger: &Logger,
    ) -> Option<u64> {
        let mut activated = None;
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
                        activated = Some(id);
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
                let current = manager.active();
                let active = current.id;
                let profile = self.profile;
                let profile_matches = current.profile() == profile
                    && match (profile, config.scoped_grants()) {
                        (RoutingProfile::Legacy | RoutingProfile::External, None) => true,
                        (RoutingProfile::Scoped(a), Some(b)) => {
                            a.read_request_uri == b.read_request_uri
                                && a.rewrite_request_uri == b.rewrite_request_uri
                                && a.append_header == b.append_header
                                && a.relay == b.relay
                        }
                        _ => false,
                    };
                let (sender, result) = mpsc::sync_channel(1);
                match thread::Builder::new()
                    .name("ksip-reload".into())
                    .spawn(move || {
                        let candidate = profile_matches
                            .then(|| {
                                config
                                    .candidate(&initialization.config_digest, active)
                                    .ok()
                                    .and_then(|candidate| {
                                        let staged = match profile {
                                            RoutingProfile::External => Generation::stage_external(
                                                &candidate.component,
                                                &initialization,
                                                candidate.generation,
                                                current.external()?.registry.clone(),
                                            ),
                                            RoutingProfile::Legacy => Generation::stage(
                                                &candidate.component,
                                                &initialization,
                                                candidate.generation,
                                            ),
                                            RoutingProfile::Scoped(grants)
                                                if !candidate.allow_fallback =>
                                            {
                                                Generation::stage_typed(
                                                    &candidate.component,
                                                    &initialization,
                                                    candidate.generation,
                                                    grants,
                                                )
                                            }
                                            RoutingProfile::Scoped(_) => return None,
                                        };
                                        staged.ok().map(|generation| Candidate {
                                            expected: candidate.expected,
                                            generation,
                                            allow_fallback: candidate.allow_fallback,
                                            _verified: candidate,
                                        })
                                    })
                            })
                            .flatten();
                        let _ = sender.try_send(candidate);
                    }) {
                    Ok(thread) => self.pending = Some(Pending { result, thread }),
                    Err(_) => event(logger, "Routing generation rejected", None),
                }
            }
        }
        if !self.draining.is_empty() && Instant::now() >= self.next_collect {
            let retired = manager.collect(&live_generations());
            for id in &retired {
                event(logger, "Routing generation retired", Some(*id));
            }
            self.draining.retain(|id| !retired.contains(id));
            for id in retired {
                self.approved.remove(&id);
            }
            self.next_collect = Instant::now() + Duration::from_secs(1);
        }
        activated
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
