//! Fixed-grant dispatcher coordinator. All DNS and probe I/O runs off the SIP loop.
#[cfg(target_os = "linux")]
mod control;
use ksip_config::DispatcherConfig;
use ksip_transport::{
    dispatcher::{self, Load, Member, Registry},
    dns_pin::{self, StartupPinSpec},
    probes,
};
use std::{
    net::SocketAddr,
    sync::{Arc, Mutex, mpsc},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

pub struct Controller {
    registry: Arc<Mutex<Registry>>,
    stop: mpsc::Sender<()>,
    thread: Option<JoinHandle<()>>,
    started: Instant,
    #[cfg(target_os = "linux")]
    _control: Option<control::Control>,
}
#[derive(Debug)]
pub struct Reservation {
    pub token: u64,
    pub destination: SocketAddr,
}
impl Controller {
    /// Resolve both exact operator grants before opening traffic; a failure prevents startup.
    pub fn start(config: &DispatcherConfig) -> Result<Self, &'static str> {
        let started = Instant::now();
        let specs: Vec<_> = config
            .members
            .iter()
            .map(|m| StartupPinSpec {
                nameserver: m.nameserver,
                owner: m.owner.clone(),
                target: m.target.clone(),
                expected: m.expected,
            })
            .collect();
        let mut members = Vec::new();
        for (spec, member) in specs.iter().zip(&config.members) {
            let pin = dns_pin::resolve_startup_pin(
                spec,
                started.elapsed().as_secs(),
                Instant::now() + Duration::from_secs(2),
            )
            .map_err(|_| "dispatcher DNS verification failed")?;
            members.push(
                Member::new(member.id.clone(), 1, pin).map_err(|_| "invalid dispatcher member")?,
            );
        }
        let registry = Arc::new(Mutex::new(
            Registry::new(members, config.failures, config.successes)
                .map_err(|_| "invalid dispatcher")?,
        ));
        #[cfg(target_os = "linux")]
        let control = config
            .control_dir
            .as_deref()
            .map(|path| control::Control::start(path, Arc::clone(&registry)))
            .transpose()?;
        #[cfg(not(target_os = "linux"))]
        if config.control_dir.is_some() {
            return Err("dispatcher control requires Linux");
        }
        let (stop, rx) = mpsc::channel();
        let shared = Arc::clone(&registry);
        let interval = Duration::from_millis(config.interval_ms);
        let timeout = Duration::from_millis(config.timeout_ms);
        let thread = thread::spawn(move || {
            loop {
                for spec in &specs {
                    if rx.try_recv().is_ok() {
                        return;
                    }
                    let snapshot = match shared.lock() {
                        Ok(r) => r.snapshot(),
                        Err(_) => return,
                    };
                    let Some(member) = snapshot
                        .members
                        .iter()
                        .find(|m| m.pin.address() == spec.expected)
                    else {
                        return;
                    };
                    let now = started.elapsed().as_secs();
                    // Refresh every cycle using the original immutable DNS grant; expired pins never route.
                    let pin = match dns_pin::resolve_startup_pin(
                        spec,
                        now,
                        Instant::now() + Duration::from_secs(2),
                    ) {
                        Ok(pin) => pin,
                        Err(_) => {
                            let mut r = match shared.lock() {
                                Ok(r) => r,
                                Err(_) => return,
                            };
                            let current = r.snapshot();
                            let _ = r.record_probe(
                                &member.id,
                                current.revision,
                                started.elapsed().as_millis() as u64,
                                None,
                            );
                            continue;
                        }
                    };
                    let probe = probes::options(&pin, started.elapsed().as_secs(), timeout)
                        .ok()
                        .map(|d| d.as_millis() as u64);
                    let mut r = match shared.lock() {
                        Ok(r) => r,
                        Err(_) => return,
                    };
                    // This is the only probe worker. Load and drain revisions may change
                    // during I/O; they do not invalidate this exact immutable grant.
                    let current = r.snapshot();
                    if r.refresh_pin(&member.id, current.revision, pin).is_ok() {
                        let revision = r.snapshot().revision;
                        let _ = r.record_probe(
                            &member.id,
                            revision,
                            started.elapsed().as_millis() as u64,
                            probe,
                        );
                    }
                }
                if rx.recv_timeout(interval).is_ok() {
                    return;
                }
            }
        });
        Ok(Self {
            registry,
            stop,
            thread: Some(thread),
            started,
            #[cfg(target_os = "linux")]
            _control: control,
        })
    }
    /// Select and reserve in one critical section; branch ownership belongs to caller.
    pub fn reserve(&self) -> Option<Reservation> {
        self.reserve_for(None)
    }
    /// A consultation may narrow the choice, never bypass health, drain or DNS.
    pub fn reserve_for(&self, required: Option<SocketAddr>) -> Option<Reservation> {
        if self.thread.as_ref().is_none_or(JoinHandle::is_finished) {
            return None;
        }
        let mut registry = self.registry.lock().ok()?;
        let snapshot = registry.snapshot();
        let member = match required {
            Some(peer) => snapshot.members.iter().find(|m| m.pin.address() == peer)?,
            None => dispatcher::least_loaded(&snapshot, self.started.elapsed().as_secs())?,
        };
        let destination = member.pin.current(self.started.elapsed().as_secs()).ok()?;
        let token = registry
            .reserve(
                &member.id,
                snapshot.revision,
                self.started.elapsed().as_secs(),
                Load::Branch,
            )
            .ok()?;
        Some(Reservation { token, destination })
    }
    pub fn release(&self, token: u64) -> bool {
        self.registry
            .lock()
            .is_ok_and(|mut registry| registry.release(token).is_ok())
    }
    pub fn drain(&self, id: &str, drain: bool) -> bool {
        self.registry
            .lock()
            .is_ok_and(|mut registry| registry.drain(id, drain).is_ok())
    }
}
impl Drop for Controller {
    fn drop(&mut self) {
        let _ = self.stop.send(());
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}
