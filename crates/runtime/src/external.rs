//! Exclusive Preview 2 Store resources. The normal linker never registers these.
use super::*;
use wasmtime::component::ResourceTable;
use wasmtime_wasi_http::{
    Error, RequestOptions, WasiBody, WasiHttpCtx, WasiHttpCtxView, WasiHttpHooks, WasiHttpView,
};

mod asynchronous {
    wasmtime::component::bindgen!({
        path: "../../wit",
        world: "router",
        with: {
            "ksip:routing/types": super::bindings::ksip::routing::types,
            "ksip:routing/host": super::bindings::ksip::routing::host,
        },
        exports: { default: async },
    });
}

use ksip_config::external::Profile;
use ksip_observe::external::{Correlation, Outcome as Observed, StoreLease};
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};
use tokio::sync::Semaphore;
use wasmtime::component::HasSelf;
mod http;
mod managed;
pub use managed::Status as EffectStatus;
mod sockets;

/// One validated deployment, shared by compatible signed generations.
pub struct Registry {
    pools: Vec<managed::Pool>,
    journal: std::sync::Mutex<std::collections::VecDeque<managed::Record>>,
    profile: Profile,
    origins: Vec<http::Destination>,
    stores: Semaphore,
    secrets: Vec<(String, zeroize::Zeroizing<String>)>,
    pub revoked: Arc<AtomicBool>,
}

impl Registry {
    pub fn new(
        profile: Profile,
        component: &[u8],
        domain: &str,
        sip: &[std::net::SocketAddr],
    ) -> Result<Arc<Self>> {
        profile.validate(component, domain, sip)?;
        Ok(Arc::new(Self {
            pools: profile
                .service
                .iter()
                .map(managed::Pool::new)
                .collect::<Result<_>>()?,
            journal: Default::default(),
            secrets: profile
                .guest_secrets
                .iter()
                .map(|(name, file)| {
                    let value = String::from_utf8(http::material(file, 256)?)
                        .map_err(|_| wasmtime::format_err!("invalid guest credential"))?;
                    if !value.bytes().all(|b| b.is_ascii_graphic()) {
                        bail!("invalid guest credential");
                    }
                    Ok((name.clone(), zeroize::Zeroizing::new(value)))
                })
                .collect::<Result<_>>()?,
            origins: profile
                .http
                .iter()
                .map(http::Destination::new)
                .collect::<Result<_>>()?,
            stores: Semaphore::new(profile.stores),
            profile,
            revoked: Arc::new(AtomicBool::new(false)),
        }))
    }

    pub fn revoked(&self) -> bool {
        self.revoked.load(Ordering::Acquire)
    }

    pub fn available(&self) -> usize {
        self.stores.available_permits()
    }
}

/// The owner sets cancellation. Effects are monotonic across traps and timeouts.
#[derive(Default)]
pub struct Control {
    correlation: Correlation,
    cancelled: AtomicBool,
    attempted: AtomicBool,
}
impl Control {
    pub fn observed(correlation: Correlation) -> Self {
        Self {
            correlation,
            ..Default::default()
        }
    }
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
    }
    pub fn attempted(&self) -> bool {
        self.attempted.load(Ordering::Acquire)
    }
}

struct Scope {
    registry: Arc<Registry>,
    control: Arc<Control>,
    deadline: Instant,
    remaining: AtomicUsize,
    attempts: AtomicUsize,
    active: AtomicBool,
}
impl Scope {
    fn live(&self) -> bool {
        self.active.load(Ordering::Acquire)
            && !self.registry.revoked()
            && !self.control.cancelled.load(Ordering::Acquire)
            && Instant::now() < self.deadline
    }
    fn spend(&self, n: usize) -> bool {
        self.live()
            && self
                .remaining
                .try_update(Ordering::AcqRel, Ordering::Acquire, |left| {
                    left.checked_sub(n)
                })
                .is_ok()
    }
    fn attempt(&self) -> bool {
        if !self.live() || self.attempts.fetch_add(1, Ordering::AcqRel) >= 4 {
            return false;
        }
        self.control.attempted.store(true, Ordering::Release);
        self.live()
    }
}
struct Hooks(Arc<Scope>);
pub(super) struct Session {
    table: ResourceTable,
    http: WasiHttpCtx,
    hooks: Hooks,
    // Fields drop in declaration order. Keep the gauge live until all
    // guest-owned resources (including any TCP sockets) are destroyed.
    _lease: StoreLease,
}
impl Drop for Session {
    fn drop(&mut self) {
        self.hooks.0.active.store(false, Ordering::Release);
    }
}
impl wasmtime_wasi_io::IoView for State {
    fn table(&mut self) -> &mut ResourceTable {
        &mut self.external.as_mut().expect("external linker").table
    }
}
impl WasiHttpView for State {
    fn http(&mut self) -> WasiHttpCtxView<'_> {
        let session = self.external.as_mut().expect("external linker");
        WasiHttpCtxView {
            table: &mut session.table,
            ctx: &mut session.http,
            hooks: &mut session.hooks,
        }
    }
}

/// Separate ABI entry point, never selected implicitly on import failure.
pub struct ExternalRuntime {
    pre: asynchronous::RouterPre<State>,
    _ticker: Ticker,
    pub registry: Arc<Registry>,
}

impl ExternalRuntime {
    pub fn compile(bytes: &[u8], registry: Arc<Registry>) -> Result<Self> {
        if bytes.len() > MAX_COMPONENT || !registry.profile.approved(bytes) || registry.revoked() {
            bail!("component not authorized");
        }
        let mut config = Config::new();
        config.consume_fuel(true).epoch_interruption(true);
        let engine = Engine::new(&config)?;
        let component = Component::new(&engine, bytes)?;
        for (name, _) in component.component_type().imports(&engine) {
            if name.starts_with("wasi:") && !name.ends_with("@0.2.12") {
                bail!("unsupported WASI version");
            }
        }
        let mut linker = Linker::new(&engine);
        Router::add_to_linker::<_, HasSelf<_>>(&mut linker, |state: &mut State| state)?;
        wasmtime_wasi_io::add_to_linker_async(&mut linker)?;
        if !registry.origins.is_empty() {
            wasmtime_wasi_http::p2::add_only_http_to_linker_async(&mut linker)?;
        }
        if !registry.profile.tcp.is_empty() {
            sockets::link(&mut linker, !registry.profile.dns.is_empty())?;
        }
        if !registry.pools.is_empty() {
            managed::link(&mut linker)?;
        }
        if !registry.secrets.is_empty() {
            linker.instance("wasi:cli/environment@0.2.12")?.func_wrap(
                "get-environment",
                |mut s, (): ()| {
                    let state = s.data_mut();
                    state.charge()?;
                    let scope = &state.external.as_ref().unwrap().hooks.0;
                    if !scope.live() {
                        bail!("inactive credential grant");
                    }
                    let values: Vec<_> = scope
                        .registry
                        .secrets
                        .iter()
                        .map(|(k, v)| (k.clone(), v.to_string()))
                        .collect();
                    state.bytes(values.iter().map(|(k, v)| k.len() + v.len()).sum())?;
                    Ok((values,))
                },
            )?;
            linker.instance("wasi:random/random@0.2.12")?.func_wrap(
                "get-random-bytes",
                |mut s, (n,): (u64,)| {
                    let state = s.data_mut();
                    state.charge()?;
                    if n > 256 || !state.external.as_ref().unwrap().hooks.0.live() {
                        bail!("invalid entropy request");
                    }
                    let mut data = vec![0; n as usize];
                    #[allow(deprecated)] // Same pinned provider as TLS.
                    tokio_rustls::rustls::crypto::ring::default_provider()
                        .secure_random
                        .fill(&mut data)
                        .map_err(|_| wasmtime::format_err!("entropy unavailable"))?;
                    Ok((data,))
                },
            )?;
        }
        let pre = asynchronous::RouterPre::new(linker.instantiate_pre(&component)?)?;
        Ok(Self {
            pre,
            _ticker: Ticker::start(engine)?,
            registry,
        })
    }

    fn store(
        &self,
        request: Request,
        control: Arc<Control>,
        deadline: Instant,
    ) -> Result<Store<State>> {
        let mut table = ResourceTable::new();
        table.set_max_capacity(48);
        let mut http = WasiHttpCtx::new();
        http.set_field_size_limit(8192);
        let scope = Arc::new(Scope {
            remaining: AtomicUsize::new(self.registry.profile.bytes),
            attempts: AtomicUsize::new(0),
            active: AtomicBool::new(false),
            registry: self.registry.clone(),
            control,
            deadline,
        });
        let state = State {
            external: Some(Box::new(Session {
                table,
                http,
                hooks: Hooks(scope),
                _lease: StoreLease::acquire(),
            })),
            limits: Limits {
                max_memory: MAX_MEMORY,
                ..Default::default()
            },
            request,
            calls: 0,
            copied: 0,
            edits: false,
            edit_rejected: false,
            active: false,
            clock_origin: Instant::now(),
        };
        let mut store = Store::new(self.pre.engine(), state);
        store.limiter(|state| &mut state.limits);
        store.set_fuel(self.registry.profile.fuel.unwrap_or(FUEL))?;
        store.fuel_async_yield_interval(Some(50_000))?;
        store.set_epoch_deadline(50);
        Ok(store)
    }

    /// Validate with a network-inactive Store before publishing a generation.
    pub fn validate(&self, init: &Initialization) -> Result<()> {
        if init_size(init) > MAX_INPUT {
            bail!("oversized initialization");
        }
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        rt.block_on(async {
            let mut store = self.store(empty_request(), Arc::default(), Instant::now())?;
            tokio::time::timeout(Duration::from_millis(500), async {
                let router = self.pre.instantiate_async(&mut store).await?;
                if router.call_initialize(&mut store, init).await?.is_err() {
                    bail!("invalid initialization");
                }
                Ok(())
            })
            .await?
        })
    }

    pub async fn invoke(
        &self,
        init: &Initialization,
        request: Request,
        control: Arc<Control>,
        native_deadline: Instant,
    ) -> Result<Decision, ProxyFailure> {
        self.invoke_event(init, request, control, native_deadline, None)
            .await
    }

    pub async fn invoke_event(
        &self,
        init: &Initialization,
        request: Request,
        control: Arc<Control>,
        native_deadline: Instant,
        mut completion: Option<Completion>,
    ) -> Result<Decision, ProxyFailure> {
        let initial = completion.is_none();
        let extra = completion
            .as_mut()
            .map(validate_completion)
            .transpose()
            .map_err(|_| ProxyFailure::Other)?
            .unwrap_or_default();
        let deadline = native_deadline
            .min(Instant::now() + Duration::from_millis(self.registry.profile.timeout_ms));
        if request.headers.len() > 256
            || request_size(&request)
                .saturating_add(init_size(init))
                .saturating_add(extra)
                > MAX_INPUT
            || self.registry.revoked()
            || control.cancelled.load(Ordering::Acquire)
            || Instant::now() >= deadline
        {
            return Err(ProxyFailure::Other);
        }
        let _permit = self
            .registry
            .stores
            .try_acquire()
            .map_err(|_| ProxyFailure::Other)?;
        let run = async {
            let mut store = self.store(request, control.clone(), deadline)?;
            let router = self.pre.instantiate_async(&mut store).await?;
            if router.call_initialize(&mut store, init).await?.is_err() {
                bail!("initialization rejected");
            }
            store.data_mut().active = true;
            store
                .data()
                .external
                .as_ref()
                .unwrap()
                .hooks
                .0
                .active
                .store(true, Ordering::Release);
            let proposal = match completion {
                Some(value) => {
                    router
                        .call_on_event(
                            &mut store,
                            Resource::new_borrow(0),
                            &Event::IoComplete(value),
                        )
                        .await
                }
                None => {
                    router
                        .call_on_request(&mut store, Resource::new_borrow(0))
                        .await
                }
            };
            match proposal {
                Ok(Ok(Decision::Suspend(job)))
                    if initial && !control.attempted() && self.registry.permits_defer(&job) =>
                {
                    Ok(Ok(Decision::Suspend(job)))
                }
                Err(e) if initial && is_guest_unreachable(&e) && !control.attempted() => {
                    Ok(Err(ProxyFailure::GuestTrap))
                }
                Ok(Ok(Decision::Relay(target))) if valid_relay(&target) => {
                    Ok(Ok(Decision::Relay(target)))
                }
                Ok(Ok(Decision::Respond(reply)))
                    if (200..=699).contains(&reply.status) && reply.reason.is_none() =>
                {
                    Ok(Ok(Decision::Respond(reply)))
                }
                _ => Ok(Err(ProxyFailure::Other)),
            }
        };
        let cancel = async {
            while !control.cancelled.load(Ordering::Acquire) && !self.registry.revoked() {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        };
        tokio::select! {
            biased;
            _ = cancel => Err(ProxyFailure::Other),
            _ = tokio::time::sleep_until(deadline.into()) => Err(ProxyFailure::Other),
            result = run => {
                if Instant::now()>=deadline || control.cancelled.load(Ordering::Acquire) || self.registry.revoked() {return Err(ProxyFailure::Other);}
                result.unwrap_or(Err(ProxyFailure::Other))
            }
        }
    }
}
