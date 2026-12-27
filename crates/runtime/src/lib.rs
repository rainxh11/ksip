//! Bounded Component Model host. Decisions require native validation before any effects.
use std::sync::mpsc::{self, Sender};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use wasmtime::component::{Component, Linker, Resource, ResourceType};
use wasmtime::{Config, Engine, ResourceLimiter, Store};
use wasmtime::{Result, bail};

mod deferred;
mod external;
pub use deferred::{Admission, Continuation, RegistrationEvent, Resolution, Trigger};

mod scoped;
pub use scoped::{ScopedGrants, ScopedRuntime};

mod bindings {
    wasmtime::component::bindgen!({
        path: "../../wit",
        world: "router",
        with: { "ksip:routing/host.context": super::Context },
        imports: { default: trappable },
    });
}
use bindings::Router;
pub use bindings::ksip::routing::types::{
    Completion, Decision, ErrorCode, Event, Header, HostError, HttpOperation, HttpOutcome,
    HttpResponse, Initialization, Metadata, Reply, Suspension, Target, Transport,
};
use bindings::ksip::routing::{host, types};

const MAX_COMPONENT: usize = 8 * 1024 * 1024;
const MAX_INPUT: usize = 64 * 1024;
const MAX_HOST_CALLS: u32 = 128;
const FUEL: u64 = 10_000_000;
const MAX_MEMORY: usize = 32 * 1024 * 1024;
const MAX_TABLE_ELEMENTS: usize = 10_000;
const TICK: Duration = Duration::from_millis(10);
const DEADLINE_TICKS: u64 = 10;

#[derive(Default)]
struct Limits {
    memory: usize,
    table: usize,
    max_memory: usize,
}
impl ResourceLimiter for Limits {
    fn memory_growing(
        &mut self,
        current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> Result<bool> {
        let delta = desired.saturating_sub(current);
        if maximum.is_some_and(|m| desired > m)
            || self.memory.saturating_add(delta) > self.max_memory
        {
            return Ok(false);
        }
        self.memory += delta;
        Ok(true)
    }
    fn table_growing(
        &mut self,
        current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> Result<bool> {
        let delta = desired.saturating_sub(current);
        if maximum.is_some_and(|m| desired > m)
            || self.table.saturating_add(delta) > MAX_TABLE_ELEMENTS
        {
            return Ok(false);
        }
        self.table += delta;
        Ok(true)
    }
    fn instances(&self) -> usize {
        20
    }
    fn memories(&self) -> usize {
        20
    }
    fn tables(&self) -> usize {
        20
    }
}

struct Ticker {
    stop: Sender<()>,
    thread: Option<JoinHandle<()>>,
}
impl Ticker {
    fn start(engine: Engine) -> Result<Self> {
        let (stop, rx) = mpsc::channel();
        let thread = thread::Builder::new()
            .name("ksip-wasm-epoch".into())
            .spawn(move || {
                while rx.recv_timeout(TICK) == Err(mpsc::RecvTimeoutError::Timeout) {
                    engine.increment_epoch();
                }
            })?;
        Ok(Self {
            stop,
            thread: Some(thread),
        })
    }
}
impl Drop for Ticker {
    fn drop(&mut self) {
        let _ = self.stop.send(());
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Opaque, invocation-scoped WIT context.
pub struct Context;

/// Snapshot available to the guest; values are owned by this invocation.
pub struct Request {
    pub metadata: Metadata,
    pub headers: Vec<Header>,
    pub body: Vec<u8>,
}

struct State {
    external: Option<Box<external::Session>>,
    limits: Limits,
    request: Request,
    calls: u32,
    copied: usize,
    edits: bool,
    edit_rejected: bool,
    active: bool,
    clock_origin: Instant,
}

impl State {
    fn charge(&mut self) -> Result<()> {
        self.calls += 1;
        if self.calls > MAX_HOST_CALLS {
            bail!("host call limit exceeded");
        }
        Ok(())
    }
    fn bytes(&mut self, size: usize) -> Result<()> {
        self.copied = self.copied.saturating_add(size);
        if self.copied > MAX_INPUT {
            bail!("host copy limit exceeded");
        }
        Ok(())
    }
    fn check(&mut self, ctx: Resource<Context>) -> Result<()> {
        if !self.active || ctx.rep() != 0 {
            bail!("invalid context resource");
        }
        self.charge()
    }
}

impl types::Host for State {}

impl host::Host for State {
    fn log(&mut self, _level: String, _message: String) -> Result<Result<(), types::HostError>> {
        self.charge()?;
        self.bytes(_level.len().saturating_add(_message.len()))?;
        Ok(Err(unsupported()))
    }
}

fn unsupported() -> types::HostError {
    types::HostError {
        code: types::ErrorCode::Unsupported,
        detail: "unsupported in phase zero".into(),
    }
}

impl host::HostContext for State {
    fn request_metadata(
        &mut self,
        ctx: Resource<Context>,
    ) -> Result<Result<Metadata, types::HostError>> {
        self.check(ctx)?;
        let m = &self.request.metadata;
        let size = m.method.len()
            + m.request_uri.len()
            + m.source_address.len()
            + m.listener.len()
            + m.transaction_id.as_ref().map_or(0, String::len);
        self.bytes(size)?;
        Ok(Ok(self.request.metadata.clone()))
    }
    fn headers(
        &mut self,
        ctx: Resource<Context>,
        name: String,
    ) -> Result<Result<Vec<Header>, types::HostError>> {
        self.check(ctx)?;
        if sensitive_header(&name) {
            self.bytes(name.len())?;
            return Ok(Err(host_error(ErrorCode::Unauthorized)));
        }
        let size = self
            .request
            .headers
            .iter()
            .filter(|h| h.name.eq_ignore_ascii_case(&name))
            .fold(name.len(), |n, h| {
                n.saturating_add(h.name.len()).saturating_add(h.value.len())
            });
        self.bytes(size)?;
        Ok(Ok(self
            .request
            .headers
            .iter()
            .filter(|h| h.name.eq_ignore_ascii_case(&name))
            .cloned()
            .collect()))
    }
    fn body(&mut self, ctx: Resource<Context>) -> Result<Result<Vec<u8>, types::HostError>> {
        self.check(ctx)?;
        self.bytes(self.request.body.len())?;
        Ok(Ok(self.request.body.clone()))
    }
    fn set_request_uri(
        &mut self,
        ctx: Resource<Context>,
        uri: String,
    ) -> Result<Result<(), types::HostError>> {
        self.check(ctx)?;
        self.bytes(uri.len())?;
        if !self.edits {
            self.edit_rejected = true;
            return Ok(Err(host_error(ErrorCode::Unauthorized)));
        }
        if uri.len() > 2048
            || !(uri.starts_with("sip:") || uri.starts_with("sips:"))
            || uri.bytes().any(|b| b <= 32 || b >= 127)
            || !ksip_sip::valid_uri(&uri, &self.request.metadata.method)
        {
            self.edit_rejected = true;
            return Ok(Err(host_error(ErrorCode::InvalidInput)));
        }
        let size = request_size(&self.request)
            .saturating_sub(self.request.metadata.request_uri.len())
            .saturating_add(uri.len());
        if size > MAX_INPUT {
            self.edit_rejected = true;
            return Ok(Err(host_error(ErrorCode::LimitExceeded)));
        }
        self.request.metadata.request_uri = uri;
        Ok(Ok(()))
    }
    fn append_header(
        &mut self,
        ctx: Resource<Context>,
        value: Header,
    ) -> Result<Result<(), types::HostError>> {
        self.check(ctx)?;
        self.bytes(value.name.len().saturating_add(value.value.len()))?;
        if !self.edits || protected(&value.name) {
            self.edit_rejected = true;
            return Ok(Err(host_error(ErrorCode::Unauthorized)));
        }
        if !header_name(&value.name)
            || value
                .value
                .iter()
                .any(|b| (*b < 32 && *b != b'\t') || *b == 127)
        {
            self.edit_rejected = true;
            return Ok(Err(host_error(ErrorCode::InvalidInput)));
        }
        if self.request.headers.len() >= 256
            || request_size(&self.request)
                .saturating_add(value.name.len())
                .saturating_add(value.value.len())
                > MAX_INPUT
        {
            self.edit_rejected = true;
            return Ok(Err(host_error(ErrorCode::LimitExceeded)));
        }
        self.request.headers.push(value);
        Ok(Ok(()))
    }
    fn remove_header(
        &mut self,
        ctx: Resource<Context>,
        name: String,
    ) -> Result<Result<(), types::HostError>> {
        self.check(ctx)?;
        self.bytes(name.len())?;
        if !self.edits || protected(&name) {
            self.edit_rejected = true;
            return Ok(Err(host_error(ErrorCode::Unauthorized)));
        }
        if !header_name(&name) {
            self.edit_rejected = true;
            return Ok(Err(host_error(ErrorCode::InvalidInput)));
        }
        self.request
            .headers
            .retain(|h| !h.name.eq_ignore_ascii_case(&name));
        Ok(Ok(()))
    }
    fn drop(&mut self, _rep: Resource<Context>) -> Result<()> {
        Ok(())
    }
}

fn host_error(code: ErrorCode) -> types::HostError {
    types::HostError {
        code,
        detail: "operation denied".into(),
    }
}
fn sanitize_error(error: types::HostError) -> types::HostError {
    types::HostError {
        code: error.code,
        detail: "guest returned an error".into(),
    }
}
fn header_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 256
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-.!%*_+`'~".contains(&b))
}
fn sensitive_header(name: &str) -> bool {
    [
        "authorization",
        "proxy-authorization",
        "www-authenticate",
        "proxy-authenticate",
        "authentication-info",
        "proxy-authentication-info",
    ]
    .iter()
    .any(|n| name.eq_ignore_ascii_case(n))
}
fn protected(name: &str) -> bool {
    sensitive_header(name)
        || [
            "via",
            "v",
            "from",
            "f",
            "to",
            "t",
            "call-id",
            "i",
            "cseq",
            "max-forwards",
            "content-length",
            "l",
            "route",
            "record-route",
            "contact",
            "m",
            "authorization",
            "proxy-authorization",
            "www-authenticate",
            "proxy-authenticate",
            "content-type",
            "c",
        ]
        .iter()
        .any(|n| name.eq_ignore_ascii_case(n))
}
fn request_size(request: &Request) -> usize {
    let m = &request.metadata;
    [
        m.method.len(),
        m.request_uri.len(),
        m.source_address.len(),
        m.listener.len(),
        m.transaction_id.as_ref().map_or(0, String::len),
        request.body.len(),
    ]
    .into_iter()
    .chain(
        request
            .headers
            .iter()
            .flat_map(|h| [h.name.len(), h.value.len()]),
    )
    .fold(0usize, usize::saturating_add)
}
fn valid_relay(target: &Target) -> bool {
    let uri = &target.uri;
    target.listener.is_none()
        && uri.len() <= 2048
        && (uri.starts_with("sip:") || uri.starts_with("sips:"))
        && uri.bytes().all(|b| b > 32 && b < 127)
        && ksip_sip::valid_uri(uri, "OPTIONS")
}
fn valid_suspension(suspension: &Suspension) -> bool {
    let op = &suspension.operation;
    let Some(user) = op.path.strip_prefix("/route/") else {
        return false;
    };
    matches!(
        op.service.as_str(),
        "route-rest" | "route-postgres" | "route-mariadb"
    ) && op.method == "GET"
        && !user.is_empty()
        && user.len() <= 16
        && user.bytes().all(|b| b.is_ascii_digit())
        && op.headers.is_empty()
        && op.body.is_empty()
        && (1..=2000).contains(&op.timeout_ms)
        && suspension.continuation.len() <= 256
}
fn validate_completion(completion: &mut Completion) -> Result<usize> {
    if completion.operation_id.is_empty()
        || completion.operation_id.len() > 64
        || !completion
            .operation_id
            .bytes()
            .all(|b| (33..=126).contains(&b))
        || completion.continuation.len() > 256
    {
        bail!("invalid completion");
    }
    let size = match &mut completion.outcome {
        HttpOutcome::Success(response) => {
            if !(100..=599).contains(&response.status) || response.body.len() > 1024 {
                bail!("invalid completion result");
            }
            response.body.len()
        }
        HttpOutcome::Failure(error) => {
            if error.detail.len() > 1024 {
                bail!("invalid completion result");
            }
            let size = error.detail.len().max("service operation failed".len());
            error.detail = "service operation failed".into();
            size
        }
    };
    Ok(completion
        .operation_id
        .len()
        .saturating_add(completion.continuation.len())
        .saturating_add(size))
}
fn init_size(init: &Initialization) -> usize {
    init.config_json
        .len()
        .saturating_add(init.config_digest.len())
}
fn empty_request() -> Request {
    Request {
        metadata: Metadata {
            method: String::new(),
            request_uri: String::new(),
            source_address: String::new(),
            listener: String::new(),
            protocol: Transport::Udp,
            transaction_id: None,
            revision: 0,
        },
        headers: vec![],
        body: vec![],
    }
}

// The C# profiles declare only the names required by the component.
// Subscription and wall-clock imports are present solely to satisfy linking and trap if called.
struct Pollable;
fn add_diagnostic_clocks(linker: &mut Linker<State>) -> Result<()> {
    let mut poll = linker.instance("wasi:io/poll@0.2.12")?;
    poll.resource(
        "pollable",
        ResourceType::host::<Pollable>(),
        |_store, _rep| bail!("poll is unavailable"),
    )?;
    let mut monotonic = linker.instance("wasi:clocks/monotonic-clock@0.2.12")?;
    monotonic.func_wrap("now", |mut store, (): ()| {
        store.data_mut().charge()?;
        let nanos = store
            .data()
            .clock_origin
            .elapsed()
            .as_nanos()
            .min(u64::MAX as u128) as u64;
        Ok((nanos,))
    })?;
    monotonic.func_wrap("resolution", |mut store, (): ()| {
        store.data_mut().charge()?;
        Ok((1_000_000u64,))
    })?;
    for name in ["subscribe-instant", "subscribe-duration"] {
        monotonic.func_new(name, |mut store, _, _, _| {
            store.data_mut().charge()?;
            bail!("poll is unavailable")
        })?;
    }
    let mut wall = linker.instance("wasi:clocks/wall-clock@0.2.12")?;
    wall.func_new("now", |mut store, _, _, _| {
        store.data_mut().charge()?;
        bail!("wall clock is unavailable")
    })?;
    Ok(())
}

/// Failures eligible for consideration by the native recovery policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyFailure {
    GuestTrap,
    Other,
}
fn is_guest_unreachable(error: &wasmtime::Error) -> bool {
    matches!(
        error.downcast_ref::<wasmtime::Trap>(),
        Some(wasmtime::Trap::UnreachableCodeReached)
    )
}
/// One invocation's result. Non-relay decisions never expose staged edits.
pub enum ProxyProposal {
    Relay { target: Target, request: Request },
    Decision(Decision),
}
struct InvocationFailure {
    error: wasmtime::Error,
    request_trap: bool,
}
impl From<wasmtime::Error> for InvocationFailure {
    fn from(error: wasmtime::Error) -> Self {
        Self {
            error,
            request_trap: false,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Profile {
    Strict,
    CsharpDiagnostic,
    CsharpProxy,
    CsharpAccess,
}

impl Profile {
    fn permits_invocation(
        self,
        edits: bool,
        services: bool,
        relay: bool,
        protocol: Transport,
    ) -> bool {
        match self {
            Self::Strict => true,
            Self::CsharpDiagnostic => !edits && !services && !relay,
            Self::CsharpProxy => {
                !edits && !services && (!relay || matches!(protocol, Transport::Udp))
            }
            Self::CsharpAccess => {
                !edits
                    && !services
                    && matches!(protocol, Transport::Udp | Transport::Ws | Transport::Wss)
            }
        }
    }
}

/// A compiled but unprivileged router component.
pub struct Runtime {
    engine: Engine,
    pre: bindings::RouterPre<State>,
    deferred: Option<deferred::bindings::DeferredPolicyIndices>,
    late_fork: Option<wasmtime::component::ComponentExportIndex>,
    live_fork: Option<wasmtime::component::ComponentExportIndex>,
    _ticker: Ticker,
    profile: Profile,
}

impl Runtime {
    /// Compile and validate the component imports and exports.
    pub fn compile(bytes: &[u8]) -> Result<Self> {
        Self::compile_profile(bytes, Profile::Strict)
    }

    /// Opt in to a diagnostic C# profile with a bounded monotonic clock only.
    /// Wall-clock and poll operations trap; no filesystem, network or environment is linked.
    pub fn compile_csharp_diagnostic(bytes: &[u8]) -> Result<Self> {
        Self::compile_profile(bytes, Profile::CsharpDiagnostic)
    }

    /// Allow read-only C# policy to propose UDP relay targets for native validation.
    /// This shares the diagnostic clock linker and grants no additional imports.
    pub fn compile_csharp_proxy(bytes: &[u8]) -> Result<Self> {
        Self::compile_profile(bytes, Profile::CsharpProxy)
    }

    /// Opt in to read-only C# access policy and typed deferred/fork exports.
    /// Relay proposals still require native authorization and transaction checks.
    /// This uses the diagnostic clock linker and grants no additional imports.
    pub fn compile_csharp_access(bytes: &[u8]) -> Result<Self> {
        Self::compile_profile(bytes, Profile::CsharpAccess)
    }

    fn compile_profile(bytes: &[u8], profile: Profile) -> Result<Self> {
        if bytes.len() > MAX_COMPONENT {
            bail!("component too large");
        }
        let mut config = Config::new();
        config.consume_fuel(true);
        config.epoch_interruption(true);
        let engine = Engine::new(&config)?;
        let component = Component::new(&engine, bytes)?;
        let mut linker = Linker::new(&engine);
        Router::add_to_linker::<_, wasmtime::component::HasSelf<_>>(
            &mut linker,
            |state: &mut State| state,
        )?;
        if profile != Profile::Strict {
            add_diagnostic_clocks(&mut linker)?;
        }
        let pre = linker.instantiate_pre(&component)?;
        let (deferred, late_fork, live_fork) =
            deferred::inspect(&component, &engine, &pre, profile)?;
        let pre = bindings::RouterPre::new(pre)?;
        let ticker = Ticker::start(engine.clone())?;
        Ok(Self {
            engine,
            pre,
            deferred,
            late_fork,
            live_fork,
            _ticker: ticker,
            profile,
        })
    }

    fn store(&self, request: Request, edits: bool) -> Result<Store<State>> {
        let csharp = self.profile != Profile::Strict;
        let mut store = Store::new(
            &self.engine,
            State {
                external: None,
                limits: Limits {
                    max_memory: if csharp {
                        128 * 1024 * 1024
                    } else {
                        MAX_MEMORY
                    },
                    ..Limits::default()
                },
                request,
                calls: 0,
                copied: 0,
                edits,
                edit_rejected: false,
                active: false,
                clock_origin: Instant::now(),
            },
        );
        store.limiter(|s| &mut s.limits);
        store.set_fuel(if csharp { 100_000_000 } else { FUEL })?;
        store.set_epoch_deadline(if csharp { 50 } else { DEADLINE_TICKS });
        Ok(store)
    }

    /// Initialize a fresh isolated instance, without granting request resources.
    pub fn validate(
        &self,
        initialization: &Initialization,
    ) -> Result<Result<(), types::HostError>> {
        if init_size(initialization) > MAX_INPUT {
            bail!("initialization input too large");
        }
        let mut store = self.store(empty_request(), false)?;
        let router = self.pre.instantiate(&mut store)?;
        let result = router.call_initialize(&mut store, initialization)?;
        if matches!(&result, Err(e) if e.detail.len() > 1024) {
            bail!("guest error detail too large");
        }
        Ok(result.map_err(sanitize_error))
    }

    /// Execute with mutations denied. Runtime traps and guest errors remain distinct.
    pub fn invoke(
        &self,
        initialization: &Initialization,
        request: Request,
    ) -> Result<Result<Decision, types::HostError>> {
        self.invoke_inner(initialization, request, false, false)
    }

    /// Permit safe invocation-private edits; edits are discarded when this call ends.
    pub fn invoke_with_edits(
        &self,
        initialization: &Initialization,
        request: Request,
    ) -> Result<Result<Decision, types::HostError>> {
        self.invoke_inner(initialization, request, true, false)
    }

    /// Permit a structurally valid SIP relay proposal for native authorization.
    /// This grants no I/O or authority to send, and does not permit edits.
    pub fn invoke_for_proxy(
        &self,
        initialization: &Initialization,
        request: Request,
    ) -> Result<Result<Decision, types::HostError>> {
        self.invoke_inner(initialization, request, false, true)
    }

    /// Return a private edited snapshot only after a native policy authorizes both
    /// the request URI and relay target. No network effect occurs here. The caller
    /// must still enforce transaction revision and commit ordering.
    pub fn propose_edited_relay(
        &self,
        initialization: &Initialization,
        request: Request,
        authorize: impl FnOnce(&str, &Target) -> bool,
    ) -> Result<Result<(Target, Request), HostError>> {
        let (decision, edited, edit_rejected) = self
            .invoke_dispatch(initialization, request, true, true, false, None, 0)
            .map_err(|failure| failure.error)?;
        if edit_rejected {
            return Ok(Err(host_error(ErrorCode::InvalidInput)));
        }
        match decision {
            Ok(Decision::Relay(target)) if authorize(&edited.metadata.request_uri, &target) => {
                Ok(Ok((target, edited)))
            }
            Ok(Decision::Relay(_)) => Ok(Err(host_error(ErrorCode::Unauthorized))),
            Ok(_) => Ok(Err(host_error(ErrorCode::InvalidPhase))),
            Err(error) => Ok(Err(error)),
        }
    }

    /// Evaluate once for a native proxy. Successful relay edits are returned only
    /// after `authorize` approves both URI and target. Valid non-relay decisions
    /// retain their original semantics and discard all edits. A rejected edit
    /// invalidates every decision, including a reply or drop. The authorization
    /// callback must be side-effect-free. Native code still owns transaction
    /// revision checks, serialization and all network effects.
    pub fn invoke_for_proxy_with_staged_edits(
        &self,
        initialization: &Initialization,
        request: Request,
        authorize: impl FnOnce(&str, &Target) -> bool,
    ) -> std::result::Result<Result<ProxyProposal, HostError>, ProxyFailure> {
        let (decision, edited, edit_rejected) = self
            .invoke_dispatch(initialization, request, true, true, false, None, 0)
            .map_err(|failure| {
                if failure.request_trap {
                    ProxyFailure::GuestTrap
                } else {
                    ProxyFailure::Other
                }
            })?;
        if edit_rejected {
            return Ok(Err(host_error(ErrorCode::InvalidInput)));
        }
        match decision {
            Ok(Decision::Relay(target)) if authorize(&edited.metadata.request_uri, &target) => {
                Ok(Ok(ProxyProposal::Relay {
                    target,
                    request: edited,
                }))
            }
            Ok(Decision::Relay(_)) => Ok(Err(host_error(ErrorCode::Unauthorized))),
            Ok(other) => Ok(Ok(ProxyProposal::Decision(other))),
            Err(error) => Ok(Err(error)),
        }
    }

    /// Classify only a guest unreachable during request dispatch as potentially recoverable.
    pub fn invoke_for_recovery_check(
        &self,
        initialization: &Initialization,
        request: Request,
    ) -> std::result::Result<Result<Decision, types::HostError>, ProxyFailure> {
        self.invoke_inner_detailed(initialization, request, false, true)
            .map_err(|failure| {
                if failure.request_trap {
                    ProxyFailure::GuestTrap
                } else {
                    ProxyFailure::Other
                }
            })
    }

    /// Dispatch an initial event or a bounded completion in a fresh isolated store.
    /// This API grants no service I/O: the native host must validate, authorize,
    /// journal and dispatch the returned operation, and pin generation/revision.
    pub fn invoke_for_services(
        &self,
        initialization: &Initialization,
        request: Request,
        mut completion: Option<Completion>,
    ) -> Result<Result<Decision, HostError>> {
        let completion_size = match completion.as_mut() {
            Some(value) => validate_completion(value)?,
            None => 0,
        };
        self.invoke_dispatch(
            initialization,
            request,
            false,
            true,
            true,
            completion,
            completion_size,
        )
        .map(|(decision, _, _)| decision)
        .map_err(|failure| failure.error)
    }

    fn invoke_inner(
        &self,
        initialization: &Initialization,
        request: Request,
        edits: bool,
        allow_relay: bool,
    ) -> Result<Result<Decision, types::HostError>> {
        self.invoke_inner_detailed(initialization, request, edits, allow_relay)
            .map_err(|failure| failure.error)
    }
    fn invoke_inner_detailed(
        &self,
        initialization: &Initialization,
        request: Request,
        edits: bool,
        allow_relay: bool,
    ) -> std::result::Result<Result<Decision, types::HostError>, InvocationFailure> {
        self.invoke_dispatch(initialization, request, edits, allow_relay, false, None, 0)
            .map(|(decision, _, _)| decision)
    }
    #[allow(clippy::too_many_arguments)] // Explicitly separate capability, event and bounded input size.
    fn invoke_dispatch(
        &self,
        initialization: &Initialization,
        request: Request,
        edits: bool,
        allow_relay: bool,
        services: bool,
        completion: Option<Completion>,
        completion_size: usize,
    ) -> std::result::Result<(Result<Decision, types::HostError>, Request, bool), InvocationFailure>
    {
        if !self
            .profile
            .permits_invocation(edits, services, allow_relay, request.metadata.protocol)
        {
            return Err(wasmtime::format_err!("unsupported C# invocation capability").into());
        }
        if request.headers.len() > 256
            || request_size(&request)
                .saturating_add(init_size(initialization))
                .saturating_add(completion_size)
                > MAX_INPUT
        {
            return Err(wasmtime::format_err!("invocation input too large").into());
        }
        let mut store = self.store(request, edits)?;
        let router = self.pre.instantiate(&mut store)?;
        if let Err(error) = router.call_initialize(&mut store, initialization)? {
            if error.detail.len() > 1024 {
                return Err(wasmtime::format_err!("guest error detail too large").into());
            }
            return Ok((Err(sanitize_error(error)), store.into_data().request, false));
        }
        store.data_mut().active = true;
        let initial = completion.is_none();
        let decision = match completion {
            Some(value) => router.call_on_event(
                &mut store,
                Resource::new_borrow(0),
                &Event::IoComplete(value),
            ),
            None => router.call_on_request(&mut store, Resource::new_borrow(0)),
        }
        .map_err(|error| {
            let request_trap = is_guest_unreachable(&error);
            InvocationFailure {
                error,
                request_trap,
            }
        })?;
        match &decision {
            Ok(Decision::Respond(reply)) => {
                if store.data().request.metadata.method == "ACK"
                    || !(200..=699).contains(&reply.status)
                    || reply.reason.as_ref().is_some_and(|r| {
                        r.len() > 256 || r.bytes().any(|b| (b < 32 && b != b'\t') || b == 127)
                    })
                {
                    return Err(wasmtime::format_err!("invalid guest reply").into());
                }
            }
            Ok(Decision::Relay(target)) if allow_relay && valid_relay(target) => {}
            Ok(Decision::Suspend(value)) if services && initial && valid_suspension(value) => {}
            Ok(Decision::Relay(_) | Decision::Suspend(_) | Decision::ContinueNative) => {
                return Err(wasmtime::format_err!("unsupported guest decision").into());
            }
            Err(e) if e.detail.len() > 1024 => {
                return Err(wasmtime::format_err!("guest error detail too large").into());
            }
            _ => {}
        }
        store.data_mut().active = false;
        let state = store.into_data();
        Ok((
            decision.map_err(sanitize_error),
            state.request,
            state.edit_rejected,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(super) fn state() -> State {
        State {
            external: None,
            limits: Limits {
                max_memory: MAX_MEMORY,
                ..Limits::default()
            },
            request: Request {
                metadata: Metadata {
                    method: "OPTIONS".into(),
                    request_uri: "sip:test.invalid".into(),
                    source_address: "127.0.0.1".into(),
                    listener: "test".into(),
                    protocol: Transport::Udp,
                    transaction_id: None,
                    revision: 0,
                },
                headers: vec![],
                body: vec![],
            },
            calls: 0,
            copied: 0,
            edits: true,
            edit_rejected: false,
            active: true,
            clock_origin: Instant::now(),
        }
    }

    #[test]
    fn csharp_access_invocations_are_read_only_and_transport_aware() {
        for protocol in [
            Transport::Udp,
            Transport::Tcp,
            Transport::Tls,
            Transport::Ws,
            Transport::Wss,
        ] {
            let allowed = matches!(protocol, Transport::Udp | Transport::Ws | Transport::Wss);
            assert_eq!(
                Profile::CsharpAccess.permits_invocation(false, false, true, protocol),
                allowed
            );
            assert_eq!(
                Profile::CsharpAccess.permits_invocation(false, false, false, protocol),
                allowed
            );
            assert!(!Profile::CsharpAccess.permits_invocation(true, false, true, protocol));
            assert!(!Profile::CsharpAccess.permits_invocation(false, true, true, protocol));
            assert!(!Profile::CsharpDiagnostic.permits_invocation(false, false, true, protocol));
            assert_eq!(
                Profile::CsharpProxy.permits_invocation(false, false, true, protocol),
                matches!(protocol, Transport::Udp)
            );
        }
    }

    #[test]
    fn context_and_call_limits_are_enforced() {
        let mut state = state();
        assert!(state.check(Resource::new_borrow(1)).is_err());
        for _ in 0..MAX_HOST_CALLS {
            assert!(state.check(Resource::new_borrow(0)).is_ok());
        }
        assert!(state.check(Resource::new_borrow(0)).is_err());
    }

    #[test]
    fn overlay_is_private_bounded_and_denies_protected_edits() {
        use host::HostContext;
        fn ctx() -> Resource<Context> {
            Resource::new_borrow(0)
        }
        let mut state = state();
        let header = Header {
            name: "X-Test".into(),
            value: b"yes".to_vec(),
        };
        assert!(state.append_header(ctx(), header).unwrap().is_ok());
        let found = state.headers(ctx(), "x-test".into()).unwrap().unwrap();
        assert_eq!(found[0].value, b"yes");
        assert!(
            state
                .set_request_uri(ctx(), "sip:new.invalid".into())
                .unwrap()
                .is_ok()
        );
        assert_eq!(
            state.request_metadata(ctx()).unwrap().unwrap().request_uri,
            "sip:new.invalid"
        );
        for uri in ["sip:", "sip:host:bad", "sip:@host", "sip:host\r\nX: y"] {
            assert!(matches!(
                state
                    .set_request_uri(ctx(), uri.into())
                    .unwrap()
                    .unwrap_err()
                    .code,
                ErrorCode::InvalidInput
            ));
        }
        assert_eq!(
            state.request_metadata(ctx()).unwrap().unwrap().request_uri,
            "sip:new.invalid"
        );
        for name in ["Via", "v", "Content-Length", "l", "Authorization"] {
            let error = state
                .append_header(
                    ctx(),
                    Header {
                        name: name.into(),
                        value: b"bad".to_vec(),
                    },
                )
                .unwrap()
                .unwrap_err();
            assert!(matches!(error.code, ErrorCode::Unauthorized));
        }
        let error = state
            .append_header(
                ctx(),
                Header {
                    name: "X-Test".into(),
                    value: b"bad\r\nInjected: x".to_vec(),
                },
            )
            .unwrap()
            .unwrap_err();
        assert!(matches!(error.code, ErrorCode::InvalidInput));
        assert!(state.remove_header(ctx(), "X-TEST".into()).unwrap().is_ok());
        assert!(
            state
                .headers(ctx(), "x-test".into())
                .unwrap()
                .unwrap()
                .is_empty()
        );
        let clean = self::state();
        assert_eq!(clean.request.metadata.request_uri, "sip:test.invalid");
        assert!(clean.request.headers.is_empty());
        state.active = false;
        assert!(state.request_metadata(ctx()).is_err());
        let mut denied = self::state();
        denied.edits = false;
        assert!(matches!(
            denied
                .append_header(
                    ctx(),
                    Header {
                        name: "X-Test".into(),
                        value: vec![]
                    }
                )
                .unwrap()
                .unwrap_err()
                .code,
            ErrorCode::Unauthorized
        ));
    }

    #[test]
    fn aggregate_memory_and_copy_budget_are_bounded() {
        let mut limits = Limits {
            max_memory: MAX_MEMORY,
            ..Limits::default()
        };
        assert!(limits.memory_growing(0, MAX_MEMORY / 2, None).unwrap());
        assert!(!limits.memory_growing(0, MAX_MEMORY / 2 + 1, None).unwrap());
        let mut state = state();
        assert!(state.bytes(MAX_INPUT).is_ok());
        assert!(state.bytes(1).is_err());
    }

    #[test]
    fn epoch_interrupts_loop_and_runtime_is_thread_safe() {
        fn send_sync<T: Send + Sync>() {}
        send_sync::<Runtime>();
        send_sync::<Initialization>();
        let mut config = Config::new();
        config.epoch_interruption(true);
        let engine = Engine::new(&config).unwrap();
        let _ticker = Ticker::start(engine.clone()).unwrap();
        let binary = wat::parse_str("(module (func (export \"spin\") (loop br 0)))").unwrap();
        let module = wasmtime::Module::new(&engine, binary).unwrap();
        let mut store = Store::new(&engine, ());
        store.set_epoch_deadline(2);
        let instance = wasmtime::Instance::new(&mut store, &module, &[]).unwrap();
        let spin = instance
            .get_typed_func::<(), ()>(&mut store, "spin")
            .unwrap();
        let started = std::time::Instant::now();
        let error = spin.call(&mut store, ()).unwrap_err();
        assert!(matches!(
            error.downcast_ref::<wasmtime::Trap>(),
            Some(wasmtime::Trap::Interrupt)
        ));
        assert!(!is_guest_unreachable(&error));
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn fuel_exhaustion_is_not_guest_unreachable() {
        let mut config = Config::new();
        config.consume_fuel(true);
        let engine = Engine::new(&config).unwrap();
        let binary = wat::parse_str("(module (func (export \"spin\") (loop br 0)))").unwrap();
        let module = wasmtime::Module::new(&engine, binary).unwrap();
        let mut store = Store::new(&engine, ());
        store.set_fuel(100).unwrap();
        let instance = wasmtime::Instance::new(&mut store, &module, &[]).unwrap();
        let spin = instance
            .get_typed_func::<(), ()>(&mut store, "spin")
            .unwrap();
        let error = spin.call(&mut store, ()).unwrap_err();
        assert!(matches!(
            error.downcast_ref::<wasmtime::Trap>(),
            Some(wasmtime::Trap::OutOfFuel)
        ));
        assert!(!is_guest_unreachable(&error));
    }

    #[test]
    fn relay_requires_supported_uri_and_no_listener() {
        let target = |uri: &str, listener: Option<&str>| Target {
            uri: uri.into(),
            listener: listener.map(str::to_owned),
        };
        assert!(valid_relay(&target("sip:alice@example.invalid:5060", None)));
        assert!(valid_relay(&target("sips:[::1]", None)));
        for uri in [
            "sip:",
            "sip:host:bad",
            "sip:@host",
            "sip:host\r\nInjected: yes",
            "http://host",
            "*",
        ] {
            assert!(!valid_relay(&target(uri, None)));
        }
        assert!(!valid_relay(&target("sip:example.invalid", Some("udp"))));
    }

    #[test]
    fn diagnostic_profile_denies_wall_poll_and_unrelated_imports() {
        fn test_component(interface: &str, function: &str) -> Vec<u8> {
            let wat = format!(
                r#"(component
                (type $t (func))
                (import "{interface}" (instance $i (export "{function}" (func (type $t)))))
                (alias export $i "{function}" (func $f))
                (core func $lowered (canon lower (func $f)))
                (core module $m (import "" "f" (func $f)) (func (export "run") call $f))
                (core instance $imports (export "f" (func $lowered)))
                (core instance $inst (instantiate $m (with "" (instance $imports))))
                (func $run (type $t) (canon lift (core func $inst "run")))
                (export "run" (func $run)))"#
            );
            wat::parse_str(wat).unwrap()
        }
        let engine = Engine::default();
        for (interface, function) in [
            ("wasi:clocks/wall-clock@0.2.12", "now"),
            ("wasi:clocks/monotonic-clock@0.2.12", "subscribe-instant"),
            ("wasi:clocks/monotonic-clock@0.2.12", "subscribe-duration"),
        ] {
            let component = Component::new(&engine, test_component(interface, function)).unwrap();
            let mut linker = Linker::new(&engine);
            add_diagnostic_clocks(&mut linker).unwrap();
            let mut store = Store::new(&engine, state());
            let instance = linker.instantiate(&mut store, &component).unwrap();
            let run = instance
                .get_typed_func::<(), ()>(&mut store, "run")
                .unwrap();
            assert!(run.call(&mut store, ()).is_err());
        }
        for interface in [
            "wasi:filesystem/types@0.2.12",
            "wasi:cli/environment@0.2.12",
            "wasi:sockets/network@0.2.12",
            "wasi:io/poll@0.2.12",
        ] {
            let component =
                Component::new(&engine, test_component(interface, "forbidden")).unwrap();
            let mut linker = Linker::new(&engine);
            add_diagnostic_clocks(&mut linker).unwrap();
            assert!(linker.instantiate_pre(&component).is_err());
        }
    }

    #[test]
    fn diagnostic_monotonic_clock_is_charged_and_monotonic() {
        let engine = Engine::default();
        let component = Component::new(&engine, wat::parse_str(r#"(component
            (type $t (func (result u64)))
            (import "wasi:clocks/monotonic-clock@0.2.12" (instance $i (export "now" (func (type $t)))))
            (alias export $i "now" (func $now))
            (core func $lowered (canon lower (func $now)))
            (core module $m (import "" "f" (func $f (result i64))) (func (export "now") (result i64) call $f))
            (core instance $imports (export "f" (func $lowered)))
            (core instance $inst (instantiate $m (with "" (instance $imports))))
            (func $call (type $t) (canon lift (core func $inst "now")))
            (export "now" (func $call)))"#).unwrap()).unwrap();
        let mut linker = Linker::new(&engine);
        add_diagnostic_clocks(&mut linker).unwrap();
        let mut store = Store::new(&engine, state());
        let instance = linker.instantiate(&mut store, &component).unwrap();
        let now = instance
            .get_typed_func::<(), (u64,)>(&mut store, "now")
            .unwrap();
        let first = now.call(&mut store, ()).unwrap().0;
        let second = now.call(&mut store, ()).unwrap().0;
        assert!(second >= first);
        assert_eq!(store.data().calls, 2);
    }

    #[test]
    fn credential_headers_are_denied_for_reads_and_edits() {
        use host::HostContext;
        let mut state = state();
        for name in [
            "Authorization",
            "PROXY-AUTHORIZATION",
            "WWW-Authenticate",
            "Proxy-Authenticate",
            "Authentication-Info",
            "PROXY-AUTHENTICATION-INFO",
        ] {
            state.request.headers.push(Header {
                name: name.into(),
                value: b"synthetic-secret".to_vec(),
            });
            assert!(matches!(
                state
                    .headers(Resource::new_borrow(0), name.to_ascii_lowercase())
                    .unwrap()
                    .unwrap_err()
                    .code,
                ErrorCode::Unauthorized
            ));
            assert!(matches!(
                state
                    .remove_header(Resource::new_borrow(0), name.to_ascii_uppercase())
                    .unwrap()
                    .unwrap_err()
                    .code,
                ErrorCode::Unauthorized
            ));
            assert!(matches!(
                state
                    .append_header(
                        Resource::new_borrow(0),
                        Header {
                            name: name.into(),
                            value: b"x".to_vec()
                        }
                    )
                    .unwrap()
                    .unwrap_err()
                    .code,
                ErrorCode::Unauthorized
            ));
        }
        state.request.headers.push(Header {
            name: "X-Example".into(),
            value: b"ok".to_vec(),
        });
        assert_eq!(
            state
                .headers(Resource::new_borrow(0), "x-example".into())
                .unwrap()
                .unwrap()[0]
                .value,
            b"ok"
        );
    }

    fn service_fixture() -> Suspension {
        Suspension {
            operation: HttpOperation {
                service: "route-rest".into(),
                method: "GET".into(),
                path: "/route/123".into(),
                headers: vec![],
                body: vec![],
                timeout_ms: 2000,
            },
            continuation: vec![1; 256],
        }
    }

    #[test]
    fn service_suspend_policy_is_narrow_and_bounded() {
        let fixture = service_fixture();
        let _copy = fixture.clone();
        assert!(valid_suspension(&fixture));
        for service in ["route-rest", "route-postgres", "route-mariadb"] {
            let mut item = service_fixture();
            item.operation.service = service.into();
            assert!(valid_suspension(&item));
        }
        let mut item = service_fixture();
        item.operation.service = "arbitrary".into();
        assert!(!valid_suspension(&item));
        let mut item = service_fixture();
        item.operation.method = "POST".into();
        assert!(!valid_suspension(&item));
        for path in [
            "/route/",
            "/route/1/2",
            "/route/../1",
            "/route/123?x=1",
            "/route/12345678901234567",
            "/route/١",
        ] {
            let mut item = service_fixture();
            item.operation.path = path.into();
            assert!(!valid_suspension(&item));
        }
        let mut item = service_fixture();
        item.operation.headers.push(Header {
            name: "X-Test".into(),
            value: vec![],
        });
        assert!(!valid_suspension(&item));
        let mut item = service_fixture();
        item.operation.body.push(1);
        assert!(!valid_suspension(&item));
        for timeout in [0, 2001] {
            let mut item = service_fixture();
            item.operation.timeout_ms = timeout;
            assert!(!valid_suspension(&item));
        }
        let mut item = service_fixture();
        item.continuation.push(1);
        assert!(!valid_suspension(&item));
    }

    #[test]
    fn completion_limits_and_error_redaction() {
        let completion = || Completion {
            operation_id: "operation-1".into(),
            continuation: vec![1; 256],
            outcome: HttpOutcome::Success(HttpResponse {
                status: 200,
                body: vec![1; 1024],
            }),
        };
        let _copy = completion().clone();
        assert!(validate_completion(&mut completion()).is_ok());
        for id in ["", &"x".repeat(65), "bad id", "bad\n"] {
            let mut item = completion();
            item.operation_id = id.into();
            assert!(validate_completion(&mut item).is_err());
        }
        let mut item = completion();
        item.continuation.push(1);
        assert!(validate_completion(&mut item).is_err());
        let mut item = completion();
        item.outcome = HttpOutcome::Success(HttpResponse {
            status: 200,
            body: vec![0; 1025],
        });
        assert!(validate_completion(&mut item).is_err());
        let mut item = completion();
        item.outcome = HttpOutcome::Success(HttpResponse {
            status: 99,
            body: vec![],
        });
        assert!(validate_completion(&mut item).is_err());
        let mut item = completion();
        item.outcome = HttpOutcome::Failure(HostError {
            code: ErrorCode::Unavailable,
            detail: "synthetic secret".into(),
        });
        assert!(validate_completion(&mut item).is_ok());
        assert!(
            matches!(item.outcome, HttpOutcome::Failure(ref e) if e.detail == "service operation failed")
        );
    }

    #[test]
    fn rejects_real_component_with_wasi_import() {
        let component = wat::parse_str(
            r#"(component
            (import "wasi:cli/environment@0.2.0" (instance
                (export "get-environment" (func)))))"#,
        )
        .unwrap();
        let error = match Runtime::compile(&component) {
            Ok(_) => panic!("WASI import must be denied"),
            Err(error) => error,
        };
        assert!(format!("{error:#}").contains("wasi:cli/environment"));
    }
    #[test]
    fn rejects_non_component_and_oversized_component() {
        assert!(Runtime::compile(b"not wasm").is_err());
        assert!(Runtime::compile(&vec![0; MAX_COMPONENT + 1]).is_err());
    }
}
