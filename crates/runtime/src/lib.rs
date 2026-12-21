//! Phase-zero Component Model feasibility host. This is not a SIP dispatcher.
use wasmtime::component::{Component, Linker, Resource};
use wasmtime::{Config, Engine, Store, StoreLimits, StoreLimitsBuilder};
use wasmtime::{Result, bail};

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
    Decision, ErrorCode, Header, Initialization, Metadata, Transport,
};
use bindings::ksip::routing::{host, types};

const MAX_COMPONENT: usize = 8 * 1024 * 1024;
const MAX_INPUT: usize = 64 * 1024;
const MAX_HOST_CALLS: u32 = 128;
const FUEL: u64 = 10_000_000;

/// Opaque, invocation-scoped WIT context.
pub struct Context;

/// Snapshot available to the guest; values are owned by this invocation.
pub struct Request {
    pub metadata: Metadata,
    pub headers: Vec<Header>,
    pub body: Vec<u8>,
}

struct State {
    limits: StoreLimits,
    request: Request,
    calls: u32,
}

impl State {
    fn charge(&mut self) -> Result<()> {
        self.calls += 1;
        if self.calls > MAX_HOST_CALLS {
            bail!("host call limit exceeded");
        }
        Ok(())
    }
    fn check(&mut self, ctx: Resource<Context>) -> Result<()> {
        if ctx.rep() != 0 {
            bail!("invalid context resource");
        }
        self.charge()
    }
}

impl types::Host for State {}

impl host::Host for State {
    fn log(&mut self, _level: String, _message: String) -> Result<Result<(), types::HostError>> {
        self.charge()?;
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
        Ok(Ok(self.request.metadata.clone()))
    }
    fn headers(
        &mut self,
        ctx: Resource<Context>,
        name: String,
    ) -> Result<Result<Vec<Header>, types::HostError>> {
        self.check(ctx)?;
        if name.len() > MAX_INPUT {
            bail!("header name too large");
        }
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
        Ok(Ok(self.request.body.clone()))
    }
    fn set_request_uri(
        &mut self,
        ctx: Resource<Context>,
        _uri: String,
    ) -> Result<Result<(), types::HostError>> {
        self.check(ctx)?;
        Ok(Err(unsupported()))
    }
    fn append_header(
        &mut self,
        ctx: Resource<Context>,
        _value: Header,
    ) -> Result<Result<(), types::HostError>> {
        self.check(ctx)?;
        Ok(Err(unsupported()))
    }
    fn remove_header(
        &mut self,
        ctx: Resource<Context>,
        _name: String,
    ) -> Result<Result<(), types::HostError>> {
        self.check(ctx)?;
        Ok(Err(unsupported()))
    }
    fn drop(&mut self, _rep: Resource<Context>) -> Result<()> {
        Ok(())
    }
}

/// A compiled but unprivileged router component.
pub struct Runtime {
    engine: Engine,
    pre: bindings::RouterPre<State>,
}

impl Runtime {
    /// Compile and validate the component imports and exports.
    pub fn compile(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_COMPONENT {
            bail!("component too large");
        }
        let mut config = Config::new();
        config.consume_fuel(true);
        let engine = Engine::new(&config)?;
        let component = Component::new(&engine, bytes)?;
        let mut linker = Linker::new(&engine);
        Router::add_to_linker::<_, wasmtime::component::HasSelf<_>>(
            &mut linker,
            |state: &mut State| state,
        )?;
        let pre = linker.instantiate_pre(&component)?;
        let pre = bindings::RouterPre::new(pre)?;
        Ok(Self { engine, pre })
    }

    /// Initialize a fresh isolated instance and execute one request. Guest errors
    /// are returned separately from traps and runtime errors.
    pub fn invoke(
        &self,
        initialization: &Initialization,
        request: Request,
    ) -> Result<Result<Decision, types::HostError>> {
        let m = &request.metadata;
        let size = m
            .method
            .len()
            .saturating_add(m.request_uri.len())
            .saturating_add(m.source_address.len())
            .saturating_add(m.listener.len())
            .saturating_add(m.transaction_id.as_ref().map_or(0, String::len))
            .saturating_add(request.body.len())
            .saturating_add(request.headers.iter().fold(0usize, |n, h| {
                n.saturating_add(h.name.len()).saturating_add(h.value.len())
            }));
        if request.headers.len() > 256
            || size > MAX_INPUT
            || initialization
                .config_json
                .len()
                .saturating_add(initialization.config_digest.len())
                > MAX_INPUT
        {
            bail!("invocation input too large");
        }
        let limits = StoreLimitsBuilder::new()
            .memory_size(32 * 1024 * 1024)
            .instances(20)
            .memories(20)
            .tables(20)
            .table_elements(10_000)
            .build();
        let mut store = Store::new(
            &self.engine,
            State {
                limits,
                request,
                calls: 0,
            },
        );
        store.limiter(|s| &mut s.limits);
        store.set_fuel(FUEL)?;
        let router = self.pre.instantiate(&mut store)?;
        if let Err(error) = router.call_initialize(&mut store, initialization)? {
            return Ok(Err(error));
        }
        router.call_on_request(&mut store, Resource::new_borrow(0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state() -> State {
        State {
            limits: StoreLimitsBuilder::new().build(),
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
