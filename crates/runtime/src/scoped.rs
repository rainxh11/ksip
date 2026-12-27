//! Additive 0.2 scoped event contract. The legacy router remains unchanged.
pub use super::Context;
use super::*;

mod bindings {
    wasmtime::component::bindgen!({
        path: "../../wit/scoped",
        world: "scoped-router",
        with: { "ksip:scoped/host.context": super::Context },
        imports: { default: trappable },
    });
}
use bindings::ScopedRouter;
use bindings::ksip::scoped::{host, model};

/// Per-invocation capabilities. The default grants nothing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ScopedGrants {
    pub read_request_uri: bool,
    pub rewrite_request_uri: bool,
    pub append_header: bool,
    pub relay: bool,
}
struct ScopedState {
    inner: State,
    grants: ScopedGrants,
}
impl model::Host for ScopedState {}
impl host::Host for ScopedState {}

fn scoped_error(error: HostError) -> model::ErrorCode {
    match error.code {
        ErrorCode::Unauthorized => model::ErrorCode::Denied,
        ErrorCode::StaleResource => model::ErrorCode::Stale,
        ErrorCode::LimitExceeded => model::ErrorCode::LimitExceeded,
        _ => model::ErrorCode::Invalid,
    }
}

impl host::HostContext for ScopedState {
    fn request_uri(&mut self, ctx: Resource<Context>) -> Result<Result<String, model::ErrorCode>> {
        use super::host::HostContext;
        if !self.grants.read_request_uri {
            self.inner.check(ctx)?;
            return Ok(Err(model::ErrorCode::Denied));
        }
        self.inner
            .request_metadata(ctx)
            .map(|r| r.map(|m| m.request_uri).map_err(scoped_error))
    }

    fn set_request_uri(
        &mut self,
        ctx: Resource<Context>,
        uri: String,
    ) -> Result<Result<(), model::ErrorCode>> {
        if !self.grants.rewrite_request_uri {
            self.inner.check(ctx)?;
            self.inner.bytes(uri.len())?;
            self.inner.edit_rejected = true;
            return Ok(Err(model::ErrorCode::Denied));
        }
        super::host::HostContext::set_request_uri(&mut self.inner, ctx, uri)
            .map(|r| r.map_err(scoped_error))
    }

    fn append_header(
        &mut self,
        ctx: Resource<Context>,
        header: model::Header,
    ) -> Result<Result<(), model::ErrorCode>> {
        if !self.grants.append_header {
            self.inner.check(ctx)?;
            self.inner
                .bytes(header.name.len().saturating_add(header.value.len()))?;
            self.inner.edit_rejected = true;
            return Ok(Err(model::ErrorCode::Denied));
        }
        super::host::HostContext::append_header(
            &mut self.inner,
            ctx,
            Header {
                name: header.name,
                value: header.value,
            },
        )
        .map(|r| r.map_err(scoped_error))
    }

    fn drop(&mut self, _ctx: Resource<Context>) -> Result<()> {
        Ok(())
    }
}

/// A compiled 0.2 component with an invocation-scoped event context.
pub struct ScopedRuntime {
    engine: Engine,
    pre: bindings::ScopedRouterPre<ScopedState>,
    _ticker: Ticker,
}

impl ScopedRuntime {
    /// Compile and check the exact component world and imports.
    pub fn compile(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_COMPONENT {
            bail!("component too large");
        }
        let mut config = Config::new();
        config.consume_fuel(true);
        config.epoch_interruption(true);
        let engine = Engine::new(&config)?;
        let component = Component::new(&engine, bytes)?;
        let mut linker = Linker::new(&engine);
        ScopedRouter::add_to_linker::<_, wasmtime::component::HasSelf<_>>(
            &mut linker,
            |s: &mut ScopedState| s,
        )?;
        let pre = bindings::ScopedRouterPre::new(linker.instantiate_pre(&component)?)?;
        let ticker = Ticker::start(engine.clone())?;
        Ok(Self {
            engine,
            pre,
            _ticker: ticker,
        })
    }

    /// Instantiate a candidate without granting an event context or any capability.
    /// The 0.2 world has no initialization export; this validates component
    /// instantiation only, not application policy or SIP behavior.
    pub fn validate(&self) -> Result<()> {
        let mut store = self.store(empty_request(), ScopedGrants::default())?;
        self.pre.instantiate(&mut store)?;
        Ok(())
    }
    fn store(&self, request: Request, grants: ScopedGrants) -> Result<Store<ScopedState>> {
        let mut store = Store::new(
            &self.engine,
            ScopedState {
                inner: State {
                    external: None,
                    limits: Limits {
                        max_memory: MAX_MEMORY,
                        ..Limits::default()
                    },
                    request,
                    calls: 0,
                    copied: 0,
                    edits: true,
                    edit_rejected: false,
                    active: false,
                    clock_origin: Instant::now(),
                },
                grants,
            },
        );
        store.limiter(|s| &mut s.inner.limits);
        store.set_fuel(FUEL)?;
        store.set_epoch_deadline(DEADLINE_TICKS);
        Ok(store)
    }

    /// Compatibility API: grants URI reads, safe edits and relay. New callers
    /// should use `propose_relay_with_grants` and supply an explicit policy.
    pub fn propose_relay(
        &self,
        request: Request,
        authorize: impl FnOnce(&str, &Target) -> bool,
    ) -> Result<Result<(Target, Request), HostError>> {
        self.propose_relay_with_grants(
            request,
            ScopedGrants {
                read_request_uri: true,
                rewrite_request_uri: true,
                append_header: true,
                relay: true,
            },
            authorize,
        )
    }

    /// Evaluate with per-call host grants. The caller retains commit ownership.
    pub fn propose_relay_with_grants(
        &self,
        request: Request,
        grants: ScopedGrants,
        authorize: impl FnOnce(&str, &Target) -> bool,
    ) -> Result<Result<(Target, Request), HostError>> {
        if request.headers.len() > 256 || request_size(&request) > MAX_INPUT {
            bail!("invocation input too large");
        }
        let event = model::Event::IncomingRequest(model::RequestEvent {
            method: request.metadata.method.clone(),
            revision: request.metadata.revision,
        });
        let mut store = self.store(request, grants)?;
        let router = self.pre.instantiate(&mut store)?;
        store.data_mut().inner.active = true;
        let decision = router.call_handle(&mut store, Resource::new_borrow(0), &event)?;
        store.data_mut().inner.active = false;
        let state = store.into_data().inner;
        if state.edit_rejected {
            return Ok(Err(host_error(ErrorCode::InvalidInput)));
        }
        match decision {
            model::Decision::Relay(target) => {
                if !grants.relay {
                    return Ok(Err(host_error(ErrorCode::Unauthorized)));
                }
                let target = Target {
                    uri: target.uri,
                    listener: None,
                };
                if !valid_relay(&target) {
                    return Ok(Err(host_error(ErrorCode::InvalidInput)));
                }
                if !authorize(&state.request.metadata.request_uri, &target) {
                    return Ok(Err(host_error(ErrorCode::Unauthorized)));
                }
                Ok(Ok((target, state.request)))
            }
            _ => Ok(Err(host_error(ErrorCode::InvalidPhase))),
        }
    }
}
