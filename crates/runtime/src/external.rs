//! Exclusive Preview 2 Store resources. The normal linker never registers these.
use super::*;
use wasmtime::component::ResourceTable;
use wasmtime_wasi_http::{
    Error, RequestOptions, WasiBody, WasiHttpCtx, WasiHttpCtxView, WasiHttpHooks, WasiHttpView,
};

#[cfg(test)]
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

struct Hooks;
type Done = Box<dyn Future<Output = Result<(), Error>> + Send>;
type SendRequest =
    Box<dyn Future<Output = Result<(hyper::Response<WasiBody>, Done), Error>> + Send>;

impl WasiHttpHooks for Hooks {
    fn send_request(
        &mut self,
        _: hyper::Request<WasiBody>,
        _: Option<RequestOptions>,
        _: Done,
    ) -> SendRequest {
        Box::new(async { Err(Error::HttpRequestDenied) })
    }
    fn p2_outgoing_body_chunk_size(&mut self) -> usize {
        4096
    }
}

pub(super) struct Session {
    table: ResourceTable,
    http: WasiHttpCtx,
    hooks: Hooks,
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

#[cfg(test)]
mod tests {
    use super::*;
    use wasmtime::component::HasSelf;

    #[tokio::test]
    #[ignore = "requires the compiled external-guest ABI fixture"]
    async fn preview_two_component() -> Result<()> {
        let bytes = std::fs::read(std::env::var("KSIP_EXTERNAL_COMPONENT").unwrap())?;
        assert!(Runtime::compile(&bytes).is_err());
        let mut config = Config::new();
        config.consume_fuel(true).epoch_interruption(true);
        let engine = Engine::new(&config)?;
        let component = Component::new(&engine, bytes)?;
        let mut linker = Linker::new(&engine);
        Router::add_to_linker::<_, HasSelf<_>>(&mut linker, |state: &mut State| state)?;
        wasmtime_wasi_io::add_to_linker_async(&mut linker)?;
        wasmtime_wasi_http::p2::add_only_http_to_linker_async(&mut linker)?;
        let pre = asynchronous::RouterPre::new(linker.instantiate_pre(&component)?)?;
        let _ticker = Ticker::start(engine.clone())?;
        let mut state = super::super::tests::state();
        state.request.metadata.method = "INVITE".into();
        state.active = false;
        let mut table = ResourceTable::new();
        table.set_max_capacity(48);
        let mut http = WasiHttpCtx::new();
        http.set_field_size_limit(8192);
        state.external = Some(Box::new(Session {
            table,
            http,
            hooks: Hooks,
        }));
        let mut store = Store::new(&engine, state);
        store.limiter(|state| &mut state.limits);
        store.set_fuel(FUEL)?;
        store.set_epoch_deadline(DEADLINE_TICKS);
        let router = pre.instantiate_async(&mut store).await?;
        let init = Initialization {
            generation: 1,
            config_json: vec![],
            config_digest: String::new(),
            state_schema: 1,
        };
        assert!(router.call_initialize(&mut store, &init).await?.is_ok());
        store.data_mut().active = true;
        let decision = router
            .call_on_request(&mut store, Resource::new_borrow(0))
            .await?;
        assert!(matches!(
            decision,
            Ok(Decision::Respond(Reply { status: 403, .. }))
        ));
        Ok(())
    }
}
