//! Synchronous router bindings for a parent module providing route(method, uri).
#[derive(Debug, PartialEq, Eq)]
pub enum Decision {
    Reply(u16, &'static str),
    Relay(&'static str),
    Drop,
}

#[cfg(target_arch = "wasm32")]
mod component {
    wit_bindgen::generate!({ path: "wit", world: "router" });
    use ksip::routing::types::{ErrorCode, Reply, Target};
    struct Router;
    impl Guest for Router {
        fn initialize(config: Initialization) -> Result<(), HostError> {
            if config.state_schema == 0 {
                return Err(HostError {
                    code: ErrorCode::InvalidInput,
                    detail: "state schema must be nonzero".into(),
                });
            }
            Ok(())
        }
        fn on_request(ctx: &Context) -> Result<Decision, HostError> {
            let request = ctx.request_metadata()?;
            Ok(match crate::route(&request.method, &request.request_uri) {
                super::Decision::Reply(status, reason) => Decision::Respond(Reply {
                    status,
                    reason: Some(reason.into()),
                }),
                super::Decision::Relay(uri) => Decision::Relay(Target {
                    uri: uri.into(),
                    listener: None,
                }),
                super::Decision::Drop => Decision::Drop,
            })
        }
        fn on_event(_ctx: &Context, _event: Event) -> Result<Decision, HostError> {
            Err(HostError {
                code: ErrorCode::Unsupported,
                detail: "event handling not implemented".into(),
            })
        }
    }
    export!(Router);
}
