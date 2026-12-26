//! Edit this policy to select explicitly authorized destinations.
#[derive(Debug, PartialEq, Eq)]
pub enum Decision {
    Reply(u16, &'static str),
    Relay(&'static str),
    Drop,
}

pub fn route(method: &str, uri: &str) -> Decision {
    match (method, uri) {
        ("OPTIONS", _) => Decision::Reply(200, "OK"),
        ("ACK" | "CANCEL", _) => Decision::Drop,
        // This is an exact synthetic lab destination, not an open relay.
        ("INVITE", "sip:100@sip.lab.invalid") => Decision::Relay("sip:100@asterisk-a.invalid"),
        _ => Decision::Reply(405, "Method Not Allowed"),
    }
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
            Ok(match super::route(&request.method, &request.request_uri) {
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

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn routes_only_explicit_destination() {
        assert_eq!(route("OPTIONS", "anything"), Decision::Reply(200, "OK"));
        assert_eq!(
            route("INVITE", "sip:100@sip.lab.invalid"),
            Decision::Relay("sip:100@asterisk-a.invalid")
        );
        for method in ["ACK", "CANCEL"] {
            assert_eq!(route(method, "sip:100@sip.lab.invalid"), Decision::Drop);
        }
        for (method, uri) in [
            ("INVITE", "sip:101@sip.lab.invalid"),
            ("INVITE", "sip:100@sip.lab.invalid.evil"),
            ("BYE", "sip:100@sip.lab.invalid"),
            ("invite", "sip:100@sip.lab.invalid"),
        ] {
            assert_eq!(
                route(method, uri),
                Decision::Reply(405, "Method Not Allowed")
            );
        }
    }
}
