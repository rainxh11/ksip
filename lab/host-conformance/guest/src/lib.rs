wit_bindgen::generate!({ path: "../../../wit", world: "router" });
use ksip::routing::types::{ErrorCode, Header, Reply, Target};

struct Fixture;
impl Guest for Fixture {
    fn initialize(init: Initialization) -> Result<(), HostError> {
        match init.generation {
            3 => Err(HostError {
                code: ErrorCode::InvalidInput,
                detail: "fixture init rejection".into(),
            }),
            4 => core::arch::wasm32::unreachable(),
            _ => Ok(()),
        }
    }
    fn on_request(ctx: &Context) -> Result<Decision, HostError> {
        let metadata = ctx.request_metadata()?;
        // A leaked overlay from an earlier invocation invalidates the fixture.
        if !ctx.headers("X-Policy-Trace")?.is_empty() {
            return Ok(Decision::Drop);
        }
        ctx.set_request_uri("sip:100@target.invalid")?;
        ctx.append_header(&Header {
            name: "X-Policy-Trace".into(),
            value: b"staged".to_vec(),
        })?;
        ctx.remove_header("X-Remove")?;
        match metadata.method.as_str() {
            "TRAP" => core::arch::wasm32::unreachable(),
            "BADHDR" | "BADHDRDENY" | "BADHDRDROP" => {
                let _ = ctx.append_header(&Header {
                    name: "Via".into(),
                    value: b"invalid".to_vec(),
                });
            }
            "BADURI" => {
                let _ = ctx.set_request_uri("sip:bad\r\nX-Injected: x");
            }
            "BADREPLY" => {
                return Ok(Decision::Respond(Reply {
                    status: 700,
                    reason: None,
                }));
            }
            "DENY" => {
                return Ok(Decision::Respond(Reply {
                    status: 403,
                    reason: None,
                }));
            }
            _ => {}
        }
        if metadata.method == "BADHDRDENY" {
            return Ok(Decision::Respond(Reply {
                status: 403,
                reason: None,
            }));
        }
        if metadata.method == "BADHDRDROP" || metadata.method == "DROP" {
            return Ok(Decision::Drop);
        }
        let uri = if metadata.method == "BADTARGET" {
            "http://invalid"
        } else {
            "sip:100@target.invalid"
        };
        Ok(Decision::Relay(Target {
            uri: uri.into(),
            listener: None,
        }))
    }
    fn on_event(_: &Context, _: Event) -> Result<Decision, HostError> {
        Ok(Decision::Drop)
    }
}
export!(Fixture);
