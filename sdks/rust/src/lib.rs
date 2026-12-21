//! Thin phase-zero routing SDK and a small, native-testable sample policy.

/// Minimal request access. Implementations may retrieve data from a host or a mock.
pub trait Request {
    /// An error from the request provider, propagated without being treated as a decision.
    type Error;
    /// Return the request's SIP method.
    fn method(&self) -> Result<String, Self::Error>;
}

/// A decision produced by the sample policy; the native host must validate it.
#[derive(Debug, PartialEq, Eq)]
pub struct Reply {
    pub status: u16,
    pub reason: &'static str,
}

/// Routes one SIP method without side effects.
pub fn route(method: &str) -> Reply {
    if method == "OPTIONS" {
        Reply {
            status: 200,
            reason: "OK",
        }
    } else {
        Reply {
            status: 405,
            reason: "Method Not Allowed",
        }
    }
}

/// Run the sample against a request provider, preserving provider failures.
pub fn route_request<R: Request>(request: &R) -> Result<Reply, R::Error> {
    Ok(route(&request.method()?))
}

#[cfg(target_arch = "wasm32")]
mod component {
    wit_bindgen::generate!({
        path: "../../wit",
        world: "router",
    });

    use ksip::routing::types::{ErrorCode, Reply};

    struct HostRequest<'a>(&'a Context);
    impl super::Request for HostRequest<'_> {
        type Error = HostError;
        fn method(&self) -> Result<String, Self::Error> {
            let method = self.0.request_metadata()?.method;
            #[cfg(feature = "test-trap")]
            if method == "TRAP" {
                core::arch::wasm32::unreachable();
            }
            Ok(method)
        }
    }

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
            let reply = super::route_request(&HostRequest(ctx))?;
            Ok(Decision::Respond(Reply {
                status: reply.status,
                reason: Some(reply.reason.into()),
            }))
        }

        fn on_event(_ctx: &Context, _event: Event) -> Result<Decision, HostError> {
            Ok(Decision::ContinueNative)
        }
    }

    export!(Router);
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockRequest(Result<&'static str, &'static str>);
    impl Request for MockRequest {
        type Error = &'static str;
        fn method(&self) -> Result<String, Self::Error> {
            self.0.map(str::to_owned)
        }
    }

    #[test]
    fn options_is_ok() {
        assert_eq!(
            route_request(&MockRequest(Ok("OPTIONS"))),
            Ok(Reply {
                status: 200,
                reason: "OK"
            })
        );
    }

    #[test]
    fn unsupported_methods_are_rejected() {
        for method in ["INVITE", "", "options", "X-UNKNOWN"] {
            assert_eq!(
                route_request(&MockRequest(Ok(method))),
                Ok(Reply {
                    status: 405,
                    reason: "Method Not Allowed"
                })
            );
        }
    }

    #[test]
    fn host_error_is_not_converted_to_a_decision() {
        assert_eq!(
            route_request(&MockRequest(Err("unavailable"))),
            Err("unavailable")
        );
    }
}
