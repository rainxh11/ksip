//! Thin routing SDK and native-testable sample policy.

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

/// Narrow policy for the isolated proxy lab. The host must separately authorize
/// and resolve every proposed target.
#[cfg(any(feature = "proxy-lab", feature = "location-lab"))]
#[derive(Debug, PartialEq, Eq)]
pub enum LabDecision {
    Reply(Reply),
    Relay(&'static str),
}

/// A synthetic location-routing policy; the native host must authenticate the
/// caller and independently authorize and resolve the proposed location.
#[cfg(feature = "location-lab")]
pub fn route_location_lab(method: &str, uri: &str) -> LabDecision {
    if method == "INVITE" {
        let target = match uri {
            "sip:alice@sip.lab.invalid" => Some("sip:alice@location.invalid"),
            "sip:bob@sip.lab.invalid" => Some("sip:bob@location.invalid"),
            _ => None,
        };
        if let Some(target) = target {
            return LabDecision::Relay(target);
        }
    }
    LabDecision::Reply(Reply {
        status: 403,
        reason: "Forbidden",
    })
}

#[cfg(feature = "proxy-lab")]
pub fn route_proxy_lab(method: &str, uri: &str) -> LabDecision {
    if method == "OPTIONS" {
        return LabDecision::Reply(Reply {
            status: 200,
            reason: "OK",
        });
    }
    if method == "INVITE" {
        #[cfg(feature = "phase5-deny")]
        if uri == "sip:100@sip.lab.invalid" {
            return LabDecision::Reply(Reply {
                status: 403,
                reason: "Forbidden",
            });
        }
        let target = match uri {
            "sip:100@sip.lab.invalid" => Some("sip:100@asterisk-a.invalid"),
            "sip:101@sip.lab.invalid" => Some("sip:101@asterisk-a.invalid"),
            "sip:102@sip.lab.invalid" => Some("sip:102@asterisk-a.invalid"),
            "sip:110@sip.lab.invalid" => Some("sip:110@serial.invalid"),
            "sip:111@sip.lab.invalid" => Some("sip:111@parallel.invalid"),
            _ => None,
        };
        if let Some(target) = target {
            return LabDecision::Relay(target);
        }
    }
    LabDecision::Reply(Reply {
        status: 403,
        reason: "Forbidden",
    })
}

/// Test fixture operations; edits remain staged and under host control.
#[cfg(feature = "test-trap")]
pub trait FixtureRequest: Request {
    fn headers(&self, name: &str) -> Result<Vec<Vec<u8>>, Self::Error>;
    fn append_header(&self, name: &str, value: &[u8]) -> Result<(), Self::Error>;
    fn is_unauthorized(error: &Self::Error) -> bool;
}

/// Phase-two fixture policies. Host errors remain distinct from SIP decisions.
#[cfg(feature = "test-trap")]
pub fn route_fixture<R: FixtureRequest>(request: &R, method: &str) -> Result<Reply, R::Error> {
    let accepted = || Reply {
        status: 202,
        reason: "Accepted",
    };
    let forbidden = || Reply {
        status: 403,
        reason: "Forbidden",
    };
    match method {
        "INVALID" => Ok(Reply {
            status: 700,
            reason: "Invalid",
        }),
        "INJECT" => Ok(Reply {
            status: 400,
            reason: "Bad\r\nInjected: yes",
        }),
        "DENY" => Ok(forbidden()),
        "ECHO" => Ok(
            if request
                .headers("X-Ksip-Test")?
                .iter()
                .any(|value| value == b"yes")
            {
                accepted()
            } else {
                forbidden()
            },
        ),
        "STAGE" => {
            request.append_header("X-Ksip-Stage", b"yes")?;
            Ok(
                if request
                    .headers("X-Ksip-Stage")?
                    .iter()
                    .any(|value| value == b"yes")
                {
                    accepted()
                } else {
                    forbidden()
                },
            )
        }
        "PROTECTED" => match request.append_header("Via", b"test") {
            Err(error) if R::is_unauthorized(&error) => Ok(forbidden()),
            Err(error) => Err(error),
            Ok(()) => Ok(Reply {
                status: 500,
                reason: "Protection Failed",
            }),
        },
        _ => Ok(route(method)),
    }
}

#[cfg(target_arch = "wasm32")]
#[allow(clippy::too_many_arguments)] // Generated canonical ABI functions reflect WIT signatures.
mod component {
    wit_bindgen::generate!({ path: "../../wit", world: "router" });
    #[cfg(feature = "test-trap")]
    use ksip::routing::types::Header;
    use ksip::routing::types::{ErrorCode, Reply};

    #[cfg(any(
        feature = "test-trap",
        not(any(
            feature = "proxy-lab",
            feature = "location-lab",
            feature = "failure-lab"
        ))
    ))]
    struct HostRequest<'a>(&'a Context);
    #[cfg(any(
        feature = "test-trap",
        not(any(
            feature = "proxy-lab",
            feature = "location-lab",
            feature = "failure-lab"
        ))
    ))]
    impl super::Request for HostRequest<'_> {
        type Error = HostError;
        fn method(&self) -> Result<String, Self::Error> {
            Ok(self.0.request_metadata()?.method)
        }
    }

    #[cfg(feature = "test-trap")]
    impl super::FixtureRequest for HostRequest<'_> {
        fn headers(&self, name: &str) -> Result<Vec<Vec<u8>>, Self::Error> {
            Ok(self.0.headers(name)?.into_iter().map(|h| h.value).collect())
        }
        fn append_header(&self, name: &str, value: &[u8]) -> Result<(), Self::Error> {
            self.0.append_header(&Header {
                name: name.into(),
                value: value.into(),
            })
        }
        fn is_unauthorized(error: &Self::Error) -> bool {
            matches!(error.code, ErrorCode::Unauthorized)
        }
    }

    struct Router;
    impl Guest for Router {
        fn initialize(config: Initialization) -> Result<(), HostError> {
            #[cfg(all(
                feature = "failure-lab",
                not(any(feature = "test-trap", feature = "proxy-lab", feature = "location-lab"))
            ))]
            if config.state_schema == 99 {
                core::arch::wasm32::unreachable();
            }
            if config.state_schema == 0 {
                return Err(HostError {
                    code: ErrorCode::InvalidInput,
                    detail: "state schema must be nonzero".into(),
                });
            }
            Ok(())
        }

        fn on_request(ctx: &Context) -> Result<Decision, HostError> {
            #[cfg(feature = "test-trap")]
            let reply = {
                use super::Request;
                let request = HostRequest(ctx);
                let method = request.method()?;
                if method == "TRAP" {
                    core::arch::wasm32::unreachable();
                }
                if method == "LOOP" {
                    loop {
                        core::hint::spin_loop();
                    }
                }
                super::route_fixture(&request, &method)?
            };
            #[cfg(all(feature = "proxy-lab", not(feature = "test-trap")))]
            {
                let metadata = ctx.request_metadata()?;
                Ok(
                    match super::route_proxy_lab(&metadata.method, &metadata.request_uri) {
                        super::LabDecision::Reply(reply) => Decision::Respond(Reply {
                            status: reply.status,
                            reason: Some(reply.reason.into()),
                        }),
                        super::LabDecision::Relay(uri) => {
                            Decision::Relay(ksip::routing::types::Target {
                                uri: uri.into(),
                                listener: None,
                            })
                        }
                    },
                )
            }
            #[cfg(all(
                feature = "location-lab",
                not(any(feature = "test-trap", feature = "proxy-lab"))
            ))]
            {
                let metadata = ctx.request_metadata()?;
                Ok(
                    match super::route_location_lab(&metadata.method, &metadata.request_uri) {
                        super::LabDecision::Reply(reply) => Decision::Respond(Reply {
                            status: reply.status,
                            reason: Some(reply.reason.into()),
                        }),
                        super::LabDecision::Relay(uri) => {
                            Decision::Relay(ksip::routing::types::Target {
                                uri: uri.into(),
                                listener: None,
                            })
                        }
                    },
                )
            }
            #[cfg(all(
                feature = "failure-lab",
                not(any(feature = "test-trap", feature = "proxy-lab", feature = "location-lab"))
            ))]
            {
                let metadata = ctx.request_metadata()?;
                if metadata.method == "INVITE" {
                    core::arch::wasm32::unreachable();
                }
                Ok(Decision::Respond(Reply {
                    status: 405,
                    reason: Some("Method Not Allowed".into()),
                }))
            }
            #[cfg(not(any(
                feature = "test-trap",
                feature = "proxy-lab",
                feature = "location-lab",
                feature = "failure-lab"
            )))]
            let reply = super::route_request(&HostRequest(ctx))?;
            #[cfg(any(
                feature = "test-trap",
                not(any(
                    feature = "proxy-lab",
                    feature = "location-lab",
                    feature = "failure-lab"
                ))
            ))]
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
        for method in [
            "INVITE",
            "",
            "options",
            "X-UNKNOWN",
            "TRAP",
            "LOOP",
            "INVALID",
            "INJECT",
            "DENY",
            "ECHO",
            "STAGE",
            "PROTECTED",
        ] {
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

    #[cfg(feature = "location-lab")]
    #[test]
    fn location_lab_is_same_user_and_fail_closed() {
        for (uri, target) in [
            ("sip:alice@sip.lab.invalid", "sip:alice@location.invalid"),
            ("sip:bob@sip.lab.invalid", "sip:bob@location.invalid"),
        ] {
            assert_eq!(
                route_location_lab("INVITE", uri),
                LabDecision::Relay(target)
            );
        }
        for (method, uri) in [
            ("INVITE", "sip:alice@other.invalid"),
            ("INVITE", "sip:mallory@sip.lab.invalid"),
            ("INVITE", "sip:Alice@sip.lab.invalid"),
            ("INVITE", "sip:alice@sip.lab.invalid;transport=udp"),
            ("INVITE", "sip:alice@sip.lab.invalid\r\nX: bad"),
            ("BYE", "sip:alice@sip.lab.invalid"),
            ("OPTIONS", "sip:alice@sip.lab.invalid"),
            ("TRAP", "sip:alice@sip.lab.invalid"),
        ] {
            assert_eq!(
                route_location_lab(method, uri),
                LabDecision::Reply(Reply {
                    status: 403,
                    reason: "Forbidden"
                })
            );
        }
    }

    #[cfg(feature = "proxy-lab")]
    #[test]
    fn proxy_lab_is_exact_and_fail_closed() {
        for (uri, target) in [
            ("sip:100@sip.lab.invalid", "sip:100@asterisk-a.invalid"),
            ("sip:101@sip.lab.invalid", "sip:101@asterisk-a.invalid"),
            ("sip:102@sip.lab.invalid", "sip:102@asterisk-a.invalid"),
            ("sip:110@sip.lab.invalid", "sip:110@serial.invalid"),
            ("sip:111@sip.lab.invalid", "sip:111@parallel.invalid"),
        ] {
            if cfg!(feature = "phase5-deny") && uri == "sip:100@sip.lab.invalid" {
                continue;
            }
            assert_eq!(route_proxy_lab("INVITE", uri), LabDecision::Relay(target));
        }
        for (method, uri) in [
            ("INVITE", "sip:100@other.invalid"),
            ("INVITE", "sip:103@sip.lab.invalid"),
            ("INVITE", "sip:110@other.invalid"),
            ("INVITE", "sip:111@sip.lab.invalid;transport=udp"),
            ("BYE", "sip:110@sip.lab.invalid"),
            ("BYE", "sip:100@sip.lab.invalid"),
            ("invite", "sip:100@sip.lab.invalid"),
            ("INVITE", "sip:100@sip.lab.invalid;transport=udp"),
            ("INVITE", "sip:100@sip.lab.invalid\r\nX: bad"),
            ("TRAP", "sip:100@sip.lab.invalid"),
        ] {
            assert_eq!(
                route_proxy_lab(method, uri),
                LabDecision::Reply(Reply {
                    status: 403,
                    reason: "Forbidden"
                })
            );
        }
        assert_eq!(
            route_proxy_lab("OPTIONS", "sip:health@sip.lab.invalid"),
            LabDecision::Reply(Reply {
                status: 200,
                reason: "OK"
            })
        );
    }

    #[cfg(feature = "phase5-deny")]
    #[test]
    fn phase5_v2_denies_only_the_selected_known_invite() {
        assert_eq!(
            route_proxy_lab("INVITE", "sip:100@sip.lab.invalid"),
            LabDecision::Reply(Reply {
                status: 403,
                reason: "Forbidden"
            })
        );
        assert_eq!(
            route_proxy_lab("INVITE", "sip:101@sip.lab.invalid"),
            LabDecision::Relay("sip:101@asterisk-a.invalid")
        );
        assert_eq!(
            route_proxy_lab("OPTIONS", "sip:health@sip.lab.invalid"),
            LabDecision::Reply(Reply {
                status: 200,
                reason: "OK"
            })
        );
    }

    #[cfg(feature = "test-trap")]
    mod fixture {
        use super::*;
        use std::cell::RefCell;
        struct Mock {
            headers: RefCell<Vec<(String, Vec<u8>)>>,
            append_error: Option<&'static str>,
        }
        impl Request for Mock {
            type Error = &'static str;
            fn method(&self) -> Result<String, Self::Error> {
                Ok("OPTIONS".into())
            }
        }
        impl FixtureRequest for Mock {
            fn headers(&self, name: &str) -> Result<Vec<Vec<u8>>, Self::Error> {
                Ok(self
                    .headers
                    .borrow()
                    .iter()
                    .filter(|(n, _)| n.eq_ignore_ascii_case(name))
                    .map(|(_, v)| v.clone())
                    .collect())
            }
            fn append_header(&self, name: &str, value: &[u8]) -> Result<(), Self::Error> {
                if let Some(error) = self.append_error {
                    return Err(error);
                }
                self.headers.borrow_mut().push((name.into(), value.into()));
                Ok(())
            }
            fn is_unauthorized(error: &Self::Error) -> bool {
                *error == "unauthorized"
            }
        }
        fn mock() -> Mock {
            Mock {
                headers: RefCell::new(vec![]),
                append_error: None,
            }
        }
        #[test]
        fn echo_requires_exact_value() {
            let req = mock();
            assert_eq!(route_fixture(&req, "ECHO").unwrap().status, 403);
            req.headers
                .borrow_mut()
                .push(("x-ksip-test".into(), b"yes ".to_vec()));
            assert_eq!(route_fixture(&req, "ECHO").unwrap().status, 403);
            req.headers
                .borrow_mut()
                .push(("X-Ksip-Test".into(), b"yes".to_vec()));
            assert_eq!(route_fixture(&req, "ECHO").unwrap().status, 202);
        }
        #[test]
        fn stage_is_visible_and_errors_propagate() {
            let req = mock();
            assert_eq!(route_fixture(&req, "STAGE").unwrap().status, 202);
            assert_eq!(
                req.headers.borrow().as_slice(),
                &[("X-Ksip-Stage".into(), b"yes".to_vec())]
            );
            let failed = Mock {
                append_error: Some("unavailable"),
                ..mock()
            };
            assert_eq!(route_fixture(&failed, "STAGE"), Err("unavailable"));
        }
        #[test]
        fn protected_only_converts_authorization_denial() {
            let denied = Mock {
                append_error: Some("unauthorized"),
                ..mock()
            };
            assert_eq!(route_fixture(&denied, "PROTECTED").unwrap().status, 403);
            let failed = Mock {
                append_error: Some("unavailable"),
                ..mock()
            };
            assert_eq!(route_fixture(&failed, "PROTECTED"), Err("unavailable"));
            assert_eq!(route_fixture(&mock(), "PROTECTED").unwrap().status, 500);
        }
        #[test]
        fn malformed_and_denial_fixtures_are_distinct() {
            let req = mock();
            assert_eq!(route_fixture(&req, "INVALID").unwrap().status, 700);
            assert!(
                route_fixture(&req, "INJECT")
                    .unwrap()
                    .reason
                    .contains("\r\n")
            );
            assert_eq!(route_fixture(&req, "DENY").unwrap().status, 403);
        }
    }
}
