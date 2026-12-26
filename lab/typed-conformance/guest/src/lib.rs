#[cfg(all(feature = "incompatible", feature = "forbidden"))]
compile_error!("select at most one fixture variant");
#[cfg(not(any(feature = "incompatible", feature = "forbidden")))]
wit_bindgen::generate!({ path: "../../../wit/scoped", world: "scoped-router" });
#[cfg(feature = "incompatible")]
wit_bindgen::generate!({ path: "../wit-incompatible", world: "scoped-router" });
#[cfg(feature = "forbidden")]
wit_bindgen::generate!({ path: "../wit-forbidden", world: "scoped-router" });
use ksip::scoped::model::{ErrorCode, Header, Target};
struct Fixture;
impl Guest for Fixture {
    fn handle(ctx: &Context, event: Event) -> Decision {
        let Event::IncomingRequest(event) = event;
        #[cfg(feature = "forbidden")]
        if event.method == "FORBIDDEN" {
            ksip::scoped::forbidden::escape();
        }
        if event.method == "TRAP" {
            core::arch::wasm32::unreachable();
        }
        if event.method == "LOOP" {
            loop {
                core::hint::spin_loop();
            }
        }
        if event.method == "READDENIED" {
            return if matches!(ctx.request_uri(), Err(ErrorCode::Denied)) {
                Decision::Relay(Target {
                    uri: "sip:100@target.invalid".into(),
                })
            } else {
                Decision::Drop
            };
        }
        if event.method == "NOEDIT" {
            return Decision::Relay(Target {
                uri: "sip:100@target.invalid".into(),
            });
        }
        if event.method == "BAD" {
            let result = ctx.append_header(&Header {
                name: "Via".into(),
                value: b"invalid".to_vec(),
            });
            return if matches!(result, Err(ErrorCode::Denied)) {
                Decision::Relay(Target {
                    uri: "sip:100@target.invalid".into(),
                })
            } else {
                Decision::Drop
            };
        }
        if !matches!(event.method.as_str(), "INVITE" | "CUSTOM") || !matches!(event.revision, 1 | 7)
        {
            return Decision::Drop;
        }
        if ctx.request_uri().as_deref() != Ok("sip:100@source.invalid") {
            return Decision::Drop;
        }
        if ctx.set_request_uri("sip:100@target.invalid").is_err() {
            return Decision::Relay(Target {
                uri: "sip:100@target.invalid".into(),
            });
        }
        if ctx
            .append_header(&Header {
                name: "X-Policy-Trace".into(),
                value: if cfg!(feature = "reload-v2") {
                    b"v2".to_vec()
                } else {
                    b"yes".to_vec()
                },
            })
            .is_err()
        {
            return Decision::Relay(Target {
                uri: "sip:100@target.invalid".into(),
            });
        }
        Decision::Relay(Target {
            uri: "sip:100@target.invalid".into(),
        })
    }
}
export!(Fixture);
