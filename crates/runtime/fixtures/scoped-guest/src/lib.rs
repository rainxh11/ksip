wit_bindgen::generate!({ path: "../../../../wit/scoped", world: "scoped-router" });
use ksip::scoped::model::{Header, Target};

struct Fixture;
impl Guest for Fixture {
    fn handle(ctx: &Context, event: Event) -> Decision {
        let Event::IncomingRequest(request) = event;
        if request.method == "TRAP" {
            core::arch::wasm32::unreachable();
        }
        if request.method == "BAD" {
            let _ = ctx.append_header(&Header { name: "Via".into(), value: b"invalid".to_vec() });
            return Decision::Relay(Target { uri: "sip:target@tenant.invalid".into() });
        }
        if request.method != "INVITE" || request.revision != 7 {
            return Decision::Drop;
        }
        ctx.set_request_uri("sip:edited@tenant.invalid").unwrap();
        ctx.append_header(&Header { name: "X-Scoped-Test".into(), value: b"yes".to_vec() }).unwrap();
        Decision::Relay(Target { uri: "sip:target@tenant.invalid".into() })
    }
}
export!(Fixture);
