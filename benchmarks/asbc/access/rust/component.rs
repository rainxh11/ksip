//! Apply the SDK policy only to native, sanitized metadata. The native owner
//! resolves WS flows and is the final authority for admission and relay.
wit_bindgen::generate!({ path: "../../wit/deferred", world: "combined", generate_all });
use exports::ksip::deferred::policy::{Admission, Continuation, RegistrationEvent, Resolution};
use ksip::routing::types::{Target, Transport};

static INIT: std::sync::Mutex<Option<(u64, u32)>> = std::sync::Mutex::new(None);

struct Fixture;
impl Guest for Fixture {
    fn initialize(config: Initialization) -> Result<(), HostError> {
        *INIT.lock().unwrap() = Some((config.generation, config.state_schema));
        Ok(())
    }

    fn on_request(ctx: &Context) -> Result<Decision, HostError> {
        let m = ctx.request_metadata()?;
        let super::LabDecision::Relay(upstream) =
            super::policy::outbound(&m.method, &m.request_uri)
        else {
            return Ok(Decision::Drop);
        };
        if !m.source_address.is_empty()
            || m.transaction_id.is_some()
            || !ctx.body()?.is_empty()
            || !ctx.headers("X-Authorization-JWT")?.is_empty()
            || !ctx.headers("Contact")?.is_empty()
        {
            return Ok(Decision::Drop);
        }
        let uri = match (m.listener.as_str(), m.protocol) {
            ("", Transport::Ws) => upstream.into(),
            ("pbx-inbound" | "pbx-offline", Transport::Udp)
                if m.method == "INVITE"
                    && (m.listener != "pbx-offline" || mobile_uri(&m.request_uri)) =>
            {
                m.request_uri
            }
            _ => return Ok(Decision::Drop),
        };
        Ok(Decision::Relay(Target {
            uri,
            listener: None,
        }))
    }

    fn on_event(_: &Context, _: Event) -> Result<Decision, HostError> {
        Ok(Decision::Drop)
    }
}

include!("deferred.rs");
export!(Fixture);
