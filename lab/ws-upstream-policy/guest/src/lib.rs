#[cfg(not(deferred_policy))]
wit_bindgen::generate!({ path: "../../../wit", world: "router" });
#[cfg(deferred_policy)]
wit_bindgen::generate!({ path: "../../../wit/deferred", world: "combined", generate_all });
#[cfg(deferred_policy)]
use exports::ksip::deferred::policy::{Admission, Continuation, RegistrationEvent, Resolution};
#[cfg(deferred_policy)]
static INIT: std::sync::Mutex<Option<(u64, u32)>> = std::sync::Mutex::new(None);
use ksip::routing::types::Target;
struct Fixture;
impl Guest for Fixture {
    fn initialize(config: Initialization) -> Result<(), HostError> {
        #[cfg(deferred_policy)]
        { *INIT.lock().unwrap() = Some((config.generation, config.state_schema)); }
        #[cfg(not(deferred_policy))]
        let _ = config;
        Ok(())
    }
    fn on_request(ctx: &Context) -> Result<Decision, HostError> {
        let m = ctx.request_metadata()?;
        let allowed_request = (m.method == "REGISTER" && m.request_uri == "sip:local.sip")
            || (m.method == "INVITE"
                && m.request_uri
                    .strip_prefix("sip:")
                    .and_then(|uri| uri.strip_suffix("@local.sip"))
                    .is_some_and(|user| {
                        !user.is_empty()
                            && user
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b"-_.+".contains(&b))
                    }));
        let offline_mobile = m.listener != "pbx-offline"
            || m.request_uri
                .strip_prefix("sip:m-")
                .and_then(|uri| uri.strip_suffix("@local.sip"))
                .is_some_and(|user| user.contains('.'));
        if !allowed_request
            || !offline_mobile
            || !m.source_address.is_empty()
            || !(m.listener.is_empty()
                || (matches!(m.listener.as_str(), "pbx-inbound" | "pbx-offline")
                    && m.method == "INVITE"))
            || (matches!(m.listener.as_str(), "pbx-inbound" | "pbx-offline")
                && !matches!(m.protocol, ksip::routing::types::Transport::Udp))
            || (m.listener.is_empty() && !matches!(m.protocol, ksip::routing::types::Transport::Ws))
            || m.transaction_id.is_some()
            || !ctx.body()?.is_empty()
            || !ctx.headers("X-Authorization-JWT")?.is_empty()
            || !ctx.headers("Contact")?.is_empty()
        {
            return Ok(Decision::Drop);
        }
        Ok(Decision::Relay(Target {
            uri: if matches!(m.listener.as_str(), "pbx-inbound" | "pbx-offline")
                && m.revision != u64::MAX
            {
                m.request_uri
            } else {
                format!("sip:{}", env!("KSIP_WS_POLICY_TARGET"))
            },
            listener: None,
        }))
    }
    fn on_event(_: &Context, _: Event) -> Result<Decision, HostError> {
        Ok(Decision::Drop)
    }
}
include!("deferred.rs");
export!(Fixture);
