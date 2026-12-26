//! Test-only real components with distinguishable offline-routing decisions.
wit_bindgen::generate!({ path: "../../../wit", world: "router" });
use ksip::routing::types::Target;
struct Fixture;
impl Guest for Fixture {
    fn initialize(_: Initialization) -> Result<(), HostError> { Ok(()) }
    fn on_request(ctx: &Context) -> Result<Decision, HostError> {
        let m = ctx.request_metadata()?;
        if !m.source_address.is_empty() || m.transaction_id.is_some()
            || !ctx.body()?.is_empty() || !ctx.headers("Contact")?.is_empty()
            || !ctx.headers("X-Authorization-JWT")?.is_empty() { return Ok(Decision::Drop); }
        let allowed = (m.method == "REGISTER" && m.request_uri == "sip:local.sip")
            || (m.method == "INVITE" && m.request_uri.starts_with("sip:") && m.request_uri.ends_with("@local.sip"));
        if !allowed { return Ok(Decision::Drop); }
        if m.listener == "pbx-offline" && env!("KSIP_PARKING_POLICY_MODE") == "deny" {
            return Ok(Decision::Drop);
        }
        if m.listener == "pbx-inbound" {
            match env!("KSIP_PARKING_POLICY_MODE") {
                "deny-inbound" => return Ok(Decision::Drop),
                "trap-inbound" => panic!("synthetic inbound policy trap"),
                _ => {}
            }
        }
        if !matches!(m.listener.as_str(), "" | "pbx-inbound" | "pbx-offline") { return Ok(Decision::Drop); }
        Ok(Decision::Relay(Target {
            uri: if m.listener == "pbx-inbound" || m.listener == "pbx-offline" { m.request_uri }
                else { "sip:127.0.0.1:5090".into() },
            listener: None,
        }))
    }
    fn on_event(_: &Context, _: Event) -> Result<Decision, HostError> { Ok(Decision::Drop) }
}
export!(Fixture);
