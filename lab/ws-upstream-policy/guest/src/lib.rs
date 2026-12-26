wit_bindgen::generate!({ path: "../../../wit", world: "router" });
use ksip::routing::types::Target;
struct Fixture;
impl Guest for Fixture {
    fn initialize(_: Initialization) -> Result<(), HostError> {
        Ok(())
    }
    fn on_request(ctx: &Context) -> Result<Decision, HostError> {
        let m = ctx.request_metadata()?;
        if m.method != "REGISTER"
            || m.request_uri != "sip:local.sip"
            || !m.source_address.is_empty()
            || !m.listener.is_empty()
            || m.transaction_id.is_some()
            || !ctx.body()?.is_empty()
            || !ctx.headers("X-Authorization-JWT")?.is_empty()
            || !ctx.headers("Contact")?.is_empty()
        {
            return Ok(Decision::Drop);
        }
        Ok(Decision::Relay(Target {
            uri: format!("sip:{}", env!("KSIP_WS_POLICY_TARGET")),
            listener: None,
        }))
    }
    fn on_event(_: &Context, _: Event) -> Result<Decision, HostError> {
        Ok(Decision::Drop)
    }
}
export!(Fixture);
