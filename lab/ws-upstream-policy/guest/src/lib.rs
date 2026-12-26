wit_bindgen::generate!({ path: "../../../wit", world: "router" });
use ksip::routing::types::Target;
struct Fixture;
impl Guest for Fixture {
    fn initialize(_: Initialization) -> Result<(), HostError> {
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
        if !allowed_request
            || !m.source_address.is_empty()
            || !(m.listener.is_empty() || (m.listener == "pbx-inbound" && m.method == "INVITE"))
            || (m.listener == "pbx-inbound"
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
            uri: if m.listener == "pbx-inbound" && m.revision != u64::MAX {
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
export!(Fixture);
