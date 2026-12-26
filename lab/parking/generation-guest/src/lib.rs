//! Test-only real components with distinguishable offline-routing decisions.
#[cfg(not(typed_policy))]
wit_bindgen::generate!({ path: "../../../wit", world: "router" });
#[cfg(typed_policy)]
wit_bindgen::generate!({ path: "../../../wit/deferred", world: "combined", generate_all });
use ksip::routing::types::Target;
#[cfg(typed_policy)]
use exports::ksip::deferred::policy::{Admission, Continuation, RegistrationEvent, Resolution, Trigger};
#[cfg(typed_policy)]
static INIT: std::sync::Mutex<Option<(u64, u32)>> = std::sync::Mutex::new(None);
struct Fixture;
impl Guest for Fixture {
    fn initialize(config: Initialization) -> Result<(), HostError> {
        #[cfg(typed_policy)]
        { *INIT.lock().unwrap() = Some((config.generation, config.state_schema)); }
        #[cfg(not(typed_policy))]
        let _ = config;
        Ok(())
    }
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
#[cfg(typed_policy)]
fn state(generation: u64, uri: &str, registration_revision: u64) -> Vec<u8> {
    let mut bytes = generation.to_le_bytes().to_vec();
    bytes.extend_from_slice(&registration_revision.to_le_bytes());
    bytes.extend_from_slice(b"ksip-fixture\0");
    bytes.extend_from_slice(uri.as_bytes());
    bytes
}
#[cfg(typed_policy)]
impl exports::ksip::deferred::policy::Guest for Fixture {
    fn admit(input: Admission) -> Option<Continuation> {
        let (generation, schema) = (*INIT.lock().unwrap())?;
        if input.generation != generation || input.revision == 0 || input.request_uri.is_empty() { return None; }
        match env!("KSIP_PARKING_POLICY_MODE") {
            "typed-reject" => None,
            "typed-oversize" => Some(Continuation { schema, state: vec![0; 257] }),
            "typed-schema" => Some(Continuation { schema: schema.wrapping_add(1), state: vec![] }),
            _ => Some(Continuation { schema, state: state(generation, &input.request_uri, input.registration_revision) }),
        }
    }
    fn resume(input: RegistrationEvent) -> Resolution {
        if env!("KSIP_PARKING_POLICY_MODE") == "typed-trap" { panic!("synthetic resume trap"); }
        if env!("KSIP_PARKING_POLICY_MODE") == "typed-deny" { return Resolution::Deny; }
        let Some((generation, schema)) = *INIT.lock().unwrap() else { return Resolution::Deny; };
        if input.generation != generation || input.revision == 0 || input.remaining_ms == 0
            || input.saved.schema != schema || input.saved.state.len() < 16
            || (env!("KSIP_PARKING_POLICY_MODE") == "typed-registration-only" && matches!(input.cause, Trigger::Wake)) {
            return Resolution::Deny;
        }
        let prior = u64::from_le_bytes(input.saved.state[8..16].try_into().unwrap());
        if input.registration_revision <= prior || input.saved.state != state(generation, &input.request_uri, prior) {
            return Resolution::Deny;
        }
        Resolution::Append
    }
}
#[cfg(late_fork)]
impl exports::ksip::deferred::late_fork::Guest for Fixture {
    fn authorize(input: RegistrationEvent) -> Resolution {
        match env!("KSIP_PARKING_POLICY_MODE") {
            "typed-fork-deny" | "typed-live-deny" => Resolution::Deny,
            "typed-fork-trap" | "typed-live-trap" => panic!("synthetic late fork trap"),
            _ => <Self as exports::ksip::deferred::policy::Guest>::resume(input),
        }
    }
}
#[cfg(live_fork)]
impl exports::ksip::deferred::live_fork::Guest for Fixture {
    fn authorize(input: Admission) -> Resolution {
        let Some((generation, _)) = *INIT.lock().unwrap() else { return Resolution::Deny; };
        if generation == 0 || input.generation != generation || input.revision == 0
            || input.registration_revision == 0 || input.request_uri != "sip:m-alice.blue@local.sip" {
            return Resolution::Deny;
        }
        match env!("KSIP_PARKING_POLICY_MODE") {
            "typed-live-deny" => Resolution::Deny,
            "typed-live-trap" => panic!("synthetic live fork trap"),
            _ => Resolution::Append,
        }
    }
}
export!(Fixture);
