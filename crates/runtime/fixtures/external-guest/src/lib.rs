//! Test-only component probe. No host environment or filesystem imports.
wit_bindgen::generate!({ path: "../../../../wit", world: "router" });
use ksip::routing::types::Reply;

struct Fixture;

impl Guest for Fixture {
    fn initialize(_: Initialization) -> Result<(), HostError> {
        Ok(())
    }

    fn on_request(ctx: &Context) -> Result<Decision, HostError> {
        let metadata = ctx.request_metadata()?;
        assert_eq!(metadata.method, "INVITE");
        let fields = wasip2::http::types::Fields::new();
        assert!(fields.entries().is_empty());
        Ok(Decision::Respond(Reply {
            status: 403,
            reason: None,
        }))
    }

    fn on_event(_: &Context, _: Event) -> Result<Decision, HostError> {
        Ok(Decision::Drop)
    }
}

export!(Fixture);
