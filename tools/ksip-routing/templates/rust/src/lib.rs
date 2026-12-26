//! Edit this policy to select explicitly authorized destinations.
mod sdk;
use sdk::Decision;

pub fn route(method: &str, uri: &str) -> Decision {
    match (method, uri) {
        ("OPTIONS", _) => Decision::Reply(200, "OK"),
        ("ACK" | "CANCEL", _) => Decision::Drop,
        // This is an exact synthetic lab destination, not an open relay.
        ("INVITE", "sip:100@sip.lab.invalid") => Decision::Relay("sip:100@asterisk-a.invalid"),
        _ => Decision::Reply(405, "Method Not Allowed"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn routes_only_explicit_destination() {
        assert_eq!(route("OPTIONS", "anything"), Decision::Reply(200, "OK"));
        assert_eq!(
            route("INVITE", "sip:100@sip.lab.invalid"),
            Decision::Relay("sip:100@asterisk-a.invalid")
        );
        for method in ["ACK", "CANCEL"] {
            assert_eq!(route(method, "sip:100@sip.lab.invalid"), Decision::Drop);
        }
        for (method, uri) in [
            ("INVITE", "sip:101@sip.lab.invalid"),
            ("INVITE", "sip:100@sip.lab.invalid.evil"),
            ("BYE", "sip:100@sip.lab.invalid"),
            ("invite", "sip:100@sip.lab.invalid"),
        ] {
            assert_eq!(
                route(method, uri),
                Decision::Reply(405, "Method Not Allowed")
            );
        }
    }
}
