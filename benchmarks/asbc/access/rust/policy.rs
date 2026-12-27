// The native owner has already authenticated the identity, checked the
// requested recipient and reduced the request to policy-safe metadata.
use super::{LabDecision, Reply};

pub fn outbound(method: &str, uri: &str) -> LabDecision {
    let user = uri
        .strip_prefix("sip:")
        .and_then(|s| s.strip_suffix("@local.sip"))
        .filter(|s| {
            !s.is_empty()
                && s.bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"-_.+".contains(&c))
        });
    let allowed = match method {
        "REGISTER" => uri == "sip:local.sip",
        "INVITE" => user.is_some(),
        "SUBSCRIBE" => matches!(user, Some("100" | "m-alice" | "m-alice.blue")),
        _ => false,
    };
    if allowed {
        LabDecision::Relay("sip:127.0.0.1:5090")
    } else {
        LabDecision::Reply(Reply {
            status: 403,
            reason: "Forbidden",
        })
    }
}
