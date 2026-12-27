#[cfg(feature = "proxy-lab")]
pub fn route_proxy_lab(method: &str, uri: &str) -> LabDecision {
    if method == "OPTIONS" && (uri == "sip:health@sip.lab.invalid" || uri == "sip:health@localhost")
    {
        return LabDecision::Reply(Reply {
            status: 200,
            reason: "OK",
        });
    }
    if method == "INVITE" && uri == "sip:100@sip.lab.invalid" {
        return LabDecision::Relay("sip:100@asterisk-a.invalid");
    }
    LabDecision::Reply(Reply {
        status: 403,
        reason: "Forbidden",
    })
}
