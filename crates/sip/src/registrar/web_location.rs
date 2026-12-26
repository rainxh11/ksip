//! Direct WebSocket INVITE identity checks. The caller authenticates the flow.
use super::{LocationInvite, RegisterError, aor_user, name_addr, one};
use crate::{Message, SipUri, StartLine};

/// Check the bounded Contact URI profile used by WebSocket registration.
/// This validates syntax only and does not resolve or authorize the host.
pub fn valid_websocket_location_contact(uri: &str, secure: bool) -> bool {
    if uri.len() > 512 || uri.contains(',') {
        return false;
    }
    let Ok(parsed) = SipUri::parse(uri) else {
        return false;
    };
    if parsed.user.is_none()
        || parsed.query.is_some()
        || (parsed.scheme == "sips" && !secure)
        || parsed.port == Some(0)
    {
        return false;
    }
    let mut transport_seen = false;
    for param in parsed.parameters() {
        if param.name.eq_ignore_ascii_case("transport") {
            if transport_seen
                || !param.value.is_some_and(|v| {
                    v.eq_ignore_ascii_case("ws") || (secure && v.eq_ignore_ascii_case("wss"))
                })
            {
                return false;
            }
            transport_seen = true;
        }
    }
    true
}

impl Message {
    /// Validate an initial local INVITE from a direct WS/WSS flow.
    /// The caller must authenticate the exact Contact URI against the live flow.
    pub fn location_invite_websocket<'a>(
        &'a self,
        domain: &str,
        secure: bool,
    ) -> Result<LocationInvite<'a>, RegisterError> {
        if domain.is_empty()
            || domain.len() > 253
            || !domain.is_ascii()
            || !domain
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        {
            return Err(RegisterError::Malformed);
        }
        let uri = match self.start_line() {
            StartLine::Request { method, uri } if method == "INVITE" => uri.as_str(),
            _ => return Err(RegisterError::Malformed),
        };
        self.max_forwards().map_err(|_| RegisterError::Malformed)?;
        self.local_response(100, "Trying")
            .map_err(|_| RegisterError::Malformed)?;
        let tx = self
            .transaction_fields()
            .map_err(|_| RegisterError::Malformed)?;
        let mut vias = self.header_values("via");
        let via = vias.next().ok_or(RegisterError::Malformed)?;
        if via.contains(',')
            || vias.next().is_some()
            || !(tx.via.transport.eq_ignore_ascii_case("WS")
                || (secure && tx.via.transport.eq_ignore_ascii_case("WSS")))
            || tx.from_tag.is_none()
            || tx.to_tag.is_some()
            || tx.call_id.len() > 128
            || ["route", "record-route", "path"]
                .iter()
                .any(|name| self.header_values(name).next().is_some())
        {
            return Err(RegisterError::Malformed);
        }
        // transaction_fields already checked address syntax, including display names.
        let address = |value: &'a str| {
            let start = value.find('<').ok_or(RegisterError::Malformed)?;
            name_addr(&value[start..])
        };
        let (from_uri, _) = address(one(self, "from")?)?;
        let (to_uri, _) = address(one(self, "to")?)?;
        let caller = aor_user(from_uri, domain)?;
        let recipient_user = aor_user(to_uri, domain)?;
        if aor_user(uri, domain)? != recipient_user {
            return Err(RegisterError::Unauthorized);
        }
        let (contact_uri, params) = name_addr(one(self, "contact")?)?;
        if !params.is_empty() || !valid_websocket_location_contact(contact_uri, secure) {
            return Err(RegisterError::Malformed);
        }
        Ok(LocationInvite {
            source_aor: format!("sip:{caller}@{}", domain.to_ascii_lowercase()),
            caller_contact_uri: contact_uri,
            recipient_aor: format!("sip:{recipient_user}@{}", domain.to_ascii_lowercase()),
            recipient_user,
        })
    }
}
