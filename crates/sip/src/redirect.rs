use std::net::SocketAddr;

use crate::{Message, SipUri, StartLine};

impl Message {
    /// Authorize only an exact, single-contact 302 to the configured alternate.
    /// This predicate does not perform recursion or authorize any further hop.
    pub fn authorizes_redirect(&self, user: &str, alternate: SocketAddr) -> bool {
        if !matches!(self.start_line(), StartLine::Response { status: 302, .. })
            || user.is_empty()
            || user.len() > 2048
            || !user.bytes().all(|b| b.is_ascii_digit())
            || self.header_values("expires").next().is_some()
        {
            return false;
        }
        let mut contacts = self.header_values("contact");
        let Some(contact) = contacts.next() else {
            return false;
        };
        if contacts.next().is_some() {
            return false;
        }
        let uri = contact
            .strip_prefix('<')
            .and_then(|value| value.strip_suffix('>'))
            .unwrap_or(contact);
        let Ok(parsed) = SipUri::parse(uri) else {
            return false;
        };
        if parsed.scheme != "sip" || parsed.user != Some(user) {
            return false;
        }
        // Comparing the complete suffix also rejects parameters, URI headers,
        // escaped text, alternate address spellings and noncanonical ports.
        uri.strip_prefix("sip:")
            .and_then(|value| value.strip_prefix(user))
            .and_then(|value| value.strip_prefix('@'))
            .is_some_and(|value| value == alternate.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ParseLimits;

    fn message(start: &str, headers: &str) -> Message {
        let wire = format!("{start}\r\n{headers}Content-Length: 0\r\n\r\n");
        Message::parse_datagram(wire.as_bytes(), &ParseLimits::default()).unwrap()
    }

    #[test]
    fn accepts_only_canonical_single_contacts() {
        let v4 = "192.0.2.10:5060".parse().unwrap();
        let v6 = "[2001:db8::1]:5070".parse().unwrap();
        for header in [
            "Contact: sip:123@192.0.2.10:5060\r\n",
            "m: <sip:123@192.0.2.10:5060>\r\n",
        ] {
            assert!(message("SIP/2.0 302 Moved", header).authorizes_redirect("123", v4));
        }
        assert!(
            message(
                "SIP/2.0 302 Moved",
                "Contact: <sip:123@[2001:db8::1]:5070>\r\n"
            )
            .authorizes_redirect("123", v6)
        );
        assert!(
            !message(
                "SIP/2.0 302 Moved",
                "Contact: sip:123@[2001:0db8::1]:5070\r\n"
            )
            .authorizes_redirect("123", v6)
        );
    }

    #[test]
    fn rejects_ambiguous_expired_and_unauthorized_redirects() {
        let alternate = "192.0.2.10:5060".parse().unwrap();
        for value in [
            "*",
            "sip:124@192.0.2.10:5060",
            "sip:123@192.0.2.11:5060",
            "sip:123@192.0.2.10:5061",
            "sip:123@192.0.2.10",
            "sip:123@192.0.2.10:05060",
            "sips:123@192.0.2.10:5060",
            "sip:123:pw@192.0.2.10:5060",
            "sip:%31%32%33@192.0.2.10:5060",
            "sip:123@192.0.2.10:5060;transport=udp",
            "sip:123@192.0.2.10:5060?subject=x",
            "<sip:123@192.0.2.10:5060>;expires=0",
            "<sip:123@192.0.2.10:5060>;q=1",
            "Name <sip:123@192.0.2.10:5060>",
            "< sip:123@192.0.2.10:5060>",
            "<<sip:123@192.0.2.10:5060>>",
            "sip:123@192.0.2.10:5060,sip:123@192.0.2.10:5060",
        ] {
            let headers = format!("Contact: {value}\r\n");
            assert!(
                !message("SIP/2.0 302 Moved", &headers).authorizes_redirect("123", alternate),
                "{value}"
            );
        }
        for headers in [
            "",
            "Contact: sip:123@192.0.2.10:5060\r\nm: sip:123@192.0.2.10:5060\r\n",
            "Contact: sip:123@192.0.2.10:5060\r\nExpires: 0\r\n",
            "Contact: sip:123@192.0.2.10:5060\r\neXpIrEs: 3600\r\n",
        ] {
            assert!(!message("SIP/2.0 302 Moved", headers).authorizes_redirect("123", alternate));
        }
        let headers = "Contact: sip:123@192.0.2.10:5060\r\n";
        assert!(!message("SIP/2.0 301 Moved", headers).authorizes_redirect("123", alternate));
        assert!(
            !message("INVITE sip:123@192.0.2.10:5060 SIP/2.0", headers)
                .authorizes_redirect("123", alternate)
        );
        assert!(!message("SIP/2.0 302 Moved", headers).authorizes_redirect("", alternate));
        assert!(!message("SIP/2.0 302 Moved", headers).authorizes_redirect("alice", alternate));
    }
}
