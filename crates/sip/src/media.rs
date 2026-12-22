use super::{Message, ParseError, ParseLimits, canonical, decimal};

impl Message {
    /// Replace a single, explicitly sized SDP body while preserving all other fields.
    /// SDP semantics and the rewritten media address must be validated by the caller.
    pub fn with_sdp_body(&self, body: &[u8]) -> Result<Self, ParseError> {
        let limits = ParseLimits::default();
        if body.is_empty() || body.len() > limits.max_body_bytes {
            return Err(ParseError::LimitExceeded);
        }
        let mut types = self.header_values("content-type");
        if !types
            .next()
            .is_some_and(|v| v.eq_ignore_ascii_case("application/sdp"))
            || types.next().is_some()
        {
            return Err(ParseError::InvalidHeader);
        }
        let mut lengths = self.header_values("content-length");
        if lengths.next().and_then(decimal) != Some(self.body.len())
            || lengths.next().is_some()
            || self.body.is_empty()
        {
            return Err(ParseError::InvalidLength);
        }
        let mut message = self.clone();
        let header = message
            .headers
            .iter_mut()
            .find(|h| canonical(&h.name).eq_ignore_ascii_case("content-length"))
            .ok_or(ParseError::InvalidLength)?;
        header.value = body.len().to_string();
        message.body = body.to_vec();
        // The new decimal length can also increase the serialized header size.
        Self::parse_datagram(&message.serialize(), &limits)?;
        Ok(message)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(headers: &str, body: &str) -> Result<Message, ParseError> {
        Message::parse_datagram(
            format!("INVITE sip:100@example.com SIP/2.0\r\n{headers}\r\n{body}").as_bytes(),
            &ParseLimits::default(),
        )
    }

    #[test]
    fn replaces_body_and_compact_length_without_changing_other_headers() {
        let original = parse("c: application/sdp\r\nX-Test: keep\r\nl: 3\r\n", "old").unwrap();
        let rewritten = original.with_sdp_body(b"new body").unwrap();
        assert_eq!(original.body(), b"old");
        assert_eq!(rewritten.serialize(), b"INVITE sip:100@example.com SIP/2.0\r\nc: application/sdp\r\nX-Test: keep\r\nl: 8\r\n\r\nnew body");
        assert_eq!(
            Message::parse_datagram(&rewritten.serialize(), &ParseLimits::default()).unwrap(),
            rewritten
        );
    }

    #[test]
    fn rejects_ambiguous_or_missing_content_metadata_and_oversize() {
        let ambiguous = parse(
            "Content-Type: application/sdp\r\nc: application/sdp\r\nContent-Length: 1\r\n",
            "x",
        )
        .unwrap();
        assert!(ambiguous.with_sdp_body(b"y").is_err());
        let wrong = parse("Content-Type: text/plain\r\nContent-Length: 1\r\n", "x").unwrap();
        assert!(wrong.with_sdp_body(b"y").is_err());
        let empty = parse("Content-Type: application/sdp\r\n", "").unwrap();
        assert!(empty.with_sdp_body(b"y").is_err());
        let valid = parse(
            "Content-Type: application/sdp\r\nContent-Length: 1\r\n",
            "x",
        )
        .unwrap();
        assert!(
            valid
                .with_sdp_body(&vec![0; ParseLimits::default().max_body_bytes + 1])
                .is_err()
        );
        assert!(
            parse(
                "Content-Type: application/sdp\r\nContent-Length: 2\r\n",
                "x"
            )
            .is_err()
        );
        assert!(
            parse(
                "Content-Type: application/sdp\r\nContent-Length: 1\r\nl: 1\r\n",
                "x"
            )
            .is_err()
        );
    }
}
