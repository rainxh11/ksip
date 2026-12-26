use crate::{Message, ParseError, ParseLimits, StartLine, canonical};

impl Message {
    /// Build a local 500 for a correlated downstream 503, retaining only its To tag.
    /// The response may include the proxy's top Via or have it already removed.
    pub fn local_failure_for_unavailable(&self, response: &Message) -> Result<Vec<u8>, ParseError> {
        if !matches!(&self.start, StartLine::Request { method, .. } if method != "ACK")
            || !matches!(response.start, StartLine::Response { status: 503, .. })
        {
            return Err(ParseError::InvalidResponse);
        }
        let request = self.transaction_fields()?;
        let remote = response.transaction_fields()?;
        let request_vias = self.via_chain()?;
        let response_vias = response.via_chain()?;
        let suffix = if response_vias.len() == request_vias.len() {
            &response_vias[..]
        } else if response_vias.len() == request_vias.len() + 1 {
            &response_vias[1..]
        } else {
            return Err(ParseError::InvalidResponse);
        };
        if !request_vias
            .iter()
            .zip(suffix)
            .all(|(a, b)| a.same_transaction_hop(b))
            || request.cseq_number != remote.cseq_number
            || request.cseq_method != remote.cseq_method
            || request.call_id != remote.call_id
            || request.from_tag != remote.from_tag
            || remote.to_tag.is_none()
            || request.to_tag.is_some_and(|tag| Some(tag) != remote.to_tag)
        {
            return Err(ParseError::InvalidResponse);
        }
        let tag = remote.to_tag.ok_or(ParseError::InvalidResponse)?;
        let mut headers = Vec::new();
        let mut bytes = 0usize;
        for header in &self.headers {
            let name = canonical(&header.name);
            if ["via", "from", "to", "call-id", "cseq"]
                .iter()
                .any(|expected| name.eq_ignore_ascii_case(expected))
            {
                bytes = bytes
                    .checked_add(header.name.len() + header.value.len() + 4)
                    .ok_or(ParseError::LimitExceeded)?;
                if bytes > ParseLimits::default().max_header_bytes {
                    return Err(ParseError::LimitExceeded);
                }
                let mut header = header.clone();
                if name.eq_ignore_ascii_case("to") && request.to_tag.is_none() {
                    if bytes.saturating_add(tag.len() + 5) > ParseLimits::default().max_header_bytes
                    {
                        return Err(ParseError::LimitExceeded);
                    }
                    header.value.push_str(";tag=");
                    header.value.push_str(tag);
                }
                headers.push(header);
            }
        }
        let trusted = Message {
            start: self.start.clone(),
            headers,
            body: Vec::new(),
        };
        let wire = trusted.local_response(500, "Server Internal Error")?;
        Message::parse_datagram(&wire, &ParseLimits::default())?;
        Ok(wire)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(wire: &str) -> Message {
        Message::parse_datagram(wire.as_bytes(), &ParseLimits::default()).unwrap()
    }

    fn request(to: &str) -> Message {
        parse(&format!(
            "INVITE sip:b@example.com SIP/2.0\r\nv: SIP/2.0/UDP client.example.com;branch=z9hG4bKclient\r\nf: <sip:a@example.com>;tag=from\r\nt: {to}\r\ni: call@example.com\r\nCSeq: 42 INVITE\r\nContent-Length: 0\r\n\r\n"
        ))
    }

    fn response(to: &str, extra_via: &str) -> Message {
        parse(&format!(
            "SIP/2.0 503 Unavailable\r\n{extra_via}v: SIP/2.0/UDP client.example.com;branch=z9hG4bKclient\r\nf: <sip:a@example.com>;tag=from\r\nt: {to}\r\ni: call@example.com\r\nCSeq: 42 INVITE\r\nRetry-After: 60\r\nContact: <sip:remote@example.com>\r\nX-Remote: untrusted\r\nContent-Length: 4\r\n\r\nbody"
        ))
    }

    #[test]
    fn builds_clean_failure_with_remote_tag_and_original_headers() {
        let original = request("<sip:b@example.com>");
        for extra in [
            "",
            "Via: SIP/2.0/UDP proxy.example.com;branch=z9hG4bKproxy\r\n",
        ] {
            let remote = response("<sip:other@example.com>;tag=remote", extra);
            let wire = original.local_failure_for_unavailable(&remote).unwrap();
            let result = parse(std::str::from_utf8(&wire).unwrap());
            assert!(matches!(
                result.start_line(),
                StartLine::Response { status: 500, .. }
            ));
            assert_eq!(
                result.header_values("to").next(),
                Some("<sip:b@example.com>;tag=remote")
            );
            assert_eq!(result.header_values("via").count(), 1);
            assert_eq!(result.header_values("retry-after").count(), 0);
            assert_eq!(result.header_values("contact").count(), 0);
            assert_eq!(result.header_values("x-remote").count(), 0);
            assert!(result.body().is_empty());
        }
        let tagged = request("<sip:b@example.com>;tag=existing");
        assert!(
            tagged
                .local_failure_for_unavailable(&response("<sip:b@example.com>;tag=existing", ""))
                .is_ok()
        );
        assert!(
            tagged
                .local_failure_for_unavailable(&response("<sip:b@example.com>;tag=changed", ""))
                .is_err()
        );
    }

    #[test]
    fn rejects_unrelated_and_malformed_responses() {
        let original = request("<sip:b@example.com>");
        let baseline = response("<sip:b@example.com>;tag=remote", "").serialize();
        let baseline = String::from_utf8(baseline).unwrap();
        for (old, new) in [
            ("503 Unavailable", "500 Unavailable"),
            ("call@example.com", "other@example.com"),
            ("42 INVITE", "43 INVITE"),
            ("42 INVITE", "42 BYE"),
            ("tag=from", "tag=other"),
            (";tag=remote", ""),
            ("z9hG4bKclient", "z9hG4bKother"),
        ] {
            assert!(
                original
                    .local_failure_for_unavailable(&parse(&baseline.replace(old, new)))
                    .is_err(),
                "{old} -> {new}"
            );
        }
        assert!(original.local_failure_for_unavailable(&original).is_err());
    }

    #[test]
    fn rejects_output_exceeding_default_limits() {
        let original = request("<sip:b@example.com>");
        let remote = response("<sip:b@example.com>;tag=remote", "");
        let mut wire = String::from_utf8(remote.serialize()).unwrap();
        wire = wire.replace("tag=remote", &format!("tag={}", "x".repeat(17_000)));
        let limits = ParseLimits {
            max_header_bytes: 32_768,
            ..ParseLimits::default()
        };
        let oversized = Message::parse_datagram(wire.as_bytes(), &limits).unwrap();
        assert_eq!(
            original.local_failure_for_unavailable(&oversized),
            Err(ParseError::LimitExceeded)
        );
    }
}
