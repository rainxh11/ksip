use crate::{Message, ParseError, ParseLimits, StartLine};

impl Message {
    /// Append authentication challenge fields from another challenge response.
    /// Fields retain their order, names and values; commas are not split.
    pub fn with_additional_challenges(
        &self,
        other: &Message,
        limits: &ParseLimits,
    ) -> Result<Message, ParseError> {
        let reason = match &self.start {
            StartLine::Response {
                status: 401 | 407,
                reason,
            } => reason,
            _ => return Err(ParseError::InvalidResponse),
        };
        if !matches!(
            other.start,
            StartLine::Response {
                status: 401 | 407,
                ..
            }
        ) {
            return Err(ParseError::InvalidResponse);
        }
        let challenges = other.headers.iter().filter(|header| {
            header.name.eq_ignore_ascii_case("www-authenticate")
                || header.name.eq_ignore_ascii_case("proxy-authenticate")
        });
        // Both possible response codes have the same serialized width.
        let mut bytes = b"SIP/2.0 401 \r\n\r\n"
            .len()
            .checked_add(reason.len())
            .ok_or(ParseError::LimitExceeded)?;
        for (index, header) in self.headers.iter().chain(challenges.clone()).enumerate() {
            if index >= limits.max_headers {
                return Err(ParseError::LimitExceeded);
            }
            bytes = bytes
                .checked_add(header.name.len())
                .and_then(|n| n.checked_add(header.value.len()))
                .and_then(|n| n.checked_add(4))
                .ok_or(ParseError::LimitExceeded)?;
        }
        if bytes > limits.max_header_bytes
            || self.body.len() > limits.max_body_bytes
            || bytes
                .checked_add(self.body.len())
                .is_none_or(|n| n > limits.max_message_bytes)
        {
            return Err(ParseError::LimitExceeded);
        }
        let mut merged = self.clone();
        merged.headers.extend(challenges.cloned());
        Ok(merged)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response(status: u16, headers: &str, body: &str) -> Message {
        let wire = format!(
            "SIP/2.0 {status} Test\r\n{headers}Content-Length: {}\r\n\r\n{body}",
            body.len()
        );
        Message::parse_datagram(wire.as_bytes(), &ParseLimits::default()).unwrap()
    }

    #[test]
    fn appends_all_challenges_without_splitting_or_other_fields() {
        let selected = response(
            401,
            "X-Keep: yes\r\nWWW-Authenticate: Digest realm=\"first\"\r\n",
            "body",
        );
        let other = response(
            407,
            "wWw-Authenticate: Digest realm=\"a,b\", nonce=\"x\"\r\nProxy-Authenticate: Basic realm=\"p\"\r\nWWW-Authenticate: Basic realm=\"q\"\r\nX-Ignore: no\r\n",
            "ignored",
        );
        let result = selected
            .with_additional_challenges(&other, &ParseLimits::default())
            .unwrap();
        assert_eq!(result.body(), b"body");
        assert_eq!(
            result.headers().collect::<Vec<_>>(),
            vec![
                ("X-Keep", "yes"),
                ("WWW-Authenticate", "Digest realm=\"first\""),
                ("Content-Length", "4"),
                ("wWw-Authenticate", "Digest realm=\"a,b\", nonce=\"x\""),
                ("Proxy-Authenticate", "Basic realm=\"p\""),
                ("WWW-Authenticate", "Basic realm=\"q\""),
            ]
        );
        assert_eq!(
            Message::parse_datagram(&result.serialize(), &ParseLimits::default()).unwrap(),
            result
        );
    }

    #[test]
    fn rejects_non_challenge_responses_and_requests() {
        let challenge = response(401, "", "");
        let ordinary = response(403, "WWW-Authenticate: x\r\n", "");
        let request = Message::parse_datagram(
            b"OPTIONS sip:a@example.com SIP/2.0\r\n\r\n",
            &ParseLimits::default(),
        )
        .unwrap();
        for invalid in [&ordinary, &request] {
            assert_eq!(
                challenge.with_additional_challenges(invalid, &ParseLimits::default()),
                Err(ParseError::InvalidResponse)
            );
            assert_eq!(
                invalid.with_additional_challenges(&challenge, &ParseLimits::default()),
                Err(ParseError::InvalidResponse)
            );
        }
    }

    #[test]
    fn enforces_exact_serialized_limits_before_copying() {
        let selected = response(407, "X-Keep: yes\r\n", "data");
        let other = response(
            401,
            "WWW-Authenticate: Digest a\r\nProxy-Authenticate: Digest b\r\n",
            "",
        );
        let merged = selected
            .with_additional_challenges(&other, &ParseLimits::default())
            .unwrap();
        let size = merged.serialize().len();
        let limits = ParseLimits {
            max_headers: merged.headers().count(),
            max_header_bytes: size - 4,
            max_message_bytes: size,
            max_body_bytes: 4,
            ..ParseLimits::default()
        };
        assert_eq!(
            selected
                .with_additional_challenges(&other, &limits)
                .unwrap(),
            merged
        );
        for bad in [
            ParseLimits {
                max_headers: limits.max_headers - 1,
                ..limits
            },
            ParseLimits {
                max_header_bytes: limits.max_header_bytes - 1,
                ..limits
            },
            ParseLimits {
                max_message_bytes: limits.max_message_bytes - 1,
                ..limits
            },
            ParseLimits {
                max_body_bytes: 3,
                ..limits
            },
        ] {
            assert_eq!(
                selected.with_additional_challenges(&other, &bad),
                Err(ParseError::LimitExceeded)
            );
        }
    }
}
