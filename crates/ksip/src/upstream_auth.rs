//! Host-only preparation of a single authenticated downstream retry.
//!
//! The transaction owner must call this only for a currently live branch, commit
//! the returned attempt atomically against its revision, and send the ACK before
//! the retry. This helper does not send messages or authorize destinations.
use digest_auth::{AuthContext, HttpMethod, Qop};
use ksip_sip::{Message, ParseLimits, StartLine};
use ring::rand::{SecureRandom, SystemRandom};
use std::{collections::HashSet, net::SocketAddr};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Unmatched,
    InvalidChallenge,
    Unsupported,
    AlreadyRetried,
    InvalidRequest,
    Random,
}

/// The caller must not log or expose this object or its serialized messages.
pub struct Retry {
    pub ack: Option<Message>,
    pub request: Message,
}

/// One instance per downstream attempt. The caller serializes access and
/// discards it when the owning transaction terminates or changes revision.
pub struct RetryOnce {
    used: bool,
}

impl Default for RetryOnce {
    fn default() -> Self {
        Self::new()
    }
}

impl RetryOnce {
    pub fn new() -> Self {
        Self { used: false }
    }

    /// Prepare a retry only for a response received from the configured peer.
    /// The credentials and expected realm must come from host-owned configuration.
    #[allow(clippy::too_many_arguments)]
    pub fn prepare(
        &mut self,
        request: &Message,
        response: &Message,
        peer: SocketAddr,
        expected_peer: SocketAddr,
        username: &str,
        password: &str,
        realm: &str,
    ) -> Result<Retry, Error> {
        if self.used {
            return Err(Error::AlreadyRetried);
        }
        if peer != expected_peer {
            return Err(Error::Unmatched);
        }
        if username.is_empty()
            || username.len() > 512
            || !username.is_ascii()
            || username.bytes().any(|b| b < 32 || b == 127)
            || password.len() > 4096
        {
            return Err(Error::InvalidRequest);
        }
        let (method, uri) = match request.start_line() {
            StartLine::Request { method, uri } if method == "REGISTER" || method == "INVITE" => {
                (method.as_str(), uri.as_str())
            }
            _ => return Err(Error::Unsupported),
        };
        let (challenge_name, auth_name) = match response.start_line() {
            StartLine::Response { status: 401, .. } => ("www-authenticate", "Authorization"),
            StartLine::Response { status: 407, .. } => {
                ("proxy-authenticate", "Proxy-Authorization")
            }
            _ => return Err(Error::Unmatched),
        };
        let original = request
            .transaction_fields()
            .map_err(|_| Error::InvalidRequest)?;
        let reply = response
            .transaction_fields()
            .map_err(|_| Error::Unmatched)?;
        if !original.via.same_transaction_hop(&reply.via)
            || original.call_id != reply.call_id
            || original.cseq_number != reply.cseq_number
            || original.cseq_method != reply.cseq_method
            || original.from_tag != reply.from_tag
            || (original.to_tag.is_some() && original.to_tag != reply.to_tag)
        {
            return Err(Error::Unmatched);
        }
        if request.header_values("authorization").next().is_some()
            || request
                .header_values("proxy-authorization")
                .next()
                .is_some()
        {
            return Err(Error::AlreadyRetried);
        }
        let mut challenges = response.header_values(challenge_name);
        let challenge = challenges.next().ok_or(Error::InvalidChallenge)?;
        if challenges.next().is_some() || !valid_directives(challenge) {
            return Err(Error::InvalidChallenge);
        }
        let mut prompt = digest_auth::parse(challenge).map_err(|_| Error::InvalidChallenge)?;
        if prompt.stale || prompt.realm != realm || prompt.nonce.is_empty() || prompt.userhash {
            return Err(Error::InvalidChallenge);
        }
        // Use qop=auth only; no implicit auth-int downgrade or unsupported body handling.
        if let Some(qops) = &prompt.qop {
            if !qops.contains(&Qop::AUTH) {
                return Err(Error::Unsupported);
            }
            prompt.qop = Some(vec![Qop::AUTH]);
        }
        let next_cseq = original
            .cseq_number
            .checked_add(1)
            .filter(|n| *n <= 2_147_483_647)
            .ok_or(Error::InvalidRequest)?;
        let mut random = [0u8; 16];
        SystemRandom::new()
            .fill(&mut random)
            .map_err(|_| Error::Random)?;
        let branch = format!(
            "z9hG4bK-ksip-auth-{}",
            random
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        );
        let context = AuthContext::new_with_method(
            username,
            password,
            uri,
            None::<&[u8]>,
            HttpMethod::from(method),
        );
        let authorization = prompt
            .respond(&context)
            .map_err(|_| Error::InvalidChallenge)?
            .to_string();
        let ack = if method == "INVITE" {
            Some(
                request
                    .derive_non2xx_ack(response)
                    .map_err(|_| Error::Unmatched)?,
            )
        } else {
            None
        };
        let retry = rewrite(
            request,
            method,
            uri,
            original.via.branch,
            &branch,
            next_cseq,
            auth_name,
            &authorization,
        )?;
        self.used = true;
        Ok(Retry {
            ack,
            request: retry,
        })
    }
}

// The upstream library accepts duplicate fields and arbitrary junk; enforce a
// bounded, unambiguous subset before passing the challenge to it.
fn valid_directives(input: &str) -> bool {
    if input.len() > 4096 || !input.is_ascii() || input.bytes().any(|b| b < 32 || b == 127) {
        return false;
    }
    let Some(rest) = input.strip_prefix("Digest ") else {
        return false;
    };
    let mut names = HashSet::new();
    let mut start = 0;
    let mut quoted = false;
    for (i, b) in rest.bytes().enumerate() {
        if b == b'\\' {
            return false;
        }
        if b == b'"' {
            quoted = !quoted;
        }
        if b == b',' && !quoted {
            if !directive(&rest[start..i], &mut names) {
                return false;
            }
            start = i + 1;
        }
    }
    !quoted && directive(&rest[start..], &mut names)
}

fn directive(input: &str, names: &mut HashSet<String>) -> bool {
    let Some((name, value)) = input.trim().split_once('=') else {
        return false;
    };
    if name.is_empty()
        || !name.bytes().all(|b| b.is_ascii_lowercase() || b == b'-')
        || !names.insert(name.to_owned())
    {
        return false;
    }
    let value = value.trim();
    if value.is_empty() {
        return false;
    }
    if value.starts_with('"') {
        value.len() >= 2 && value.ends_with('"') && !value[1..value.len() - 1].contains('"')
    } else {
        !value.bytes().any(|b| b.is_ascii_whitespace() || b == b'"')
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(method: &str) -> Message {
        let raw = format!(
            "{method} sip:service@lab.invalid SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK-original\r\nFrom: <sip:a@lab.invalid>;tag=caller\r\nTo: <sip:a@lab.invalid>\r\nCall-ID: id-lab\r\nCSeq: 7 {method}\r\nMax-Forwards: 69\r\nContent-Length: 0\r\n\r\n"
        );
        Message::parse_datagram(raw.as_bytes(), &ParseLimits::default()).unwrap()
    }
    fn response(method: &str, status: u16, header: &str) -> Message {
        let name = if status == 407 {
            "Proxy-Authenticate"
        } else {
            "WWW-Authenticate"
        };
        let raw = format!(
            "SIP/2.0 {status} Challenge\r\nVia: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK-original\r\nFrom: <sip:a@lab.invalid>;tag=caller\r\nTo: <sip:a@lab.invalid>;tag=server\r\nCall-ID: id-lab\r\nCSeq: 7 {method}\r\n{name}: {header}\r\nContent-Length: 0\r\n\r\n"
        );
        Message::parse_datagram(raw.as_bytes(), &ParseLimits::default()).unwrap()
    }
    fn peer() -> SocketAddr {
        "127.0.0.1:5060".parse().unwrap()
    }
    fn prepare(
        state: &mut RetryOnce,
        method: &str,
        status: u16,
        header: &str,
    ) -> Result<Retry, Error> {
        state.prepare(
            &request(method),
            &response(method, status, header),
            peer(),
            peer(),
            "alice",
            "synthetic-password",
            "asterisk",
        )
    }

    #[test]
    fn digest_challenges_create_distinct_retry_and_invite_ack() {
        for (method, status, auth) in [
            ("REGISTER", 401, "authorization"),
            ("INVITE", 407, "proxy-authorization"),
        ] {
            let mut state = RetryOnce::new();
            let result = prepare(
                &mut state,
                method,
                status,
                r#"Digest realm="asterisk", nonce="example==", algorithm=MD5, qop="auth""#,
            )
            .unwrap();
            let old = request(method);
            let original = old.transaction_fields().unwrap();
            let retry = result.request.transaction_fields().unwrap();
            assert_eq!(retry.cseq_number, 8);
            assert_eq!(retry.call_id, original.call_id);
            assert_ne!(retry.via.branch, original.via.branch);
            let authorization = result.request.header_values(auth).next().unwrap();
            assert!(authorization.contains("algorithm=MD5"));
            assert!(authorization.contains("uri=\"sip:service@lab.invalid\""));
            assert!(!authorization.contains("synthetic-password"));
            if method == "INVITE" {
                let ack = result.ack.unwrap();
                let ack_fields = ack.transaction_fields().unwrap();
                assert_eq!(ack_fields.via.branch, original.via.branch);
                assert_eq!(ack_fields.cseq_number, 7);
                assert_eq!(ack_fields.cseq_method, "ACK");
            } else {
                assert!(result.ack.is_none());
            }
            assert!(matches!(
                prepare(
                    &mut state,
                    method,
                    status,
                    r#"Digest realm="asterisk", nonce="other""#
                ),
                Err(Error::AlreadyRetried)
            ));
        }
    }

    #[test]
    fn rejects_untrusted_ambiguous_stale_and_unsupported_challenges() {
        for challenge in [
            r#"Digest realm="asterisk", realm="asterisk", nonce="n""#,
            r#"Digest realm="asterisk", nonce="n", stale=true"#,
            r#"Digest realm="other", nonce="n""#,
            r#"Basic realm="asterisk", nonce="n""#,
            r#"Digest realm="asterisk", nonce="n", qop="auth-int""#,
        ] {
            assert!(prepare(&mut RetryOnce::new(), "REGISTER", 401, challenge).is_err());
        }
        let mut state = RetryOnce::new();
        assert!(matches!(
            state.prepare(
                &request("REGISTER"),
                &response("REGISTER", 401, r#"Digest realm="asterisk", nonce="n""#),
                "127.0.0.1:5061".parse().unwrap(),
                peer(),
                "alice",
                "synthetic-password",
                "asterisk"
            ),
            Err(Error::Unmatched)
        ));
        assert!(
            prepare(
                &mut state,
                "REGISTER",
                401,
                r#"Digest realm="asterisk", nonce="n", algorithm=SHA-256, qop="auth""#
            )
            .is_ok()
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn rewrite(
    request: &Message,
    method: &str,
    uri: &str,
    old_branch: &str,
    branch: &str,
    cseq: u32,
    auth_name: &str,
    authorization: &str,
) -> Result<Message, Error> {
    let mut wire = format!("{method} {uri} SIP/2.0\r\n");
    let mut top = true;
    for (name, value) in request.headers() {
        if name.eq_ignore_ascii_case("via") || name.eq_ignore_ascii_case("v") {
            if top {
                let (first, rest) = value.split_once(',').map_or((value, ""), |(a, b)| (a, b));
                let mut parts = first.split(';');
                let mut new_via = parts.next().ok_or(Error::InvalidRequest)?.to_owned();
                let mut replaced = false;
                for p in parts {
                    new_via.push(';');
                    if let Some((key, val)) = p.split_once('=')
                        && key.trim().eq_ignore_ascii_case("branch")
                        && val.trim() == old_branch
                    {
                        new_via.push_str("branch=");
                        new_via.push_str(branch);
                        replaced = true;
                        continue;
                    }
                    new_via.push_str(p);
                }
                if !replaced {
                    return Err(Error::InvalidRequest);
                }
                if !rest.is_empty() {
                    new_via.push(',');
                    new_via.push_str(rest);
                }
                wire.push_str(&format!("{name}: {new_via}\r\n"));
                top = false;
            } else {
                wire.push_str(&format!("{name}: {value}\r\n"));
            }
        } else if name.eq_ignore_ascii_case("cseq") {
            wire.push_str(&format!("{name}: {cseq} {method}\r\n"));
        } else {
            wire.push_str(&format!("{name}: {value}\r\n"));
        }
    }
    wire.push_str(&format!("{auth_name}: {authorization}\r\n\r\n"));
    let mut bytes = wire.into_bytes();
    bytes.extend_from_slice(request.body());
    Message::parse_datagram(&bytes, &ParseLimits::default()).map_err(|_| Error::InvalidRequest)
}
