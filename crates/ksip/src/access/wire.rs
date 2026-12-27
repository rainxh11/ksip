//! Narrow initial WebSocket ingress transformation after native authentication.
use ksip_sip::{Message, ParseLimits, StartLine};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Invalid,
    Unsupported,
}

/// The caller must bind the SIP login to the attested user and tenant through
/// an authorized host account mapping before constructing this value.
pub struct Identity<'a> {
    pub user: &'a str,
    pub sip_user: &'a str,
    pub tenant: &'a str,
}

pub struct Transformed {
    pub message: Message,
    pub original_contact: Option<String>,
}

fn atom(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}

fn rewrite_address(value: &str, identity: &Identity<'_>) -> Result<String, Error> {
    let start = value.find('<').ok_or(Error::Invalid)?;
    let end = value.find('>').ok_or(Error::Invalid)?;
    if end <= start || value[end + 1..].contains(['<', '>']) {
        return Err(Error::Invalid);
    }
    let uri = &value[start + 1..end];
    let rest = uri.strip_prefix("sip:").ok_or(Error::Invalid)?;
    let (user, host) = rest.split_once('@').ok_or(Error::Invalid)?;
    if !user.eq_ignore_ascii_case(identity.sip_user) || host.is_empty() || host.contains('@') {
        return Err(Error::Invalid);
    }
    Ok(format!(
        "{}<sip:{}.{}@{}>{}",
        &value[..start],
        identity.sip_user,
        identity.tenant,
        host,
        &value[end + 1..]
    ))
}

fn header_is(name: &str, full: &str, compact: &str) -> bool {
    name.eq_ignore_ascii_case(full) || name.eq_ignore_ascii_case(compact)
}

/// Transform only initial INVITE and REGISTER. Native transaction processing must
/// reuse the pinned branch for ACK/CANCEL and handle established dialog routing.
pub fn initial(
    message: &Message,
    identity: Identity<'_>,
    proxy_host: &str,
) -> Result<Transformed, Error> {
    if !atom(identity.user)
        || !atom(identity.sip_user)
        || !atom(identity.tenant)
        || proxy_host.is_empty()
        || proxy_host.len() > 255
        || !proxy_host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-:[]".contains(&b))
    {
        return Err(Error::Invalid);
    }
    let StartLine::Request { method, uri } = message.start_line() else {
        return Err(Error::Unsupported);
    };
    if method != "REGISTER" && method != "INVITE" {
        return Err(Error::Unsupported);
    }
    let tx = message.transaction_fields().map_err(|_| Error::Invalid)?;
    if method == "INVITE" && tx.to_tag.is_some() {
        return Err(Error::Unsupported);
    }
    let mut from_count = 0;
    let mut to_count = 0;
    let mut contact_count = 0;
    let mut original_contact = None;
    let mut out = format!("{method} {uri} SIP/2.0\r\n");
    for (name, value) in message.headers() {
        let value = if header_is(name, "from", "f") {
            from_count += 1;
            rewrite_address(value, &identity)?
        } else if header_is(name, "to", "t") && method == "REGISTER" {
            to_count += 1;
            rewrite_address(value, &identity)?
        } else if header_is(name, "contact", "m") {
            contact_count += 1;
            if contact_count > 1 || value.contains(',') {
                return Err(Error::Unsupported);
            }
            original_contact = Some(value.to_owned());
            if value.trim() == "*" && method == "REGISTER" {
                "*".to_owned()
            } else {
                let end = value.find('>').ok_or(Error::Unsupported)?;
                let mut expiry = None;
                for param in value[end + 1..].split(';').filter(|p| !p.trim().is_empty()) {
                    let (key, val) = param.trim().split_once('=').ok_or(Error::Unsupported)?;
                    if key.eq_ignore_ascii_case("expires") {
                        if expiry.is_some()
                            || val.is_empty()
                            || !val.bytes().all(|b| b.is_ascii_digit())
                            || val.parse::<u32>().is_err()
                        {
                            return Err(Error::Invalid);
                        }
                        expiry = Some(val);
                    }
                }
                format!(
                    "<sip:{}@{}>{}",
                    identity.sip_user,
                    proxy_host,
                    expiry.map_or(String::new(), |v| format!(";expires={v}"))
                )
            }
        } else {
            let lower = name.to_ascii_lowercase();
            if matches!(
                lower.as_str(),
                "route"
                    | "path"
                    | "x-authorization-jwt"
                    | "x-environment"
                    | "authorization"
                    | "proxy-authorization"
                    | "x-correlation-id"
            ) || crate::push::headers::private(&lower)
            {
                continue;
            }
            value.to_owned()
        };
        out.push_str(name);
        out.push_str(": ");
        out.push_str(&value);
        out.push_str("\r\n");
    }
    if from_count != 1 || (method == "REGISTER" && to_count != 1) {
        return Err(Error::Invalid);
    }
    let mut bytes = out.into_bytes();
    bytes.extend_from_slice(b"\r\n");
    bytes.extend_from_slice(message.body());
    let transformed =
        Message::parse_datagram(&bytes, &ParseLimits::default()).map_err(|_| Error::Invalid)?;
    Ok(Transformed {
        message: transformed,
        original_contact,
    })
}

/// Restore a saved client Contact only after native response correlation.
pub fn restore_register_contact(
    response: &Message,
    original_contact: &str,
) -> Result<Message, Error> {
    let StartLine::Response { status, reason } = response.start_line() else {
        return Err(Error::Invalid);
    };
    let tx = response.transaction_fields().map_err(|_| Error::Invalid)?;
    if tx.cseq_method != "REGISTER"
        || original_contact.len() > 2048
        || original_contact.contains(['\r', '\n'])
    {
        return Err(Error::Invalid);
    }
    let mut out = format!("SIP/2.0 {status} {reason}\r\n");
    let mut inserted = false;
    for (name, value) in response.headers() {
        if header_is(name, "contact", "m") {
            if !inserted {
                out.push_str("Contact: ");
                out.push_str(original_contact);
                out.push_str("\r\n");
                inserted = true;
            }
        } else {
            out.push_str(name);
            out.push_str(": ");
            out.push_str(value);
            out.push_str("\r\n");
        }
    }
    if !inserted {
        out.push_str("Contact: ");
        out.push_str(original_contact);
        out.push_str("\r\n");
    }
    let mut bytes = out.into_bytes();
    bytes.extend_from_slice(b"\r\n");
    bytes.extend_from_slice(response.body());
    Message::parse_datagram(&bytes, &ParseLimits::default()).map_err(|_| Error::Invalid)
}

/// Restore client-facing REGISTER address URIs after the native transaction has
/// matched the upstream response. Response tags remain those of the response.
pub fn restore_register_addresses(
    response: &Message,
    original: &Message,
) -> Result<Message, Error> {
    let StartLine::Response { status, reason } = response.start_line() else {
        return Err(Error::Invalid);
    };
    let rtx = response.transaction_fields().map_err(|_| Error::Invalid)?;
    let otx = original.transaction_fields().map_err(|_| Error::Invalid)?;
    if rtx.cseq_method != "REGISTER"
        || otx.cseq_method != "REGISTER"
        || (rtx.cseq_number != otx.cseq_number
            && Some(rtx.cseq_number) != otx.cseq_number.checked_add(1))
        || rtx.call_id != otx.call_id
        || rtx.from_tag != otx.from_tag
    {
        return Err(Error::Invalid);
    }
    let from = original
        .header_values("from")
        .next()
        .ok_or(Error::Invalid)?;
    let to = original.header_values("to").next().ok_or(Error::Invalid)?;
    fn uri(value: &str) -> Result<&str, Error> {
        let begin = value.find('<').ok_or(Error::Invalid)?;
        let end = value.find('>').ok_or(Error::Invalid)?;
        if begin >= end {
            return Err(Error::Invalid);
        }
        Ok(&value[begin + 1..end])
    }
    fn replace(value: &str, original_uri: &str) -> Result<String, Error> {
        let begin = value.find('<').ok_or(Error::Invalid)?;
        let end = value.find('>').ok_or(Error::Invalid)?;
        if begin >= end {
            return Err(Error::Invalid);
        }
        Ok(format!(
            "{}<{}>{}",
            &value[..begin],
            original_uri,
            &value[end + 1..]
        ))
    }
    let from_uri = uri(from)?;
    let to_uri = uri(to)?;
    let mut out = format!("SIP/2.0 {status} {reason}\r\n");
    for (name, value) in response.headers() {
        let rewritten = if header_is(name, "from", "f") {
            Some(replace(value, from_uri)?)
        } else if header_is(name, "to", "t") {
            Some(replace(value, to_uri)?)
        } else if name.eq_ignore_ascii_case("cseq") {
            Some(format!("{} REGISTER", otx.cseq_number))
        } else {
            None
        };
        out.push_str(name);
        out.push_str(": ");
        out.push_str(rewritten.as_deref().unwrap_or(value));
        out.push_str("\r\n");
    }
    let mut bytes = out.into_bytes();
    bytes.extend_from_slice(b"\r\n");
    bytes.extend_from_slice(response.body());
    Message::parse_datagram(&bytes, &ParseLimits::default()).map_err(|_| Error::Invalid)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn message(method: &str, tag: &str) -> Message {
        Message::parse_datagram(format!("{method} sip:lab.invalid SIP/2.0\r\nVia: SIP/2.0/WS client.invalid;branch=z9hG4bK-test\r\nFrom: <sip:alice@lab.invalid>;tag=from\r\nTo: <sip:alice@lab.invalid>{tag}\r\nCall-ID: synthetic\r\nCSeq: 1 {method}\r\nContact: <sip:alice@client.invalid;transport=ws;pn-prid=private>;expires=90\r\nX-authorization-jwt: private\r\nX-environment: test\r\nX-Correlation-ID: untrusted\r\nRoute: <sip:bad.invalid;lr>\r\nContent-Length: 3\r\n\r\nabc").as_bytes(), &ParseLimits::default()).unwrap()
    }
    #[test]
    fn rewrites_only_trusted_identity_and_preserves_body() {
        let result = initial(
            &message("REGISTER", ""),
            Identity {
                user: "alice",
                sip_user: "alice",
                tenant: "tenant",
            },
            "127.0.0.1:5060",
        )
        .unwrap();
        assert_eq!(
            result.message.header_values("from").next(),
            Some("<sip:alice.tenant@lab.invalid>;tag=from")
        );
        assert_eq!(
            result.message.header_values("to").next(),
            Some("<sip:alice.tenant@lab.invalid>")
        );
        assert_eq!(
            result.message.header_values("contact").next(),
            Some("<sip:alice@127.0.0.1:5060>;expires=90")
        );
        assert!(
            result
                .message
                .header_values("x-authorization-jwt")
                .next()
                .is_none()
        );
        assert!(result.message.header_values("route").next().is_none());
        assert_eq!(result.message.body(), b"abc");
        let reply = Message::parse_datagram(
            &result.message.local_response(200, "OK").unwrap(),
            &ParseLimits::default(),
        )
        .unwrap();
        let restored = restore_register_addresses(&reply, &message("REGISTER", "")).unwrap();
        assert_eq!(
            restored.header_values("from").next(),
            Some("<sip:alice@lab.invalid>;tag=from")
        );
        assert!(
            restored
                .header_values("to")
                .next()
                .unwrap()
                .starts_with("<sip:alice@lab.invalid>;tag=")
        );
        let restored =
            restore_register_contact(&restored, result.original_contact.as_deref().unwrap())
                .unwrap();
        assert_eq!(
            restored.header_values("contact").next(),
            result.original_contact.as_deref()
        );
    }
    #[test]
    fn preserves_exact_host_authorized_sip_alias() {
        let original = message("REGISTER", "");
        let bytes = String::from_utf8(original.serialize())
            .unwrap()
            .replace("alice", "m-alice");
        let aliased = Message::parse_datagram(bytes.as_bytes(), &ParseLimits::default()).unwrap();
        let result = initial(
            &aliased,
            Identity {
                user: "alice",
                sip_user: "m-alice",
                tenant: "tenant",
            },
            "127.0.0.1:5060",
        )
        .unwrap();
        assert_eq!(
            result.message.header_values("from").next(),
            Some("<sip:m-alice.tenant@lab.invalid>;tag=from")
        );
        assert_eq!(
            result.message.header_values("to").next(),
            Some("<sip:m-alice.tenant@lab.invalid>")
        );
        assert_eq!(
            result.message.header_values("contact").next(),
            Some("<sip:m-alice@127.0.0.1:5060>;expires=90")
        );
        assert!(
            initial(
                &aliased,
                Identity {
                    user: "alice",
                    sip_user: "d-alice",
                    tenant: "tenant"
                },
                "127.0.0.1:5060"
            )
            .is_err()
        );
    }
    #[test]
    fn rejects_untrusted_identity_and_transaction_owned_requests() {
        assert!(
            initial(
                &message("REGISTER", ""),
                Identity {
                    user: "bob",
                    sip_user: "bob",
                    tenant: "tenant"
                },
                "127.0.0.1"
            )
            .is_err()
        );
        assert!(
            initial(
                &message("INVITE", ";tag=established"),
                Identity {
                    user: "alice",
                    sip_user: "alice",
                    tenant: "tenant"
                },
                "127.0.0.1"
            )
            .is_err()
        );
        assert!(
            initial(
                &message("CANCEL", ""),
                Identity {
                    user: "alice",
                    sip_user: "alice",
                    tenant: "tenant"
                },
                "127.0.0.1"
            )
            .is_err()
        );
        assert!(
            initial(
                &message("REGISTER", ""),
                Identity {
                    user: "alice",
                    sip_user: "alice",
                    tenant: "bad\r\nvalue"
                },
                "127.0.0.1"
            )
            .is_err()
        );
    }
}
