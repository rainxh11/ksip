//! Pure bounded call-wire transformations. Native owners authorize peers and flows.
pub mod via;
use super::wire;
use ksip_sip::{Message, ParseLimits, SipUri, StartLine};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Invalid,
    Unsupported,
}

fn atom(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}
fn proxy(host: &str) -> Result<(), Error> {
    if host.is_empty()
        || host.len() > 255
        || host
            .bytes()
            .any(|b| b <= 32 || b >= 127 || b"@;?,<>".contains(&b))
    {
        return Err(Error::Invalid);
    }
    let text = format!("sip:alias@{host}");
    let uri = SipUri::parse(&text).map_err(|_| Error::Invalid)?;
    if uri.port == Some(0) || uri.query.is_some() {
        return Err(Error::Invalid);
    }
    Ok(())
}
fn one_via(message: &Message) -> Result<(), Error> {
    message.transaction_fields().map_err(|_| Error::Invalid)?;
    if message.via_chain().map_err(|_| Error::Invalid)?.len() != 1 {
        return Err(Error::Unsupported);
    }
    Ok(())
}
fn is_name(name: &str, full: &str, compact: &str) -> bool {
    name.eq_ignore_ascii_case(full) || name.eq_ignore_ascii_case(compact)
}
fn stripped(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "route"
            | "path"
            | "authorization"
            | "proxy-authorization"
            | "www-authenticate"
            | "proxy-authenticate"
            | "x-authorization-jwt"
            | "x-environment"
    ) || crate::push::headers::private(&lower)
}
fn name_addr_uri(value: &str) -> Result<&str, Error> {
    let begin = value.find('<').ok_or(Error::Invalid)?;
    let end = value.find('>').ok_or(Error::Invalid)?;
    if begin >= end || value[end + 1..].contains(['<', '>']) {
        return Err(Error::Invalid);
    }
    let uri = &value[begin + 1..end];
    SipUri::parse(uri).map_err(|_| Error::Invalid)?;
    Ok(uri)
}
fn replace_addr(value: &str, new_uri: &str) -> Result<String, Error> {
    name_addr_uri(value)?;
    let begin = value.find('<').ok_or(Error::Invalid)?;
    let end = value.find('>').ok_or(Error::Invalid)?;
    Ok(format!(
        "{}<{}>{}",
        &value[..begin],
        new_uri,
        &value[end + 1..]
    ))
}
fn finish(start: String, headers: Vec<(String, String)>, body: &[u8]) -> Result<Message, Error> {
    let mut out = start.into_bytes();
    for (name, value) in headers {
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(value.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(body);
    if out.len() > 16_384 {
        return Err(Error::Invalid);
    }
    Message::parse_datagram(&out, &ParseLimits::default()).map_err(|_| Error::Invalid)
}

fn proxy_route(raw: &str) -> Result<(), Error> {
    let uri = SipUri::parse(raw).map_err(|_| Error::Invalid)?;
    if uri.user.is_some() || uri.query.is_some() || uri.port == Some(0) {
        return Err(Error::Invalid);
    }
    let mut lr = false;
    let mut transport = None;
    for param in uri.parameters() {
        if param.name.eq_ignore_ascii_case("lr") {
            if lr || param.value.is_some() {
                return Err(Error::Invalid);
            }
            lr = true;
        } else if param.name.eq_ignore_ascii_case("transport") {
            if transport.is_some() {
                return Err(Error::Invalid);
            }
            let value = param.value.ok_or(Error::Invalid)?;
            if !["udp", "ws", "wss"]
                .iter()
                .any(|v| value.eq_ignore_ascii_case(v))
            {
                return Err(Error::Invalid);
            }
            transport = Some(value);
        } else {
            return Err(Error::Invalid);
        }
    }
    if !lr || (uri.scheme == "sips" && !transport.is_some_and(|t| t.eq_ignore_ascii_case("wss"))) {
        return Err(Error::Invalid);
    }
    Ok(())
}

/// Map exactly one native-owned Record-Route between independently configured
/// core and WS/WSS authorities. Call with reversed arguments on the other leg.
/// Both route URIs are trusted host configuration, never values from a peer.
pub fn map_record_route(
    message: &Message,
    expected_proxy_uri: &str,
    replacement_proxy_uri: &str,
) -> Result<Message, Error> {
    proxy_route(expected_proxy_uri)?;
    proxy_route(replacement_proxy_uri)?;
    let start = match message.start_line() {
        StartLine::Request { method, uri } => format!("{method} {uri} SIP/2.0\r\n"),
        StartLine::Response { status, reason } => format!("SIP/2.0 {status} {reason}\r\n"),
    };
    let mut found = false;
    let mut headers = Vec::new();
    for (name, value) in message.headers() {
        if name.eq_ignore_ascii_case("record-route") {
            if found || value.trim() != format!("<{expected_proxy_uri}>") {
                return Err(Error::Invalid);
            }
            found = true;
            headers.push((name.to_owned(), format!("<{replacement_proxy_uri}>")));
        } else {
            headers.push((name.to_owned(), value.to_owned()));
        }
    }
    if !found {
        return Err(Error::Invalid);
    }
    finish(start, headers, message.body())
}

/// Consume exactly the configured self Route on an already authenticated
/// in-dialog request. The caller still selects the pinned peer/flow; the Route
/// never grants permission to forward or selects an arbitrary destination.
pub fn consume_proxy_route(message: &Message, expected_proxy_uri: &str) -> Result<Message, Error> {
    proxy_route(expected_proxy_uri)?;
    let StartLine::Request { method, .. } = message.start_line() else {
        return Err(Error::Invalid);
    };
    if method == "CANCEL"
        || message
            .transaction_fields()
            .map_err(|_| Error::Invalid)?
            .to_tag
            .is_none()
    {
        return Err(Error::Unsupported);
    }
    let result = message
        .consume_loose_route(expected_proxy_uri)
        .map_err(|_| Error::Invalid)?;
    if result.header_values("route").next().is_some() {
        return Err(Error::Unsupported);
    }
    Ok(result)
}

/// Translate a single authenticated dialog Route to the equivalent configured
/// local face before the native engine consumes it. This does not authorize a
/// dialog or choose a next hop; the caller must recheck its flow and peer.
pub fn map_proxy_route(
    message: &Message,
    expected_proxy_uri: &str,
    replacement_proxy_uri: &str,
) -> Result<Message, Error> {
    proxy_route(expected_proxy_uri)?;
    proxy_route(replacement_proxy_uri)?;
    let StartLine::Request { method, uri } = message.start_line() else {
        return Err(Error::Invalid);
    };
    if method == "CANCEL"
        || message
            .transaction_fields()
            .map_err(|_| Error::Invalid)?
            .to_tag
            .is_none()
    {
        return Err(Error::Unsupported);
    }
    let mut found = false;
    let mut headers = Vec::new();
    for (name, value) in message.headers() {
        if name.eq_ignore_ascii_case("route") {
            if found || value.trim() != format!("<{expected_proxy_uri}>") {
                return Err(Error::Invalid);
            }
            found = true;
            headers.push((name.to_owned(), format!("<{replacement_proxy_uri}>")));
        } else {
            headers.push((name.to_owned(), value.to_owned()));
        }
    }
    if !found {
        return Err(Error::Invalid);
    }
    finish(
        format!("{method} {uri} SIP/2.0\r\n"),
        headers,
        message.body(),
    )
}

/// Browser-to-PBX initial INVITE after host account authorization. The native
/// owner performs target selection and adds its single UDP Via/Record-Route.
pub fn initial_ws(
    message: &Message,
    sip_user: &str,
    tenant: &str,
    advertised_host: &str,
) -> Result<Message, Error> {
    if !matches!(message.start_line(), StartLine::Request { method, .. } if method == "INVITE") {
        return Err(Error::Unsupported);
    }
    one_via(message)?;
    proxy(advertised_host)?;
    let tx = message.transaction_fields().map_err(|_| Error::Invalid)?;
    if !["WS", "WSS"]
        .iter()
        .any(|s| tx.via.transport.eq_ignore_ascii_case(s))
    {
        return Err(Error::Invalid);
    }
    let sanitized = wire::initial(
        message,
        wire::Identity {
            user: sip_user,
            sip_user,
            tenant,
        },
        advertised_host,
    )
    .map(|result| result.message)
    .map_err(|_| Error::Invalid)?;
    let StartLine::Request { method, uri } = sanitized.start_line() else {
        return Err(Error::Invalid);
    };
    let headers = sanitized
        .headers()
        .filter(|(name, _)| !name.eq_ignore_ascii_case("record-route"))
        .map(|(name, value)| (name.to_owned(), value.to_owned()))
        .collect();
    finish(
        format!("{method} {uri} SIP/2.0\r\n"),
        headers,
        sanitized.body(),
    )
}

/// Trusted PBX-to-browser initial INVITE. The owner verifies the PBX peer, maps
/// the configured alias to a currently authenticated flow, and pins the target.
pub fn initial_pbx(
    message: &Message,
    target_user: &str,
    tenant: &str,
    advertised_host: &str,
) -> Result<Message, Error> {
    if !atom(target_user) || !atom(tenant) {
        return Err(Error::Invalid);
    }
    proxy(advertised_host)?;
    one_via(message)?;
    let StartLine::Request { method, uri } = message.start_line() else {
        return Err(Error::Invalid);
    };
    if method != "INVITE" {
        return Err(Error::Unsupported);
    }
    let tx = message.transaction_fields().map_err(|_| Error::Invalid)?;
    if tx.to_tag.is_some() || !tx.via.transport.eq_ignore_ascii_case("UDP") {
        return Err(Error::Invalid);
    }
    let expected = format!("{target_user}.{tenant}");
    let mut to_count = 0;
    let mut contact_count = 0;
    let mut headers = Vec::new();
    for (name, value) in message.headers() {
        if stripped(name) || name.eq_ignore_ascii_case("record-route") {
            continue;
        }
        let rewritten = if is_name(name, "to", "t") {
            to_count += 1;
            let raw = name_addr_uri(value)?;
            let parsed = SipUri::parse(raw).map_err(|_| Error::Invalid)?;
            if !parsed
                .user
                .is_some_and(|u| u.eq_ignore_ascii_case(&expected))
            {
                return Err(Error::Invalid);
            }
            let rest = raw
                .strip_prefix("sip:")
                .and_then(|s| s.split_once('@'))
                .ok_or(Error::Invalid)?
                .1;
            replace_addr(value, &format!("sip:{target_user}@{rest}"))?
        } else if is_name(name, "contact", "m") {
            contact_count += 1;
            name_addr_uri(value)?;
            format!("<sip:{target_user}@{advertised_host}>")
        } else {
            value.to_owned()
        };
        headers.push((name.to_owned(), rewritten));
    }
    if to_count != 1 || contact_count != 1 {
        return Err(Error::Invalid);
    }
    finish(
        format!("{method} {uri} SIP/2.0\r\n"),
        headers,
        message.body(),
    )
}

/// After native correlation and removal of the proxy Via, restore the original
/// browser From URI while preserving response tags. The dialog owner routes
/// replies to the configured PBX, not to the untrusted Contact value.
pub fn response_ws(
    response: &Message,
    original: &Message,
    advertised_host: &str,
) -> Result<Message, Error> {
    proxy(advertised_host)?;
    one_via(original)?;
    one_via(response)?;
    let StartLine::Response { status, reason } = response.start_line() else {
        return Err(Error::Invalid);
    };
    let orig = original.transaction_fields().map_err(|_| Error::Invalid)?;
    let received = response.transaction_fields().map_err(|_| Error::Invalid)?;
    if orig.cseq_method != "INVITE"
        || received.cseq_method != "INVITE"
        || orig.cseq_number != received.cseq_number
        || orig.call_id != received.call_id
        || orig.from_tag != received.from_tag
        || !orig.via.same_transaction_hop(&received.via)
    {
        return Err(Error::Invalid);
    }
    let from = original
        .header_values("from")
        .next()
        .ok_or(Error::Invalid)?;
    let original_uri = name_addr_uri(from)?;
    let user = SipUri::parse(original_uri)
        .map_err(|_| Error::Invalid)?
        .user
        .ok_or(Error::Invalid)?;
    if !atom(user) {
        return Err(Error::Invalid);
    }
    let mut contacts = 0;
    let mut headers = Vec::new();
    for (name, value) in response.headers() {
        if stripped(name) {
            continue;
        }
        let rewritten = if is_name(name, "from", "f") {
            replace_addr(value, original_uri)?
        } else if is_name(name, "contact", "m") {
            contacts += 1;
            name_addr_uri(value)?;
            format!("<sip:{user}@{advertised_host}>")
        } else {
            value.to_owned()
        };
        headers.push((name.to_owned(), rewritten));
    }
    if contacts > 1 {
        return Err(Error::Unsupported);
    }
    finish(
        format!("SIP/2.0 {status} {reason}\r\n"),
        headers,
        response.body(),
    )
}

/// After native correlation and removal of the WS Via, restore the PBX To URI
/// for the reverse call leg. The native owner sends only to the fixed PBX peer.
pub fn response_pbx(
    response: &Message,
    original: &Message,
    advertised_host: &str,
) -> Result<Message, Error> {
    proxy(advertised_host)?;
    one_via(original)?;
    one_via(response)?;
    let StartLine::Response { status, reason } = response.start_line() else {
        return Err(Error::Invalid);
    };
    let orig = original.transaction_fields().map_err(|_| Error::Invalid)?;
    let received = response.transaction_fields().map_err(|_| Error::Invalid)?;
    if orig.cseq_method != "INVITE"
        || received.cseq_method != "INVITE"
        || orig.cseq_number != received.cseq_number
        || orig.call_id != received.call_id
        || orig.from_tag != received.from_tag
        || !orig.via.same_transaction_hop(&received.via)
    {
        return Err(Error::Invalid);
    }
    let to = original.header_values("to").next().ok_or(Error::Invalid)?;
    let original_uri = name_addr_uri(to)?;
    let user = SipUri::parse(original_uri)
        .map_err(|_| Error::Invalid)?
        .user
        .ok_or(Error::Invalid)?;
    if !atom(user) {
        return Err(Error::Invalid);
    }
    let mut contacts = 0;
    let mut headers = Vec::new();
    for (name, value) in response.headers() {
        if stripped(name) {
            continue;
        }
        let rewritten = if is_name(name, "to", "t") {
            replace_addr(value, original_uri)?
        } else if is_name(name, "contact", "m") {
            contacts += 1;
            name_addr_uri(value)?;
            format!("<sip:{user}@{advertised_host}>")
        } else {
            value.to_owned()
        };
        headers.push((name.to_owned(), rewritten));
    }
    if contacts > 1 {
        return Err(Error::Unsupported);
    }
    finish(
        format!("SIP/2.0 {status} {reason}\r\n"),
        headers,
        response.body(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    fn request(via: &str, from: &str, to: &str, method: &str) -> Message {
        let text = format!(
            "{method} sip:bob@lab.invalid SIP/2.0\r\nVia: SIP/2.0/{via} source.invalid;branch=z9hG4bK-one\r\nFrom: <sip:{from}@lab.invalid>;tag=caller\r\nTo: <sip:{to}@lab.invalid>\r\nCall-ID: synthetic-call\r\nCSeq: 1 {method}\r\nMax-Forwards: 70\r\nContact: <sip:{from}@client.invalid;transport=ws>\r\nRoute: <sip:spoof.invalid;lr>\r\nRecord-Route: <sip:spoof.invalid;lr>\r\nX-authorization-jwt: secret\r\nContent-Length: 3\r\n\r\nsdp"
        );
        Message::parse_datagram(text.as_bytes(), &ParseLimits::default()).unwrap()
    }
    #[test]
    fn browser_initial_preserves_single_via_and_strips_untrusted_routes() {
        let original = request("WS", "alice", "bob", "INVITE");
        let result = initial_ws(&original, "alice", "tenant", "127.0.0.1:5060").unwrap();
        assert_eq!(result.via_chain().unwrap().len(), 1);
        assert_eq!(
            result.header_values("from").next(),
            Some("<sip:alice.tenant@lab.invalid>;tag=caller")
        );
        assert_eq!(
            result.header_values("contact").next(),
            Some("<sip:alice@127.0.0.1:5060>")
        );
        for name in ["route", "record-route", "x-authorization-jwt"] {
            assert!(result.header_values(name).next().is_none());
        }
        assert_eq!(result.body(), b"sdp");
        assert!(initial_ws(&original, "mallory", "tenant", "127.0.0.1:5060").is_err());
        assert!(initial_ws(&original, "alice", "tenant", "spoof.invalid;lr").is_err());
        assert!(
            initial_ws(
                &request("WS", "alice", "bob", "CANCEL"),
                "alice",
                "tenant",
                "127.0.0.1:5060"
            )
            .is_err()
        );
    }
    #[test]
    fn trusted_pbx_alias_targets_only_the_admitted_user() {
        let original = request("UDP", "caller", "m-alice.tenant", "INVITE");
        let result = initial_pbx(&original, "m-alice", "tenant", "127.0.0.1:5080").unwrap();
        assert_eq!(
            result.header_values("to").next(),
            Some("<sip:m-alice@lab.invalid>")
        );
        assert_eq!(
            result.header_values("from").next(),
            Some("<sip:caller@lab.invalid>;tag=caller")
        );
        assert_eq!(
            result.header_values("contact").next(),
            Some("<sip:m-alice@127.0.0.1:5080>")
        );
        assert!(result.header_values("route").next().is_none());
        assert!(result.header_values("record-route").next().is_none());
        assert_eq!(result.body(), b"sdp");
        assert!(initial_pbx(&original, "d-alice", "tenant", "127.0.0.1:5080").is_err());
        assert!(initial_pbx(&original, "m-alice", "other", "127.0.0.1:5080").is_err());
    }
    #[test]
    fn reverse_response_restores_pbx_to_and_pins_contact_alias() {
        let original = request("UDP", "caller", "m-alice.tenant", "INVITE");
        let response = Message::parse_datagram(b"SIP/2.0 200 OK\r\nVia: SIP/2.0/UDP source.invalid;branch=z9hG4bK-one\r\nFrom: <sip:caller@lab.invalid>;tag=caller\r\nTo: <sip:m-alice@lab.invalid>;tag=callee\r\nCall-ID: synthetic-call\r\nCSeq: 1 INVITE\r\nContact: <sip:m-alice@client.invalid;transport=ws>\r\nContent-Length: 0\r\n\r\n", &ParseLimits::default()).unwrap();
        let restored = response_pbx(&response, &original, "127.0.0.1:5060").unwrap();
        assert_eq!(
            restored.header_values("to").next(),
            Some("<sip:m-alice.tenant@lab.invalid>;tag=callee")
        );
        assert_eq!(
            restored.header_values("contact").next(),
            Some("<sip:m-alice.tenant@127.0.0.1:5060>")
        );
        let forged = String::from_utf8(response.serialize())
            .unwrap()
            .replace("z9hG4bK-one", "z9hG4bK-other");
        let forged = Message::parse_datagram(forged.as_bytes(), &ParseLimits::default()).unwrap();
        assert!(response_pbx(&forged, &original, "127.0.0.1:5060").is_err());
    }
    #[test]
    fn correlated_response_restores_original_from_and_aliases_contact() {
        let original = request("WS", "alice", "bob", "INVITE");
        let response = Message::parse_datagram(b"SIP/2.0 200 OK\r\nVia: SIP/2.0/WS source.invalid;branch=z9hG4bK-one\r\nFrom: <sip:alice.tenant@lab.invalid>;tag=caller\r\nTo: <sip:bob@lab.invalid>;tag=remote\r\nCall-ID: synthetic-call\r\nCSeq: 1 INVITE\r\nContact: <sip:bob@pbx.invalid>\r\nProxy-Authenticate: private\r\nContent-Length: 3\r\n\r\nsdp", &ParseLimits::default()).unwrap();
        let restored = response_ws(&response, &original, "127.0.0.1:5080").unwrap();
        assert_eq!(
            restored.header_values("from").next(),
            Some("<sip:alice@lab.invalid>;tag=caller")
        );
        assert_eq!(
            restored.header_values("to").next(),
            Some("<sip:bob@lab.invalid>;tag=remote")
        );
        assert_eq!(
            restored.header_values("contact").next(),
            Some("<sip:alice@127.0.0.1:5080>")
        );
        assert!(
            restored
                .header_values("proxy-authenticate")
                .next()
                .is_none()
        );
        assert_eq!(restored.body(), b"sdp");
        let different = request("WS", "alice", "bob", "BYE");
        assert!(response_ws(&response, &different, "127.0.0.1:5080").is_err());
    }
    #[test]
    fn record_route_maps_fixed_authorities_and_requires_exact_inverse() {
        let original = request("UDP", "caller", "alice", "INVITE");
        let raw = String::from_utf8(original.serialize()).unwrap().replace(
            "Record-Route: <sip:spoof.invalid;lr>",
            "Record-Route: <sip:10.0.0.2:5060;transport=udp;lr>",
        );
        let message = Message::parse_datagram(raw.as_bytes(), &ParseLimits::default()).unwrap();
        let core = "sip:10.0.0.2:5060;transport=udp;lr";
        let browser = "sip:local.sip:7443;transport=wss;lr";
        let mapped = map_record_route(&message, core, browser).unwrap();
        assert_eq!(
            mapped.header_values("record-route").next(),
            Some("<sip:local.sip:7443;transport=wss;lr>")
        );
        assert_eq!(map_record_route(&mapped, browser, core).unwrap(), message);
        assert!(map_record_route(&mapped, core, browser).is_err());
        assert!(map_record_route(&message, core, "sip:local.sip;transport=tcp;lr").is_err());
        assert!(map_record_route(&message, core, "sip:local.sip;transport=wss").is_err());
        assert!(map_record_route(&message, core, "sip:local.sip;transport=wss;lr;lr").is_err());
        let spoofed = raw.replace(
            "Record-Route: <sip:10.0.0.2:5060;transport=udp;lr>",
            "Record-Route: <sip:10.0.0.2:5060;transport=udp;lr>, <sip:spoof.invalid;lr>",
        );
        let spoofed = Message::parse_datagram(spoofed.as_bytes(), &ParseLimits::default()).unwrap();
        assert!(map_record_route(&spoofed, core, browser).is_err());
    }
    #[test]
    fn in_dialog_self_route_is_checked_and_consumed_only_once() {
        let raw = String::from_utf8(request("WS", "alice", "bob", "BYE").serialize())
            .unwrap()
            .replace(
                "To: <sip:bob@lab.invalid>",
                "To: <sip:bob@lab.invalid>;tag=remote",
            )
            .replace(
                "Route: <sip:spoof.invalid;lr>",
                "Route: <sip:local.sip:7443;transport=wss;lr>",
            );
        let message = Message::parse_datagram(raw.as_bytes(), &ParseLimits::default()).unwrap();
        let route = "sip:local.sip:7443;transport=wss;lr";
        let core = "sip:10.0.0.2:5060;lr";
        let translated = map_proxy_route(&message, route, core).unwrap();
        assert_eq!(
            translated.header_values("route").next(),
            Some("<sip:10.0.0.2:5060;lr>")
        );
        assert_eq!(map_proxy_route(&translated, core, route).unwrap(), message);
        assert!(map_proxy_route(&message, core, route).is_err());
        let result = consume_proxy_route(&message, route).unwrap();
        assert!(result.header_values("route").next().is_none());
        assert_eq!(result.transaction_fields().unwrap().to_tag, Some("remote"));
        assert!(consume_proxy_route(&result, route).is_err());
        assert!(consume_proxy_route(&message, "sip:other.invalid;transport=wss;lr").is_err());
        let extra = raw.replace(
            "Route: <sip:local.sip:7443;transport=wss;lr>",
            "Route: <sip:local.sip:7443;transport=wss;lr>, <sip:spoof.invalid;lr>",
        );
        let extra = Message::parse_datagram(extra.as_bytes(), &ParseLimits::default()).unwrap();
        assert!(consume_proxy_route(&extra, route).is_err());
    }
}
