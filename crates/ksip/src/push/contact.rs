//! Parse mobile REGISTER push metadata without side effects. The caller must bind
//! the result to the authenticated tenant and device, strip the original Contact
//! and private headers before forwarding, and commit any external effect once.
use crate::access::registration::PushBinding;
use ksip_sip::{Message, StartLine};
use std::collections::HashSet;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Invalid,
    Unsupported,
}

/// Explicitly describes a candidate effect; it does not authorize one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BindingAction {
    None,
    Upsert,
    Refresh,
    RevokeDevice,
    Wildcard,
}

/// A call fingerprint supplied by an authenticated device. It is an opaque
/// correlation reference, not proof that a parked call belongs to the device.
pub struct Wake {
    pub fingerprint: String,
    pub decline: bool,
}

/// Contains sensitive binding material and deliberately does not implement Debug.
pub struct Parsed {
    pub binding: Option<PushBinding>,
    pub action: BindingAction,
    pub device: Option<String>,
    pub wake: Option<Wake>,
    pub unregister: bool,
    /// Contact with pn-* values removed; never forward the original Contact.
    pub sanitized_contact: String,
    /// Private routing preferences, retained only by the native registration owner.
    pub q: u16,
    pub methods: Vec<String>,
}
fn single<'a>(m: &'a Message, name: &'a str) -> Result<Option<&'a str>, Error> {
    let mut values = m.header_values(name);
    let result = values.next().map(str::trim);
    if values.next().is_some() {
        return Err(Error::Invalid);
    }
    Ok(result)
}
fn decimal(value: &str) -> Result<u32, Error> {
    if value.is_empty() || value.len() > 10 || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::Invalid);
    }
    value.parse().map_err(|_| Error::Invalid)
}
fn flag(m: &Message, name: &str) -> Result<bool, Error> {
    match single(m, name)? {
        None => Ok(false),
        Some("1") => Ok(true),
        _ => Err(Error::Invalid),
    }
}
fn name_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+.-_".contains(&b))
}
fn uri_value(s: &str, max: usize) -> bool {
    if s.is_empty() || s.len() > max || !s.is_ascii() {
        return false;
    }
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if c == b'%' {
            if i + 2 >= b.len() || !b[i + 1].is_ascii_hexdigit() || !b[i + 2].is_ascii_hexdigit() {
                return false;
            }
            i += 3;
            continue;
        }
        if !(c.is_ascii_alphanumeric() || b"-_.!~*'()[]/:&+$=".contains(&c)) {
            return false;
        }
        i += 1;
    }
    true
}
fn qvalue(value: &str) -> Result<u16, Error> {
    let (whole, fraction) = value
        .split_once('.')
        .map_or((value, None), |(w, f)| (w, Some(f)));
    if !matches!(whole, "0" | "1") {
        return Err(Error::Invalid);
    }
    let fraction = fraction.unwrap_or("");
    if fraction.len() > 3
        || !fraction.bytes().all(|b| b.is_ascii_digit())
        || (whole == "1" && fraction.bytes().any(|b| b != b'0'))
    {
        return Err(Error::Invalid);
    }
    let mut result = 0u16;
    for b in fraction.bytes() {
        result = result * 10 + u16::from(b - b'0');
    }
    for _ in fraction.len()..3 {
        result *= 10;
    }
    Ok(if whole == "1" { 1000 } else { result })
}
fn methods(value: &str) -> Result<Vec<String>, Error> {
    let list = if let Some(inner) = value.strip_prefix('"').and_then(|v| v.strip_suffix('"')) {
        inner
    } else {
        if value.contains(',') {
            return Err(Error::Invalid);
        }
        value
    };
    let mut result = Vec::new();
    for method in list.split(',').map(str::trim) {
        if method.is_empty()
            || method.len() > 32
            || !method.is_ascii()
            || !method
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-.!%*_+`'~".contains(&b))
            || result.len() == 16
            || result.iter().any(|m| m == method)
        {
            return Err(Error::Invalid);
        }
        result.push(method.to_owned());
    }
    Ok(result)
}
fn device_value(value: &str) -> Result<String, Error> {
    let id = value
        .strip_prefix("\"<urn:uuid:")
        .and_then(|v| v.strip_suffix(">\""))
        .ok_or(Error::Invalid)?;
    if id.is_empty()
        || id.len() > 128
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
    {
        return Err(Error::Invalid);
    }
    Ok(id.to_owned())
}
/// Accepts one bounded Contact in the form emitted by the mobile client. Values
/// remain percent-encoded, as received by the gateway; this function never logs.
pub fn parse(message: &Message) -> Result<Parsed, Error> {
    if !matches!(message.start_line(), StartLine::Request { method, .. } if method == "REGISTER") {
        return Err(Error::Unsupported);
    }
    let contact = single(message, "contact")?.ok_or(Error::Invalid)?;
    if contact.is_empty()
        || contact.len() > 4096
        || !contact.is_ascii()
        || contact.bytes().any(|b| b < 32 || b == 127)
    {
        return Err(Error::Invalid);
    }
    let global_expiry = single(message, "expires")?.map(decimal).transpose()?;
    let revoke = flag(message, "x-saylo-push-revoke")?;
    let decline = flag(message, "x-saylo-push-decline")?;
    let wake = single(message, "x-saylo-push-wake")?;
    if wake.is_some_and(|v| {
        v.len() != 64
            || !v
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    }) || (decline && wake.is_none())
    {
        return Err(Error::Invalid);
    }
    if contact == "*" {
        if global_expiry != Some(0) || wake.is_some() || decline {
            return Err(Error::Invalid);
        }
        return Ok(Parsed {
            binding: None,
            action: BindingAction::Wildcard,
            device: None,
            wake: None,
            unregister: true,
            sanitized_contact: "*".into(),
            q: 1000,
            methods: Vec::new(),
        });
    }
    let inner = contact.strip_prefix('<').ok_or(Error::Unsupported)?;
    let (uri, suffix) = inner.split_once('>').ok_or(Error::Invalid)?;
    if !(uri.starts_with("sip:") || uri.starts_with("sips:"))
        || uri.contains(['<', '>', '?', ',', '"', '\\'])
    {
        return Err(Error::Invalid);
    }
    let mut uri_parts = uri.split(';');
    let base = uri_parts.next().ok_or(Error::Invalid)?;
    let address = base.split_once(':').map(|(_, x)| x).ok_or(Error::Invalid)?;
    if address.is_empty()
        || !address.is_ascii()
        || address.bytes().any(|b| b <= 32 || b == 127 || b == b'%')
    {
        return Err(Error::Invalid);
    }
    let mut sanitized = String::from("<");
    sanitized.push_str(base);
    let mut names = HashSet::new();
    let mut provider = None;
    let mut token = None;
    let mut parameter = None;
    for part in uri_parts {
        let (name, value) = part
            .split_once('=')
            .map_or((part, None), |(n, v)| (n, Some(v)));
        if !name_ok(name) || !names.insert(name.to_ascii_lowercase()) {
            return Err(Error::Invalid);
        }
        if let Some(v) = value
            && !uri_value(v, 1024)
        {
            return Err(Error::Invalid);
        }
        match name.to_ascii_lowercase().as_str() {
            "pn-provider" => provider = value,
            "pn-prid" => token = value,
            "pn-param" => parameter = value,
            other if other.starts_with("pn-") => return Err(Error::Unsupported),
            _ => {
                sanitized.push(';');
                sanitized.push_str(part);
            }
        }
    }
    sanitized.push('>');
    if !suffix.is_empty() && !suffix.starts_with(';') {
        return Err(Error::Invalid);
    }
    let mut header_names = HashSet::new();
    let mut device = None;
    let mut contact_expiry = None;
    let mut q = 1000;
    let mut allowed_methods = Vec::new();
    for part in suffix.split(';').skip(1) {
        let part = part.trim();
        let (name, value) = part
            .split_once('=')
            .map_or((part, None), |(n, v)| (n, Some(v)));
        if !name_ok(name) || !header_names.insert(name.to_ascii_lowercase()) {
            return Err(Error::Invalid);
        }
        match name.to_ascii_lowercase().as_str() {
            other if other.starts_with("pn-") => return Err(Error::Unsupported),
            "+sip.instance" => device = Some(device_value(value.ok_or(Error::Invalid)?)?),
            "expires" => contact_expiry = Some(decimal(value.ok_or(Error::Invalid)?)?),
            "q" => q = qvalue(value.ok_or(Error::Invalid)?)?,
            "methods" => allowed_methods = methods(value.ok_or(Error::Invalid)?)?,
            "reg-id" => {
                if decimal(value.ok_or(Error::Invalid)?)? == 0 {
                    return Err(Error::Invalid);
                }
            }
            "+sip.ice" => {
                if value.is_some() {
                    return Err(Error::Invalid);
                }
            }
            _ => {
                if value.is_some_and(|v| !uri_value(v, 256)) {
                    return Err(Error::Invalid);
                }
            }
        }
        sanitized.push(';');
        sanitized.push_str(part);
    }
    let unregister = match (global_expiry, contact_expiry) {
        (None, None) => return Err(Error::Invalid),
        (Some(0), _) | (_, Some(0)) => true,
        _ => false,
    };
    if (unregister && wake.is_some()) || (revoke && (!unregister || wake.is_some())) {
        return Err(Error::Invalid);
    }
    let count = usize::from(provider.is_some())
        + usize::from(token.is_some())
        + usize::from(parameter.is_some());
    if count != 0 && count != 3 {
        return Err(Error::Invalid);
    }
    if names.contains("pn-provider") && provider.is_none()
        || names.contains("pn-prid") && token.is_none()
        || names.contains("pn-param") && parameter.is_none()
    {
        return Err(Error::Invalid);
    }
    let complete = match (provider, token, parameter, device.as_ref()) {
        (Some(p), Some(t), Some(a), Some(d))
            if matches!(p, "fcm" | "apns") && t.len() <= 1024 && a.len() <= 512 =>
        {
            Some(PushBinding {
                device: d.clone(),
                provider: p.to_owned(),
                token: t.to_owned(),
                parameter: a.to_owned(),
                session_expiry: None,
            })
        }
        (None, None, None, _) => None,
        _ => return Err(Error::Invalid),
    };
    let (action, binding) = if unregister {
        if revoke {
            (
                BindingAction::RevokeDevice,
                Some(complete.ok_or(Error::Invalid)?),
            )
        } else {
            (BindingAction::None, None)
        }
    } else if let Some(binding) = complete {
        (BindingAction::Upsert, Some(binding))
    } else if device.is_some() {
        (BindingAction::Refresh, None)
    } else {
        (BindingAction::None, None)
    };
    Ok(Parsed {
        binding,
        action,
        device,
        wake: wake.map(|fingerprint| Wake {
            fingerprint: fingerprint.into(),
            decline,
        }),
        unregister,
        sanitized_contact: sanitized,
        q,
        methods: allowed_methods,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ksip_sip::ParseLimits;
    const CONTACT: &str = "<sip:mobile@client.invalid;transport=ws;pn-provider=fcm;pn-prid=synthetic%2Dtoken;pn-param=example-project>;+sip.ice;reg-id=1;+sip.instance=\"<urn:uuid:device-1>\";expires=120";
    fn request(contact: &str, extra: &str) -> Message {
        let s = format!(
            "REGISTER sip:example.test SIP/2.0\r\nVia: SIP/2.0/WS client.invalid;branch=z9hG4bK-test\r\nFrom: <sip:a@example.test>;tag=a\r\nTo: <sip:a@example.test>\r\nCall-ID: test\r\nCSeq: 1 REGISTER\r\nContact: {contact}\r\n{extra}Content-Length: 0\r\n\r\n"
        );
        Message::parse_datagram(s.as_bytes(), &ParseLimits::default()).unwrap()
    }
    #[test]
    fn mobile_contact_is_parsed_and_provider_tokens_removed() {
        let parsed = parse(&request(CONTACT, "Expires: 120\r\n")).unwrap();
        assert_eq!(parsed.action, BindingAction::Upsert);
        assert!(!parsed.unregister);
        assert_eq!(parsed.device.as_deref(), Some("device-1"));
        let binding = parsed.binding.unwrap();
        assert_eq!(binding.provider, "fcm");
        assert_eq!(binding.token, "synthetic%2Dtoken");
        assert_eq!(binding.parameter, "example-project");
        assert_eq!(
            parsed.sanitized_contact,
            "<sip:mobile@client.invalid;transport=ws>;+sip.ice;reg-id=1;+sip.instance=\"<urn:uuid:device-1>\";expires=120"
        );
        assert!(!parsed.sanitized_contact.contains("synthetic"));
    }
    #[test]
    fn active_wake_decline_and_refresh_are_distinct() {
        let contact = "<sip:mobile@client.invalid;transport=ws>;+sip.instance=\"<urn:uuid:device-1>\";expires=90";
        let wake = "a1".repeat(32);
        let extra = format!("X-Saylo-Push-Wake: {wake}\r\nX-Saylo-Push-Decline: 1\r\n");
        let result = parse(&request(contact, &extra)).unwrap();
        assert_eq!(result.action, BindingAction::Refresh);
        assert!(result.binding.is_none());
        let marker = result.wake.unwrap();
        assert_eq!(marker.fingerprint, wake);
        assert!(marker.decline);
    }
    #[test]
    fn ordinary_unregister_retains_binding_and_explicit_revoke_is_distinct() {
        let contact = CONTACT.replace("expires=120", "expires=0");
        let routine = parse(&request(&contact, "Expires: 0\r\n")).unwrap();
        assert_eq!(routine.action, BindingAction::None);
        assert!(routine.binding.is_none());
        let logout = parse(&request(
            &contact,
            "Expires: 0\r\nX-Saylo-Push-Revoke: 1\r\n",
        ))
        .unwrap();
        assert_eq!(logout.action, BindingAction::RevokeDevice);
        assert_eq!(logout.binding.unwrap().token, "synthetic%2Dtoken");
        let wild = parse(&request("*", "Expires: 0\r\n")).unwrap();
        assert_eq!(wild.action, BindingAction::Wildcard);
        assert!(wild.binding.is_none());
    }
    #[test]
    fn duplicates_incomplete_fields_and_header_races_fail_closed() {
        for (contact, extra) in [
            (
                CONTACT.to_owned(),
                "Expires: 120\r\nExpires: 120\r\n".to_owned(),
            ),
            (
                CONTACT.replace(";pn-param=example-project", ""),
                String::new(),
            ),
            (
                CONTACT.replace(";pn-provider=fcm", ";pn-provider=fcm;PN-PROVIDER=apns"),
                String::new(),
            ),
            (
                CONTACT.replace(";+sip.ice", ";+sip.ice;+sip.ice"),
                String::new(),
            ),
            (CONTACT.to_owned(), "X-Saylo-Push-Decline: 1\r\n".into()),
            (
                CONTACT.to_owned(),
                format!(
                    "X-Saylo-Push-Wake: {}\r\nX-Saylo-Push-Wake: {}\r\n",
                    "a".repeat(64),
                    "a".repeat(64)
                ),
            ),
            (CONTACT.to_owned(), "X-Saylo-Push-Wake: BAD\r\n".into()),
            (CONTACT.to_owned(), "X-Saylo-Push-Revoke: 1\r\n".into()),
            (
                CONTACT.replace("synthetic%2Dtoken", "synthetic%xx"),
                String::new(),
            ),
            (CONTACT.replace("fcm", "other"), String::new()),
            (
                CONTACT.replace(";pn-provider=fcm", ";pn-provider=fcm;pn-unknown=secret"),
                String::new(),
            ),
            (CONTACT.to_owned(), format!("Contact: {CONTACT}\r\n")),
        ] {
            assert!(parse(&request(&contact, &extra)).is_err());
        }
    }
    #[test]
    fn contact_routing_preferences_are_strict_and_bounded() {
        for (value, expected) in [
            ("0", 0),
            ("0.", 0),
            ("0.1", 100),
            ("0.025", 25),
            ("1.000", 1000),
        ] {
            let contact =
                format!("<sip:a@client.invalid>;expires=60;q={value};methods=\"INVITE, OPTIONS\"");
            let parsed = parse(&request(&contact, "")).unwrap();
            assert_eq!(parsed.q, expected);
            assert_eq!(parsed.methods, ["INVITE", "OPTIONS"]);
        }
        let parsed = parse(&request(
            "<sip:a@client.invalid>;expires=60;methods=INVITE",
            "",
        ))
        .unwrap();
        assert_eq!(parsed.q, 1000);
        assert_eq!(parsed.methods, ["INVITE"]);
        for suffix in [
            "q=",
            "q=.5",
            "q=01",
            "q=1.001",
            "q=0.1234",
            "q=0.1;q=0.2",
            "methods=",
            "methods=\"\"",
            "methods=INVITE,OPTIONS",
            "methods=\"INVITE,\"",
            "methods=\"INVITE,,OPTIONS\"",
            "methods=\"INVITE,INVITE\"",
            "methods=\"INVITE;OPTIONS\"",
            "methods=\"INVITE\";METHODS=ACK",
            "methods=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "q=0.5,<sip:b@client.invalid>",
        ] {
            let contact = format!("<sip:a@client.invalid>;expires=60;{suffix}");
            assert!(parse(&request(&contact, "")).is_err(), "{suffix}");
        }
        let too_many = (0..17)
            .map(|i| format!("M{i}"))
            .collect::<Vec<_>>()
            .join(",");
        let contact = format!("<sip:a@client.invalid>;expires=60;methods=\"{too_many}\"");
        assert!(parse(&request(&contact, "")).is_err());
    }
    #[test]
    fn oversized_and_unregistration_wake_rejected() {
        let large = CONTACT.replace("synthetic%2Dtoken", &"a".repeat(1025));
        assert!(parse(&request(&large, "")).is_err());
        let contact = CONTACT.replace("expires=120", "expires=0");
        assert!(
            parse(&request(
                &contact,
                &format!("X-Saylo-Push-Wake: {}\r\n", "a".repeat(64))
            ))
            .is_err()
        );
        assert!(parse(&request("*", "Expires: 120\r\n")).is_err());
    }
}
