//! Conservative desk-phone subscription headers; this does not parse XML or
//! authorize, route, or apply any subscription or feature state.
use ksip_sip::Message;

const MAX_HEADER: usize = 512;
const MAX_ID: usize = 128;
const MAX_BODY: usize = 8192;
const MAX_SECONDS: u32 = 3600;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Package {
    Dialog,
    Presence,
    Feature,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Event {
    pub package: Package,
    pub id: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum State {
    Active(u32),
    Pending(u32),
    Terminated,
}

// Include compact names explicitly: Message::headers preserves their spelling.
fn one<'a>(message: &'a Message, name: &str, compact: &str) -> Option<&'a str> {
    let mut values = message.headers().filter(|(n, _)| {
        n.eq_ignore_ascii_case(name) || (!compact.is_empty() && n.eq_ignore_ascii_case(compact))
    });
    let value = values.next()?.1;
    if values.next().is_some()
        || value.len() > MAX_HEADER
        || !value.is_ascii()
        || value.bytes().any(|b| b < 32 && b != b'\t' || b == 127)
    {
        return None;
    }
    Some(value.trim())
}

fn token(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_ID
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-.!%*_+`'~".contains(&b))
}

fn seconds(value: &str) -> Option<u32> {
    if value.is_empty() || value.len() > 10 || !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let number = value.parse::<u32>().ok()?;
    (number <= MAX_SECONDS).then_some(number)
}

pub(crate) fn event(message: &Message) -> Option<Event> {
    let mut parts = one(message, "event", "o")?.split(';');
    let name = parts.next()?.trim();
    let package = if name.eq_ignore_ascii_case("dialog") {
        Package::Dialog
    } else if name.eq_ignore_ascii_case("presence") {
        Package::Presence
    } else if name.eq_ignore_ascii_case("as-feature-event") {
        Package::Feature
    } else {
        return None;
    };
    let mut id = None;
    for part in parts {
        let (name, value) = part.trim().split_once('=')?;
        let value = value.trim();
        if !name.trim().eq_ignore_ascii_case("id") || id.is_some() || !token(value) {
            return None;
        }
        id = Some(value.to_owned());
    }
    Some(Event { package, id })
}

pub(crate) fn expires(message: &Message) -> Option<u32> {
    seconds(one(message, "expires", "")?)
}

pub(crate) fn state(message: &Message) -> Option<State> {
    let mut parts = one(message, "subscription-state", "")?.split(';');
    let kind = parts.next()?.trim();
    let mut expiry = None;
    let mut reason = None;
    let mut retry = None;
    for part in parts {
        let (name, value) = part.trim().split_once('=')?;
        let (name, value) = (name.trim(), value.trim());
        if name.eq_ignore_ascii_case("expires") && expiry.is_none() {
            expiry = Some(seconds(value)?);
        } else if name.eq_ignore_ascii_case("reason") && reason.is_none() {
            if ![
                "deactivated",
                "probation",
                "rejected",
                "timeout",
                "giveup",
                "noresource",
                "invariant",
            ]
            .iter()
            .any(|r| value.eq_ignore_ascii_case(r))
            {
                return None;
            }
            reason = Some(value);
        } else if name.eq_ignore_ascii_case("retry-after") && retry.is_none() {
            retry = Some(seconds(value)?);
        } else {
            return None;
        }
    }
    if kind.eq_ignore_ascii_case("terminated") {
        return (expiry.is_none()).then_some(State::Terminated);
    }
    if reason.is_some() || retry.is_some() {
        return None;
    }
    let expiry = expiry.filter(|n| *n > 0)?;
    if kind.eq_ignore_ascii_case("active") {
        Some(State::Active(expiry))
    } else if kind.eq_ignore_ascii_case("pending") {
        Some(State::Pending(expiry))
    } else {
        None
    }
}

/// Empty bodies are allowed; otherwise accept only bounded UTF-8 XML media
/// types for the package. This checks the envelope, not XML well-formedness.
pub(crate) fn valid_body(message: &Message, package: &Package) -> bool {
    let body = message.body();
    if body.len() > MAX_BODY
        || std::str::from_utf8(body).is_err()
        || body
            .iter()
            .any(|b| (*b < 32 && !matches!(*b, b'\t' | b'\r' | b'\n')) || *b == 127)
    {
        return false;
    }
    let enc_count = message.header_values("content-encoding").count();
    if enc_count > 0
        && (enc_count != 1
            || !one(message, "content-encoding", "e")
                .is_some_and(|v| v.eq_ignore_ascii_case("identity")))
    {
        return false;
    }
    let count = message.header_values("content-type").count();
    if count == 0 {
        return body.is_empty();
    }
    let Some(content_type) = one(message, "content-type", "c") else {
        return false;
    };
    let mut parts = content_type.split(';');
    let expected = match package {
        Package::Dialog => "application/dialog-info+xml",
        Package::Presence => "application/pidf+xml",
        Package::Feature => "application/x-as-feature-event+xml",
    };
    if !parts
        .next()
        .is_some_and(|v| v.trim().eq_ignore_ascii_case(expected))
    {
        return false;
    }
    let mut charset = false;
    for part in parts {
        let Some((name, value)) = part.trim().split_once('=') else {
            return false;
        };
        if charset
            || !name.trim().eq_ignore_ascii_case("charset")
            || !value.trim().eq_ignore_ascii_case("utf-8")
        {
            return false;
        }
        charset = true;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use ksip_sip::ParseLimits;

    fn message(headers: &str, body: &str) -> Message {
        let raw = format!(
            "NOTIFY sip:a@example.com SIP/2.0\r\n{headers}Content-Length: {}\r\n\r\n{body}",
            body.len()
        );
        Message::parse_datagram(raw.as_bytes(), &ParseLimits::default()).unwrap()
    }

    #[test]
    fn events_are_unique_and_bounded() {
        assert_eq!(
            event(&message("o: DiAlOg;id=abc-1\r\n", "")),
            Some(Event {
                package: Package::Dialog,
                id: Some("abc-1".into())
            })
        );
        assert_eq!(
            event(&message("Event: presence\r\n", "")).unwrap().package,
            Package::Presence
        );
        assert_eq!(
            event(&message("Event: AS-FEATURE-EVENT\r\n", ""))
                .unwrap()
                .package,
            Package::Feature
        );
        for header in [
            "Event: dialog\r\no: dialog\r\n",
            "Event: dialog;id=x;id=y\r\n",
            "Event: dialog;id=\r\n",
            "Event: dialog;id=bad value\r\n",
            "Event: dialog;other=x\r\n",
            "Event: dialog,presence\r\n",
        ] {
            assert!(event(&message(header, "")).is_none(), "{header}");
        }
        assert!(
            event(&message(
                &format!("Event: dialog;id={}\r\n", "x".repeat(129)),
                ""
            ))
            .is_none()
        );
    }

    #[test]
    fn expiry_and_state_require_unique_bounded_values() {
        for value in ["0", "1", "3600"] {
            assert_eq!(
                expires(&message(&format!("Expires: {value}\r\n"), "")),
                value.parse().ok()
            );
        }
        for header in [
            "",
            "Expires: 3601\r\n",
            "Expires: +1\r\n",
            "Expires: 1\r\nExpires: 1\r\n",
        ] {
            assert!(expires(&message(header, "")).is_none());
        }
        assert_eq!(
            state(&message("Subscription-State: active;expires=30\r\n", "")),
            Some(State::Active(30))
        );
        assert_eq!(
            state(&message("Subscription-State: pending;expires=1\r\n", "")),
            Some(State::Pending(1))
        );
        assert_eq!(
            state(&message(
                "Subscription-State: terminated;reason=timeout;retry-after=2\r\n",
                ""
            )),
            Some(State::Terminated)
        );
        for value in [
            "active",
            "active;expires=0",
            "pending;expires=3601",
            "active;expires=1;expires=2",
            "terminated;reason=unknown",
            "terminated;expires=2",
            "active;expires=1;reason=timeout",
            "terminated;retry-after=-1",
        ] {
            assert!(
                state(&message(&format!("Subscription-State: {value}\r\n"), "")).is_none(),
                "{value}"
            );
        }
    }

    #[test]
    fn bodies_require_matching_unambiguous_envelopes() {
        for (package, mime) in [
            (Package::Dialog, "application/dialog-info+xml"),
            (Package::Presence, "application/pidf+xml"),
            (Package::Feature, "application/x-as-feature-event+xml"),
        ] {
            assert!(valid_body(
                &message(&format!("Content-Type: {mime};charset=utf-8\r\n"), "<x/>"),
                &package
            ));
            assert!(valid_body(&message("", ""), &package));
            assert!(!valid_body(&message("", "<x/>"), &package));
            assert!(!valid_body(
                &message(&format!("Content-Type: {mime}\r\nc: {mime}\r\n"), "<x/>"),
                &package
            ));
            assert!(!valid_body(
                &message(
                    &format!("Content-Type: {mime}\r\nContent-Encoding: gzip\r\n"),
                    "<x/>"
                ),
                &package
            ));
            assert!(!valid_body(
                &message("Content-Type: text/plain\r\n", "<x/>"),
                &package
            ));
            assert!(!valid_body(
                &message(
                    &format!("Content-Type: {mime}\r\n"),
                    &"x".repeat(MAX_BODY + 1)
                ),
                &package
            ));
        }
    }
}
