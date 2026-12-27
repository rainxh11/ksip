//! Strict host-side REFER and refer-event NOTIFY admission; no routing authority.
use ksip_sip::{Message, ParseLimits, SipUri, StartLine};

#[derive(Clone, PartialEq, Eq)]
pub(super) struct Replaces {
    pub call_id: String,
    pub to_tag: String,
    pub from_tag: String,
}
#[derive(Clone, PartialEq, Eq)]
pub(super) struct Refer {
    pub target: String,
    pub replaces: Option<Replaces>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Notify {
    pub id: Option<u32>,
    pub terminated: bool,
}

fn one<'a>(message: &'a Message, name: &'a str) -> Option<&'a str> {
    let mut values = message.header_values(name);
    let result = values.next()?;
    values.next().is_none().then_some(result)
}
fn one_alias<'a>(message: &'a Message, name: &str, compact: &str) -> Option<&'a str> {
    let mut values = message
        .headers()
        .filter(|(n, _)| n.eq_ignore_ascii_case(name) || n.eq_ignore_ascii_case(compact))
        .map(|(_, v)| v);
    let value = values.next()?;
    values.next().is_none().then_some(value)
}
fn token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-.!_*+'~".contains(&b))
}
fn decode(value: &str) -> Option<String> {
    if value.len() > 1024 || !value.is_ascii() {
        return None;
    }
    let mut output = Vec::with_capacity(value.len());
    let mut input = value.bytes();
    while let Some(b) = input.next() {
        let decoded = if b == b'%' {
            let hi = (input.next()? as char).to_digit(16)?;
            let lo = (input.next()? as char).to_digit(16)?;
            (hi * 16 + lo) as u8
        } else {
            b
        };
        if !(33..=126).contains(&decoded) || decoded == b'%' {
            return None;
        }
        output.push(decoded);
    }
    String::from_utf8(output).ok()
}
fn replaces(raw: &str) -> Option<Replaces> {
    let value = decode(raw)?;
    let mut fields = value.split(';');
    let call_id = fields.next()?;
    if call_id.is_empty()
        || call_id.len() > 256
        || !call_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~!+*@".contains(&b))
    {
        return None;
    }
    let (mut from_tag, mut to_tag) = (None, None);
    for field in fields {
        let (name, value) = field.split_once('=')?;
        if !token(value) {
            return None;
        }
        if name.eq_ignore_ascii_case("from-tag") && from_tag.is_none() {
            from_tag = Some(value.to_owned());
        } else if name.eq_ignore_ascii_case("to-tag") && to_tag.is_none() {
            to_tag = Some(value.to_owned());
        } else {
            return None;
        }
    }
    Some(Replaces {
        call_id: call_id.to_owned(),
        from_tag: from_tag?,
        to_tag: to_tag?,
    })
}
pub(super) fn refer(message: &Message, domain: &str, allowed: &[String]) -> Option<Refer> {
    if !matches!(message.start_line(), StartLine::Request { method, .. } if method == "REFER")
        || !message.body().is_empty()
    {
        return None;
    }
    let tx = message.transaction_fields().ok()?;
    if tx.from_tag.is_none() || tx.to_tag.is_none() {
        return None;
    }
    if let Some(value) = message.header_values("refer-sub").next()
        && !value.eq_ignore_ascii_case("true")
    {
        return None;
    }
    if message.header_values("refer-sub").count() > 1 {
        return None;
    }
    let raw = one_alias(message, "refer-to", "r")?.trim();
    let uri = raw.strip_prefix('<')?.strip_suffix('>')?;
    let parsed = SipUri::parse(uri).ok()?;
    let target = parsed.user?;
    if parsed.scheme != "sip"
        || !parsed.host.eq_ignore_ascii_case(domain)
        || parsed.port.is_some()
        || parsed.parameters().next().is_some()
        || target.is_empty()
        || target.len() > 64
        || !target.bytes().all(|b| b.is_ascii_digit())
        || !allowed.iter().any(|v| v == target)
    {
        return None;
    }
    let (mut repl, mut require) = (None, false);
    if let Some(query) = parsed.query {
        for field in query.split('&') {
            let (name, value) = field.split_once('=')?;
            if name.eq_ignore_ascii_case("replaces") && repl.is_none() {
                repl = Some(replaces(value)?);
            } else if name.eq_ignore_ascii_case("require")
                && !require
                && value.eq_ignore_ascii_case("replaces")
            {
                require = true;
            } else {
                return None;
            }
        }
    }
    if require && repl.is_none() {
        return None;
    }
    Some(Refer {
        target: target.to_owned(),
        replaces: repl,
    })
}
pub(super) fn notify(message: &Message) -> Option<Notify> {
    if !matches!(message.start_line(), StartLine::Request { method, .. } if method == "NOTIFY") {
        return None;
    }
    let tx = message.transaction_fields().ok()?;
    if tx.from_tag.is_none() || tx.to_tag.is_none() {
        return None;
    }
    let event = one_alias(message, "event", "o")?;
    let mut parts = event.split(';');
    if !parts.next()?.trim().eq_ignore_ascii_case("refer") {
        return None;
    }
    let mut id = None;
    for part in parts {
        let (name, value) = part.trim().split_once('=')?;
        if !name.eq_ignore_ascii_case("id")
            || id.is_some()
            || value.is_empty()
            || !value.bytes().all(|b| b.is_ascii_digit())
        {
            return None;
        }
        id = Some(value.parse::<u32>().ok()?);
    }
    let state = one(message, "subscription-state")?;
    let mut parts = state.split(';');
    let state = parts.next()?.trim();
    let terminated = if state.eq_ignore_ascii_case("terminated") {
        true
    } else if state.eq_ignore_ascii_case("active") || state.eq_ignore_ascii_case("pending") {
        false
    } else {
        return None;
    };
    let mut param_seen = false;
    for part in parts {
        let (name, value) = part.trim().split_once('=')?;
        if param_seen
            || !token(value)
            || !(name.eq_ignore_ascii_case("expires") || name.eq_ignore_ascii_case("reason"))
        {
            return None;
        }
        if name.eq_ignore_ascii_case("expires")
            && (!value.bytes().all(|b| b.is_ascii_digit()) || value.parse::<u32>().ok()? > 3600)
        {
            return None;
        }
        param_seen = true;
    }
    let ctype = one(message, "content-type")?;
    let mut parts = ctype.split(';');
    if !parts.next()?.trim().eq_ignore_ascii_case("message/sipfrag") {
        return None;
    }
    let mut version_seen = false;
    for part in parts {
        let (name, value) = part.trim().split_once('=')?;
        if version_seen || !name.eq_ignore_ascii_case("version") || value != "2.0" {
            return None;
        }
        version_seen = true;
    }
    let body = message.body();
    if body.is_empty() || body.len() > 1024 || !body.is_ascii() {
        return None;
    }
    let line = std::str::from_utf8(body).ok()?.trim_end_matches("\r\n");
    if line.contains(['\r', '\n']) || !line.starts_with("SIP/2.0 ") {
        return None;
    }
    let status = line.strip_prefix("SIP/2.0 ")?;
    let (code, reason) = status.split_once(' ')?;
    if code.len() != 3
        || !code.bytes().all(|b| b.is_ascii_digit())
        || !(100..=699).contains(&code.parse::<u16>().ok()?)
        || reason.len() > 128
        || reason.bytes().any(|b| b < 32 || b == 127)
    {
        return None;
    }
    Some(Notify { id, terminated })
}

/// Remove client-asserted identity and private credentials before the native
/// transaction retains bytes for retransmission.
/// SIP.js sends a bare URI for blind transfer. For attended transfer it
/// quotes the dialed extension and uses the dialog Contact as the URI.
/// Normalize syntax only. The owner still checks the tenant, target and
/// exact live consultation Call-ID and tags before any forwarding.
fn browser_target(raw: &str, alias: &str, domain: &str) -> Option<String> {
    let raw = raw.trim();
    if raw.starts_with("sip:") && !raw.contains(['?', '<', '>', ',', ';']) {
        return Some(format!("<{raw}>"));
    }
    let (extension, uri) = raw.strip_prefix('"')?.split_once("\" <")?;
    // SIP.js friendlyName falls back to the full address of record.
    let extension = match extension.split_once('@') {
        Some((user, host)) if host.eq_ignore_ascii_case(domain) => user,
        Some(_) => return None,
        None => extension,
    };
    if extension.is_empty()
        || extension.len() > 32
        || !extension.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let query = uri
        .strip_suffix('>')?
        .strip_prefix(alias)?
        .strip_prefix("?Replaces=")?;
    replaces(query)?;
    Some(format!("<sip:{extension}@{domain}?Replaces={query}>"))
}

pub(super) fn sanitize(message: &Message) -> Option<Message> {
    sanitize_for(message, None)
}

pub(super) fn sanitize_for(message: &Message, browser: Option<(&str, &str)>) -> Option<Message> {
    let StartLine::Request { method, uri } = message.start_line() else {
        return None;
    };
    if !matches!(method.as_str(), "REFER" | "NOTIFY") {
        return None;
    }
    let mut bytes = format!("{method} {uri} SIP/2.0\r\n").into_bytes();
    for (name, value) in message.headers() {
        let lower = name.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "authorization"
                | "proxy-authorization"
                | "x-authorization-jwt"
                | "referred-by"
                | "b"
                | "p-asserted-identity"
                | "p-preferred-identity"
        ) || crate::push::headers::private(&lower)
        {
            continue;
        }
        if method == "REFER"
            && matches!(lower.as_str(), "refer-to" | "r")
            && let Some((alias, domain)) = browser
            && let Some(target) = browser_target(value, alias, domain)
        {
            bytes.extend_from_slice(format!("Refer-To: {target}\r\n").as_bytes());
            continue;
        }
        bytes.extend_from_slice(name.as_bytes());
        bytes.extend_from_slice(b": ");
        bytes.extend_from_slice(value.as_bytes());
        bytes.extend_from_slice(b"\r\n");
    }
    bytes.extend_from_slice(b"\r\n");
    bytes.extend_from_slice(message.body());
    if bytes.len() > 16_384 {
        return None;
    }
    Message::parse_datagram(&bytes, &ParseLimits::default()).ok()
}

/// Restore the subscriber's original REFER CSeq in a correlated event ID.
pub(super) fn restore_event_id(message: &Message, id: u32) -> Option<Message> {
    notify(message)?;
    let StartLine::Request { method, uri } = message.start_line() else {
        return None;
    };
    let mut bytes = format!("{method} {uri} SIP/2.0\r\n").into_bytes();
    for (name, value) in message.headers() {
        if name.eq_ignore_ascii_case("event") || name.eq_ignore_ascii_case("o") {
            bytes.extend_from_slice(format!("Event: refer;id={id}\r\n").as_bytes());
        } else {
            bytes.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
        }
    }
    bytes.extend_from_slice(b"\r\n");
    bytes.extend_from_slice(message.body());
    Message::parse_datagram(&bytes, &ParseLimits::default()).ok()
}

use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, num::NonZeroU64};
const MAX_SUBSCRIPTIONS: usize = 256;
const MAX_NOTIFY_EVENTS: usize = 32;
const SUBSCRIPTION_TTL_MS: u64 = 300_000;
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Side {
    Ws,
    Pbx,
}
#[derive(Clone, Eq, PartialEq, Ord, PartialOrd)]
struct Key {
    flow: NonZeroU64,
    call_id: String,
    from: String,
    to: String,
    refer_cseq: u32,
    branch: String,
    side: Side,
}
struct Subscription {
    forwarded_cseq: u32,
    original_digest: [u8; 32],
    expires_ms: u64,
    closed: bool,
    notifications: BTreeMap<(u32, String), [u8; 32]>,
}
#[derive(Default)]
pub(super) struct Guard {
    subscriptions: BTreeMap<Key, Subscription>,
}
pub(super) struct Permit {
    key: Key,
    digest: [u8; 32],
    terminated: bool,
    notification: (u32, String),
    original_event_id: Option<u32>,
}
impl Permit {
    pub fn original_event_id(&self) -> Option<u32> {
        self.original_event_id
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Replay {
    New,
    Exact,
    Conflict,
}
impl Guard {
    pub fn room(&mut self, now_ms: u64) -> bool {
        self.subscriptions.retain(|_, s| s.expires_ms > now_ms);
        self.subscriptions.len() < MAX_SUBSCRIPTIONS
    }
    pub fn replay(&self, flow: NonZeroU64, side: Side, message: &Message, now_ms: u64) -> Replay {
        let Ok(tx) = message.transaction_fields() else {
            return Replay::Conflict;
        };
        let found = self.subscriptions.iter().find(|(key, state)| {
            key.flow == flow
                && key.side == side
                && key.call_id == tx.call_id
                && Some(key.from.as_str()) == tx.from_tag
                && Some(key.to.as_str()) == tx.to_tag
                && key.refer_cseq == tx.cseq_number
                && key.branch == tx.via.branch
                && state.expires_ms > now_ms
        });
        match found {
            None => Replay::New,
            Some((_, state))
                if state.original_digest
                    == <[u8; 32]>::from(Sha256::digest(message.serialize())) =>
            {
                Replay::Exact
            }
            Some(_) => Replay::Conflict,
        }
    }
    /// Called after native transaction creation and before the first send.
    pub fn record(
        &mut self,
        flow: NonZeroU64,
        side: Side,
        original: &Message,
        forwarded: &Message,
        now_ms: u64,
    ) -> Option<()> {
        let a = original.transaction_fields().ok()?;
        let b = forwarded.transaction_fields().ok()?;
        if a.cseq_method != "REFER"
            || b.cseq_method != "REFER"
            || a.call_id != b.call_id
            || a.from_tag != b.from_tag
            || a.to_tag != b.to_tag
        {
            return None;
        }
        let key = Key {
            flow,
            call_id: a.call_id.to_owned(),
            from: a.from_tag?.to_owned(),
            to: a.to_tag?.to_owned(),
            refer_cseq: a.cseq_number,
            branch: a.via.branch.to_owned(),
            side,
        };
        let original_digest: [u8; 32] = Sha256::digest(original.serialize()).into();
        self.subscriptions.retain(|_, s| s.expires_ms > now_ms);
        if let Some(previous) = self.subscriptions.get(&key) {
            return (previous.forwarded_cseq == b.cseq_number
                && previous.original_digest == original_digest)
                .then_some(());
        }
        if self.subscriptions.len() >= MAX_SUBSCRIPTIONS {
            return None;
        }
        self.subscriptions.insert(
            key,
            Subscription {
                forwarded_cseq: b.cseq_number,
                original_digest,
                expires_ms: now_ms.checked_add(SUBSCRIPTION_TTL_MS)?,
                closed: false,
                notifications: BTreeMap::new(),
            },
        );
        Some(())
    }
    /// A NOTIFY is eligible only for one exact opposite-side refer subscription.
    pub fn permit(
        &self,
        flow: NonZeroU64,
        side: Side,
        message: &Message,
        now_ms: u64,
    ) -> Option<Permit> {
        let event = notify(message)?;
        let tx = message.transaction_fields().ok()?;
        let digest: [u8; 32] = Sha256::digest(message.serialize()).into();
        let mut matches = self.subscriptions.iter().filter(|(key, state)| {
            key.flow == flow
                && key.side != side
                && key.call_id == tx.call_id
                && Some(key.from.as_str()) == tx.to_tag
                && Some(key.to.as_str()) == tx.from_tag
                && state.expires_ms > now_ms
                && event.id.is_none_or(|id| id == state.forwarded_cseq)
                && match state
                    .notifications
                    .get(&(tx.cseq_number, tx.via.branch.to_owned()))
                {
                    Some(previous) => *previous == digest,
                    None => !state.closed && state.notifications.len() < MAX_NOTIFY_EVENTS,
                }
        });
        let (key, _) = matches.next()?;
        if matches.next().is_some() {
            return None;
        }
        Some(Permit {
            key: key.clone(),
            digest,
            terminated: event.terminated,
            notification: (tx.cseq_number, tx.via.branch.to_owned()),
            original_event_id: event.id.map(|_| key.refer_cseq),
        })
    }
    /// Previously admitted bytes are eligible only for native transaction replay.
    pub fn duplicate(
        &self,
        flow: NonZeroU64,
        side: Side,
        message: &Message,
        now_ms: u64,
    ) -> Option<Permit> {
        let permit = self.permit(flow, side, message, now_ms)?;
        let state = self.subscriptions.get(&permit.key)?;
        (state.notifications.get(&permit.notification) == Some(&permit.digest)).then_some(permit)
    }
    /// Consume only after the native owner admitted and produced a forwarding action.
    pub fn commit(&mut self, permit: Permit) -> Option<()> {
        let state = self.subscriptions.get_mut(&permit.key)?;
        if let Some(previous) = state.notifications.get(&permit.notification) {
            return (*previous == permit.digest).then_some(());
        }
        if state.closed || state.notifications.len() >= MAX_NOTIFY_EVENTS {
            return None;
        }
        state
            .notifications
            .insert(permit.notification, permit.digest);
        if permit.terminated {
            state.closed = true;
        }
        Some(())
    }
    pub fn reject(&mut self, flow: NonZeroU64, side: Side, response: &Message) {
        if !matches!(
            response.start_line(),
            StartLine::Response {
                status: 300..=699,
                ..
            }
        ) {
            return;
        }
        let Ok(tx) = response.transaction_fields() else {
            return;
        };
        if tx.cseq_method != "REFER" {
            return;
        }
        let keys: Vec<_> = self
            .subscriptions
            .iter()
            .filter(|(key, state)| {
                key.flow == flow
                    && key.side != side
                    && key.call_id == tx.call_id
                    && Some(key.from.as_str()) == tx.from_tag
                    && Some(key.to.as_str()) == tx.to_tag
                    && state.forwarded_cseq == tx.cseq_number
            })
            .map(|(key, _)| key.clone())
            .collect();
        if let [key] = keys.as_slice() {
            self.subscriptions.remove(key);
        }
    }
    pub fn disconnect(&mut self, flow: NonZeroU64) {
        self.subscriptions.retain(|key, _| key.flow != flow);
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use ksip_sip::ParseLimits;
    fn make(method: &str, headers: &str, body: &str) -> Message {
        let wire = format!(
            "{method} sip:alice@local.sip SIP/2.0\r\nVia: SIP/2.0/WS client.invalid;branch=z9hG4bK-one\r\nFrom: <sip:alice@local.sip>;tag=from\r\nTo: <sip:bob@local.sip>;tag=to\r\nCall-ID: one\r\nCSeq: 3 {method}\r\n{headers}Content-Length: {}\r\n\r\n{body}",
            body.len()
        );
        Message::parse_datagram(wire.as_bytes(), &ParseLimits::default()).unwrap()
    }
    #[test]
    fn sipjs_contact_is_bound_to_the_registered_alias() {
        let alias = "sip:alice@10.0.0.1:5062";
        let query = "call%3Bto-tag%3Da%3Bfrom-tag%3Db";
        let raw = format!("\"123\" <{alias}?Replaces={query}>");
        let aor = raw.replace("123", "123@local.sip");
        assert_eq!(
            browser_target(&aor, alias, "local.sip"),
            browser_target(&raw, alias, "local.sip")
        );
        assert!(
            browser_target(
                &aor.replace("local.sip", "foreign.invalid"),
                alias,
                "local.sip"
            )
            .is_none()
        );
        assert_eq!(
            browser_target(&raw, alias, "local.sip").unwrap(),
            format!("<sip:123@local.sip?Replaces={query}>")
        );
        assert!(browser_target(&raw, "sip:bob@10.0.0.1:5062", "local.sip").is_none());
        assert!(browser_target(&raw.replace("123", "x"), alias, "local.sip").is_none());
        assert!(browser_target("sip:123@local.sip?bad=x", alias, "local.sip").is_none());
        assert_eq!(
            browser_target("sip:123@local.sip", alias, "local.sip").unwrap(),
            "<sip:123@local.sip>"
        );
    }

    #[test]
    fn refer_accepts_only_configured_local_numeric_target_and_strict_replaces() {
        let allowed = vec!["123".to_owned()];
        let blind = make("REFER", "Refer-To: <sip:123@local.sip>\r\n", "");
        assert!(refer(&blind, "local.sip", &allowed).is_some());
        let attended = make(
            "REFER",
            "Refer-To: <sip:123@local.sip?Require=replaces&Replaces=call%40example%3Bto-tag%3Dcallee%3Bfrom-tag%3Dcaller>\r\n",
            "",
        );
        let parsed = refer(&attended, "local.sip", &allowed).unwrap();
        let replaced = parsed.replaces.unwrap();
        assert_eq!(parsed.target, "123");
        assert_eq!(
            (
                replaced.call_id.as_str(),
                replaced.to_tag.as_str(),
                replaced.from_tag.as_str()
            ),
            ("call@example", "callee", "caller")
        );
        for header in [
            "Refer-To: <sip:999@local.sip>\r\n",
            "Refer-To: <sip:123@evil.invalid>\r\n",
            "Refer-To: <sip:123@local.sip:5060>\r\n",
            "Refer-To: <sip:123@local.sip?Require=replaces>\r\n",
            "Refer-To: <sip:123@local.sip?Replaces=call%3Bto-tag%3Da%3Bfrom-tag%3Db%3Bfrom-tag%3Dc>\r\n",
            "Refer-To: <sip:123@local.sip?Replaces=call%250D%3Bto-tag%3Da%3Bfrom-tag%3Db>\r\n",
            "Refer-To: <sip:123@local.sip>\r\nRefer-To: <sip:123@local.sip>\r\n",
            "Refer-To: <sip:123@local.sip>\r\nRefer-Sub: false\r\n",
        ] {
            assert!(refer(&make("REFER", header, ""), "local.sip", &allowed).is_none());
        }
    }
    #[test]
    fn notify_requires_unambiguous_refer_event_and_bounded_sipfrag() {
        let good = "Event: refer;id=3\r\nSubscription-State: terminated;reason=noresource\r\nContent-Type: message/sipfrag;version=2.0\r\n";
        let parsed = notify(&make("NOTIFY", good, "SIP/2.0 200 OK")).unwrap();
        assert_eq!(parsed.id, Some(3));
        assert!(parsed.terminated);
        for bad in [
            good.replace("refer;id=3", "presence"),
            good.replace("refer;id=3", "refer;id=3;id=4"),
            good.replace("message/sipfrag;version=2.0", "text/plain"),
            good.replace("terminated;reason=noresource", "garbage"),
        ] {
            assert!(notify(&make("NOTIFY", &bad, "SIP/2.0 200 OK")).is_none());
        }
        assert!(notify(&make("NOTIFY", good, "SIP/2.0 200 OK\r\nInjected: x")).is_none());
    }
    #[test]
    fn subscription_is_flow_and_direction_bound_with_final_retransmission_only() {
        let flow = NonZeroU64::new(2).unwrap();
        let original = make("REFER", "Refer-To: <sip:123@local.sip>\r\n", "");
        let forwarded = original
            .forward_request("127.0.0.1:5060", "z9hG4bK-host", None, None)
            .unwrap();
        let mut guard = Guard::default();
        assert!(guard.room(0));
        guard
            .record(flow, Side::Ws, &original, &forwarded, 0)
            .unwrap();
        let outgoing = make(
            "NOTIFY",
            "Event: refer;id=3\r\nSubscription-State: terminated;reason=noresource\r\nContent-Type: message/sipfrag;version=2.0\r\n",
            "SIP/2.0 200 OK",
        );
        let raw = String::from_utf8(outgoing.serialize())
            .unwrap()
            .replace("tag=from", "tag=swap")
            .replace("tag=to", "tag=from")
            .replace("tag=swap", "tag=to");
        let notify = Message::parse_datagram(raw.as_bytes(), &ParseLimits::default()).unwrap();
        assert!(guard.permit(flow, Side::Ws, &notify, 1).is_none());
        assert!(
            guard
                .permit(NonZeroU64::new(3).unwrap(), Side::Pbx, &notify, 1)
                .is_none()
        );
        let permit = guard.permit(flow, Side::Pbx, &notify, 1).unwrap();
        guard.commit(permit).unwrap();
        assert!(guard.permit(flow, Side::Pbx, &notify, 2).is_some());
        let changed = raw.replace("CSeq: 3 NOTIFY", "CSeq: 4 NOTIFY");
        let changed = Message::parse_datagram(changed.as_bytes(), &ParseLimits::default()).unwrap();
        assert!(guard.permit(flow, Side::Pbx, &changed, 2).is_none());
        guard.disconnect(flow);
        assert!(guard.permit(flow, Side::Pbx, &notify, 3).is_none());
    }
    #[test]
    fn notify_event_id_restores_original_refer_sequence_after_retry() {
        let flow = NonZeroU64::new(2).unwrap();
        let original = make("REFER", "Refer-To: <sip:123@local.sip>\r\n", "");
        let raw = String::from_utf8(
            original
                .forward_request("127.0.0.1:5060", "z9hG4bK-host", None, None)
                .unwrap()
                .serialize(),
        )
        .unwrap()
        .replace("CSeq: 3 REFER", "CSeq: 4 REFER");
        let forwarded = Message::parse_datagram(raw.as_bytes(), &ParseLimits::default()).unwrap();
        let mut guard = Guard::default();
        guard
            .record(flow, Side::Ws, &original, &forwarded, 0)
            .unwrap();
        let raw = String::from_utf8(make("NOTIFY", "Event: refer;id=4\r\nSubscription-State: active;expires=300\r\nContent-Type: message/sipfrag;version=2.0\r\n", "SIP/2.0 180 Ringing").serialize()).unwrap().replace("tag=from", "tag=swap").replace("tag=to", "tag=from").replace("tag=swap", "tag=to");
        let message = Message::parse_datagram(raw.as_bytes(), &ParseLimits::default()).unwrap();
        let permit = guard.permit(flow, Side::Pbx, &message, 1).unwrap();
        let rewritten = restore_event_id(&message, permit.original_event_id().unwrap()).unwrap();
        assert_eq!(notify(&rewritten).unwrap().id, Some(3));
        let wrong = Message::parse_datagram(
            raw.replace("refer;id=4", "refer;id=3").as_bytes(),
            &ParseLimits::default(),
        )
        .unwrap();
        assert!(guard.permit(flow, Side::Pbx, &wrong, 1).is_none());
    }
    #[test]
    fn prior_active_notify_replays_after_later_termination_only_for_exact_bytes() {
        let flow = NonZeroU64::new(2).unwrap();
        let refer = make("REFER", "Refer-To: <sip:123@local.sip>\r\n", "");
        let forwarded = refer
            .forward_request("127.0.0.1:5060", "z9hG4bK-host", None, None)
            .unwrap();
        let mut guard = Guard::default();
        guard.record(flow, Side::Ws, &refer, &forwarded, 0).unwrap();
        let reverse = |msg: Message| {
            let raw = String::from_utf8(msg.serialize())
                .unwrap()
                .replace("tag=from", "tag=swap")
                .replace("tag=to", "tag=from")
                .replace("tag=swap", "tag=to");
            Message::parse_datagram(raw.as_bytes(), &ParseLimits::default()).unwrap()
        };
        let first = reverse(make(
            "NOTIFY",
            "Event: refer;id=3\r\nSubscription-State: active;expires=300\r\nContent-Type: message/sipfrag\r\n",
            "SIP/2.0 180 Ringing",
        ));
        let final_wire = String::from_utf8(first.serialize())
            .unwrap()
            .replace("z9hG4bK-one", "z9hG4bK-two")
            .replace("CSeq: 3 NOTIFY", "CSeq: 4 NOTIFY")
            .replace("active;expires=300", "terminated;reason=noresource")
            .replace("180 Ringing", "200 Success");
        let last = Message::parse_datagram(final_wire.as_bytes(), &ParseLimits::default()).unwrap();
        guard
            .commit(guard.permit(flow, Side::Pbx, &first, 1).unwrap())
            .unwrap();
        guard
            .commit(guard.permit(flow, Side::Pbx, &last, 2).unwrap())
            .unwrap();
        assert!(guard.duplicate(flow, Side::Pbx, &first, 3).is_some());
        assert!(guard.duplicate(flow, Side::Pbx, &last, 3).is_some());
        let changed = String::from_utf8(first.serialize())
            .unwrap()
            .replace("z9hG4bK-one", "z9hG4bK-other");
        let changed = Message::parse_datagram(changed.as_bytes(), &ParseLimits::default()).unwrap();
        assert!(guard.duplicate(flow, Side::Pbx, &changed, 3).is_none());
        assert!(guard.permit(flow, Side::Pbx, &changed, 3).is_none());
        assert!(
            guard
                .duplicate(NonZeroU64::new(3).unwrap(), Side::Pbx, &first, 3)
                .is_none()
        );
    }
}
