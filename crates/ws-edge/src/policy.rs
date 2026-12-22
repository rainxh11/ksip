//! Per-connection admission. All destinations remain bound to the Asterisk flow.
use ksip_sip::{Message, SipUri, StartLine};
use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

const MAX_TRANSACTIONS: usize = 128;

#[derive(Clone, Debug, Hash, PartialEq, Eq)]
struct Key {
    call_id: String,
    branch: String,
    cseq: u32,
    method: String,
}

fn key(message: &Message) -> Option<Key> {
    let fields = message.transaction_fields().ok()?;
    Some(Key {
        call_id: fields.call_id.into(),
        branch: fields.via.branch.into(),
        cseq: fields.cseq_number,
        method: fields.cseq_method.into(),
    })
}

fn one<'a>(message: &'a Message, name: &'a str) -> Option<&'a str> {
    let mut values = message.header_values(name);
    let value = values.next()?;
    values.next().is_none().then_some(value)
}

fn address_uri(value: &str) -> Option<&str> {
    let value = value.trim();
    if let Some((_, rest)) = value.split_once('<') {
        let (uri, suffix) = rest.split_once('>')?;
        if suffix.contains(['<', '>']) {
            return None;
        }
        Some(uri)
    } else {
        Some(value.split(';').next()?)
    }
}

fn contact(value: &str) -> Option<(&str, Option<u32>)> {
    let value = value.trim();
    let (uri, params) = if let Some((_, tail)) = value.split_once('<') {
        tail.split_once('>')?
    } else {
        value
            .split_once(';')
            .map_or((value, ""), |(uri, tail)| (uri, tail))
    };
    SipUri::parse(uri).ok()?;
    let mut expires = None;
    for param in params
        .trim_start_matches(';')
        .split(';')
        .filter(|v| !v.is_empty())
    {
        if let Some((name, value)) = param.trim().split_once('=')
            && name.eq_ignore_ascii_case("expires")
            && expires.replace(value.parse().ok()?).is_some()
        {
            return None;
        }
    }
    Some((uri, expires))
}

fn local_user(uri: &str) -> Option<&str> {
    let parsed = SipUri::parse(uri).ok()?;
    if parsed.scheme != "sip"
        || parsed.host != "sip.lab.invalid"
        || parsed.port.is_some()
        || parsed.parameters().next().is_some()
        || parsed.query.is_some()
    {
        return None;
    }
    match parsed.user? {
        user @ ("1001" | "1002" | "1003" | "2000" | "2001") => Some(user),
        _ => None,
    }
}

#[derive(Clone)]
struct Dialog {
    from: String,
    to: String,
    remote: String,
}

#[derive(Default)]
pub(crate) struct Flow {
    registered: Option<(String, Instant)>,
    pending_register: Option<Key>,
    outbound: HashMap<Key, Option<(String, String, u32)>>,
    inbound: HashMap<Key, Option<String>>,
    dialogs: HashMap<String, Dialog>,
    rejected: HashSet<Key>,
}

impl Flow {
    pub(crate) fn authenticated(&self) -> bool {
        self.registered
            .as_ref()
            .is_some_and(|(_, until)| Instant::now() < *until)
    }
    pub(crate) fn rejected_invite(&mut self, msg: &Message) -> bool {
        if self.rejected.len() >= MAX_TRANSACTIONS {
            return false;
        }
        if let Some(k) = key(msg) {
            self.rejected.insert(k);
            true
        } else {
            false
        }
    }

    pub(crate) fn consume_rejected_ack(&mut self, msg: &Message) -> bool {
        if !matches!(msg.start_line(), StartLine::Request { method, .. } if method == "ACK") {
            return false;
        }
        let Some(mut k) = key(msg) else {
            return false;
        };
        k.method = "INVITE".into();
        self.rejected.remove(&k)
    }
    /// Called only for a client request that passed component target validation.
    pub(crate) fn client(&mut self, msg: &Message, guest_ok: bool) -> bool {
        let Some(k) = key(msg) else {
            return false;
        };
        let Ok(fields) = msg.transaction_fields() else {
            return false;
        };
        match msg.start_line() {
            StartLine::Response { status, .. } => {
                let Some(remote) = self.inbound.get(&k) else {
                    return false;
                };
                if k.method == "INVITE" && (200..300).contains(status) {
                    let (Some(from), Some(to)) = (fields.from_tag, fields.to_tag) else {
                        return false;
                    };
                    if self.dialogs.len() >= MAX_TRANSACTIONS {
                        return false;
                    }
                    let Some(remote) = remote else {
                        return false;
                    };
                    self.dialogs.insert(
                        k.call_id.clone(),
                        Dialog {
                            from: from.into(),
                            to: to.into(),
                            remote: remote.clone(),
                        },
                    );
                }
                true
            }
            StartLine::Request { method, uri } => {
                if self.outbound.len() >= MAX_TRANSACTIONS && !self.outbound.contains_key(&k) {
                    return false;
                }
                if method == "REGISTER" {
                    let Some(user) = one(msg, "from").and_then(address_uri).and_then(local_user)
                    else {
                        return false;
                    };
                    if one(msg, "to").and_then(address_uri).and_then(local_user) != Some(user)
                        || uri != "sip:sip.lab.invalid"
                        || msg.header_values("route").next().is_some()
                    {
                        return false;
                    }
                    self.registered = None;
                    let Some((contact_uri, contact_expires)) =
                        one(msg, "contact").and_then(contact)
                    else {
                        return false;
                    };
                    let Some(expires) = contact_expires
                        .or_else(|| one(msg, "expires").and_then(|v| v.parse().ok()))
                    else {
                        return false;
                    };
                    if expires > 3600 {
                        return false;
                    }
                    self.pending_register = Some(k.clone());
                    self.outbound
                        .insert(k, Some((user.into(), contact_uri.into(), expires)));
                    return true;
                }
                if msg.header_values("route").next().is_some() {
                    return false;
                }
                let active = self
                    .registered
                    .as_ref()
                    .is_some_and(|(_, until)| Instant::now() < *until);
                let dialog = self.dialogs.get(&k.call_id).is_some_and(|d| {
                    uri == &d.remote && matches!((fields.from_tag, fields.to_tag), (Some(a), Some(b)) if (a == d.from && b == d.to) || (a == d.to && b == d.from))
                });
                match method.as_str() {
                    "INVITE" if fields.to_tag.is_none() => {
                        if !active
                            || !guest_ok
                            || local_user(uri).is_none()
                            || msg.header_values("route").next().is_some()
                            || one(msg, "from").and_then(address_uri).and_then(local_user)
                                != self.registered.as_ref().map(|(user, _)| user.as_str())
                        {
                            return false;
                        }
                    }
                    "ACK" | "CANCEL" if !dialog => {
                        if !active {
                            return false;
                        }
                        let invite = Key {
                            method: "INVITE".into(),
                            ..k.clone()
                        };
                        if !self.outbound.contains_key(&invite) {
                            return false;
                        }
                    }
                    "INVITE" | "ACK" | "BYE" | "CANCEL" | "NOTIFY" if dialog => {}
                    "REFER" if dialog => {
                        let Some(refer) = one(msg, "refer-to").and_then(address_uri) else {
                            return false;
                        };
                        let Ok(parsed) = SipUri::parse(refer) else {
                            return false;
                        };
                        if parsed.scheme != "sip"
                            || parsed.host != "sip.lab.invalid"
                            || parsed.port.is_some()
                            || parsed.parameters().next().is_some()
                            || parsed.query.is_some()
                            || !matches!(
                                parsed.user,
                                Some("1001" | "1002" | "1003" | "2000" | "2001")
                            )
                        {
                            return false;
                        }
                    }
                    _ => return false,
                }
                self.outbound.insert(k, None);
                true
            }
        }
    }

    pub(crate) fn upstream(&mut self, msg: &Message) -> bool {
        let Some(k) = key(msg) else {
            return false;
        };
        let Ok(fields) = msg.transaction_fields() else {
            return false;
        };
        match msg.start_line() {
            StartLine::Request { method, .. } => {
                if self
                    .registered
                    .as_ref()
                    .is_none_or(|(_, until)| Instant::now() >= *until)
                    || (self.inbound.len() >= MAX_TRANSACTIONS && !self.inbound.contains_key(&k))
                {
                    return false;
                }
                let remote = if method == "INVITE" {
                    one(msg, "contact")
                        .and_then(contact)
                        .map(|(uri, _)| uri.to_owned())
                } else {
                    None
                };
                if method == "INVITE" && remote.is_none() {
                    return false;
                }
                self.inbound.insert(k, remote);
                true
            }
            StartLine::Response { status, .. } => {
                let Some(user) = self.outbound.get(&k) else {
                    return false;
                };
                if k.method == "REGISTER" && (200..300).contains(status) {
                    if self.pending_register.as_ref() != Some(&k) {
                        return false;
                    }
                    let Some((user, contact_uri, expires)) = user else {
                        return false;
                    };
                    if *expires == 0 {
                        self.registered = None;
                        self.pending_register = None;
                        return true;
                    }
                    let mut matching = msg
                        .header_values("contact")
                        .filter_map(contact)
                        .filter(|(uri, _)| *uri == contact_uri);
                    let Some((_, Some(response_expires))) = matching.next() else {
                        return false;
                    };
                    if matching.next().is_some() {
                        return false;
                    }
                    let ttl = (*expires).min(response_expires);
                    self.registered = (ttl > 0).then(|| {
                        (
                            user.clone(),
                            Instant::now() + Duration::from_secs(ttl.into()),
                        )
                    });
                    self.pending_register = None;
                }
                if k.method == "INVITE" && (200..300).contains(status) {
                    let (Some(from), Some(to)) = (fields.from_tag, fields.to_tag) else {
                        return false;
                    };
                    if self.dialogs.len() >= MAX_TRANSACTIONS {
                        return false;
                    }
                    let Some(remote) = one(msg, "contact")
                        .and_then(contact)
                        .map(|(uri, _)| uri.to_owned())
                    else {
                        return false;
                    };
                    self.dialogs.insert(
                        k.call_id.clone(),
                        Dialog {
                            from: from.into(),
                            to: to.into(),
                            remote,
                        },
                    );
                }
                true
            }
        }
    }
}

pub(crate) fn initial_target(msg: &Message) -> Option<&str> {
    let StartLine::Request { method, uri } = msg.start_line() else {
        return None;
    };
    if method == "INVITE" && msg.transaction_fields().ok()?.to_tag.is_none() {
        Some(uri)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ksip_sip::ParseLimits;

    fn parse(start: &str, cseq: &str, from: &str, to: &str, extra: &str) -> Message {
        let text = format!(
            "{start}\r\nVia: SIP/2.0/WS client.invalid;branch=z9hG4bK123\r\nFrom: <sip:{from}@sip.lab.invalid>;tag=from1\r\nTo: <sip:{to}@sip.lab.invalid>\r\nCall-ID: flow123\r\nCSeq: 1 {cseq}\r\n{extra}Content-Length: 0\r\n\r\n"
        );
        Message::parse_datagram(text.as_bytes(), &ParseLimits::default()).unwrap()
    }

    #[test]
    fn authenticated_register_is_bound_to_one_flow() {
        let mut flow = Flow::default();
        let registration = parse(
            "REGISTER sip:sip.lab.invalid SIP/2.0",
            "REGISTER",
            "1001",
            "1001",
            "Contact: <sip:random@client.invalid;transport=ws>;expires=300\r\n",
        );
        let ok = parse(
            "SIP/2.0 200 OK",
            "REGISTER",
            "1001",
            "1001",
            "Contact: <sip:random@client.invalid;transport=ws>;expires=300\r\n",
        );
        let invite = parse(
            "INVITE sip:1002@sip.lab.invalid SIP/2.0",
            "INVITE",
            "1001",
            "1002",
            "",
        );
        assert!(!flow.client(&invite, true));
        assert!(flow.client(&registration, false));
        assert!(flow.upstream(&ok));
        assert!(flow.client(&invite, true));
        assert!(!Flow::default().client(&invite, true));
        let spoofed = parse(
            "INVITE sip:1002@sip.lab.invalid SIP/2.0",
            "INVITE",
            "1003",
            "1002",
            "",
        );
        assert!(!flow.client(&spoofed, true));
        assert!(!flow.client(&invite, false));
    }

    #[test]
    fn unknown_target_foreign_route_and_unsolicited_final_fail_closed() {
        let mut flow = Flow::default();
        let registration = parse(
            "REGISTER sip:sip.lab.invalid SIP/2.0",
            "REGISTER",
            "1001",
            "1001",
            "Contact: <sip:random@client.invalid;transport=ws>;expires=300\r\n",
        );
        let ok = parse(
            "SIP/2.0 200 OK",
            "REGISTER",
            "1001",
            "1001",
            "Contact: <sip:random@client.invalid;transport=ws>;expires=300\r\n",
        );
        assert!(!flow.upstream(&ok));
        assert!(flow.client(&registration, false));
        assert!(flow.upstream(&ok));
        let unknown = parse(
            "INVITE sip:9999@sip.lab.invalid SIP/2.0",
            "INVITE",
            "1001",
            "9999",
            "",
        );
        assert!(initial_target(&unknown).is_some());
        assert!(!flow.client(&unknown, true));
        let routed = parse(
            "INVITE sip:1002@sip.lab.invalid SIP/2.0",
            "INVITE",
            "1001",
            "1002",
            "Route: <sip:evil.invalid;lr>\r\n",
        );
        assert!(!flow.client(&routed, true));
    }

    #[test]
    fn locally_rejected_invite_ack_is_consumed_on_its_own_flow() {
        let mut flow = Flow::default();
        let invite = parse(
            "INVITE sip:9999@sip.lab.invalid SIP/2.0",
            "INVITE",
            "1001",
            "9999",
            "",
        );
        let ack = parse(
            "ACK sip:9999@sip.lab.invalid SIP/2.0",
            "ACK",
            "1001",
            "9999",
            "",
        );
        assert!(flow.rejected_invite(&invite));
        assert!(!Flow::default().consume_rejected_ack(&ack));
        assert!(flow.consume_rejected_ack(&ack));
        assert!(!flow.consume_rejected_ack(&ack));
    }
}
