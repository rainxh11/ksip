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

// Replaces is the only accepted URI header. Decode strictly and then require an
// already established dialog in this connection; no decoded data is emitted.
fn replaces_matches(
    query: &str,
    target: &str,
    current: &str,
    dialogs: &HashMap<String, Dialog>,
) -> bool {
    let Some((name, encoded)) = query.split_once('=') else {
        return false;
    };
    if !name.eq_ignore_ascii_case("replaces") || encoded.contains('&') || encoded.len() > 1024 {
        return false;
    }
    let mut decoded = Vec::with_capacity(encoded.len());
    let mut bytes = encoded.bytes();
    while let Some(b) = bytes.next() {
        let b = if b == b'%' {
            let (Some(a), Some(b)) = (bytes.next(), bytes.next()) else {
                return false;
            };
            let (Some(a), Some(b)) = ((a as char).to_digit(16), (b as char).to_digit(16)) else {
                return false;
            };
            (a * 16 + b) as u8
        } else {
            b
        };
        if !(33..=126).contains(&b) {
            return false;
        }
        decoded.push(b);
    }
    let Ok(decoded) = std::str::from_utf8(&decoded) else {
        return false;
    };
    let mut parts = decoded.split(';');
    let Some(call_id) = parts.next().filter(|v| !v.is_empty() && v.len() <= 256) else {
        return false;
    };
    let mut from = None;
    let mut to = None;
    for part in parts {
        let Some((name, value)) = part.split_once('=') else {
            return false;
        };
        if value.is_empty()
            || value.len() > 256
            || !value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-.!%*_+`'~".contains(&b))
        {
            return false;
        }
        if name.eq_ignore_ascii_case("from-tag") && from.replace(value).is_none() {
            continue;
        }
        if name.eq_ignore_ascii_case("to-tag") && to.replace(value).is_none() {
            continue;
        }
        return false;
    }
    if call_id == current {
        return false;
    }
    let Some(dialog) = dialogs.get(call_id) else {
        return false;
    };
    dialog.remote == target
        && matches!((from, to), (Some(a), Some(b)) if (a == dialog.from && b == dialog.to) || (a == dialog.to && b == dialog.from))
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
    outbound_invites: HashMap<Key, (String, String)>,
    inbound: HashMap<Key, Option<String>>,
    inbound_final: HashSet<Key>,
    inbound_failed: HashMap<Key, (String, String)>,
    outbound_final: HashSet<Key>,
    outbound_failed: HashMap<Key, (String, String)>,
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
                if k.method == "INVITE" && *status >= 200 && self.inbound_final.contains(&k) {
                    return if *status < 300 {
                        self.dialogs.get(&k.call_id).is_some_and(|d| {
                            fields.from_tag == Some(d.from.as_str())
                                && fields.to_tag == Some(d.to.as_str())
                        })
                    } else {
                        self.inbound_failed.get(&k).is_some_and(|(from, to)| {
                            fields.from_tag == Some(from.as_str())
                                && fields.to_tag == Some(to.as_str())
                        })
                    };
                }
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
                if k.method == "INVITE" && *status >= 200 {
                    self.inbound_final.insert(k.clone());
                    if *status >= 300 {
                        let (Some(from), Some(to)) = (fields.from_tag, fields.to_tag) else {
                            return false;
                        };
                        self.inbound_failed
                            .insert(k.clone(), (from.into(), to.into()));
                    }
                }
                if k.method == "BYE" && (200..300).contains(status) {
                    if !self.dialogs.get(&k.call_id).is_some_and(|d| matches!((fields.from_tag, fields.to_tag), (Some(a), Some(b)) if (a == d.from && b == d.to) || (a == d.to && b == d.from))) { return false; }
                    self.dialogs.remove(&k.call_id);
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
                        let Some(from) = fields.from_tag else {
                            return false;
                        };
                        if self
                            .outbound_invites
                            .get(&k)
                            .is_some_and(|(target, saved_from)| target != uri || saved_from != from)
                        {
                            return false;
                        }
                        self.outbound_invites
                            .insert(k.clone(), (uri.clone(), from.into()));
                    }
                    "ACK" | "CANCEL" if !dialog => {
                        let invite = Key {
                            method: "INVITE".into(),
                            ..k.clone()
                        };
                        if !self.outbound.contains_key(&invite) {
                            return false;
                        }
                        if !self
                            .outbound_invites
                            .get(&invite)
                            .is_some_and(|(target, from)| {
                                uri == target && fields.from_tag == Some(from.as_str())
                            })
                        {
                            return false;
                        }
                        if method == "ACK" {
                            if !self.outbound_failed.get(&invite).is_some_and(|(from, to)| {
                                fields.from_tag == Some(from.as_str())
                                    && fields.to_tag == Some(to.as_str())
                            }) {
                                return false;
                            }
                        } else if self.outbound_final.contains(&invite) {
                            return false;
                        }
                    }
                    "INVITE" | "ACK" | "BYE" | "NOTIFY" if dialog => {}
                    "REFER" if dialog => {
                        let Some(refer) = one(msg, "refer-to").and_then(address_uri) else {
                            return false;
                        };
                        let Ok(parsed) = SipUri::parse(refer) else {
                            return false;
                        };
                        let allowed = match parsed.query {
                            Some(query) => refer.split_once('?').is_some_and(|(target, _)| {
                                replaces_matches(query, target, &k.call_id, &self.dialogs)
                            }),
                            None => local_user(refer).is_some(),
                        };
                        if !allowed {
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
                if self.inbound.len() >= MAX_TRANSACTIONS && !self.inbound.contains_key(&k) {
                    return false;
                }
                let dialog = self.dialogs.get(&k.call_id).is_some_and(|d| {
                    matches!((fields.from_tag, fields.to_tag), (Some(a), Some(b)) if (a == d.from && b == d.to) || (a == d.to && b == d.from))
                });
                let initial_invite =
                    method == "INVITE" && fields.to_tag.is_none() && self.authenticated();
                let options = method == "OPTIONS" && self.authenticated();
                let pending_cancel = method == "CANCEL"
                    && self.inbound.contains_key(&Key {
                        method: "INVITE".into(),
                        ..k.clone()
                    })
                    && !self.inbound_final.contains(&Key {
                        method: "INVITE".into(),
                        ..k.clone()
                    });
                let failed_ack = method == "ACK"
                    && self
                        .inbound_failed
                        .get(&Key {
                            method: "INVITE".into(),
                            ..k.clone()
                        })
                        .is_some_and(|(from, to)| {
                            fields.from_tag == Some(from.as_str())
                                && fields.to_tag == Some(to.as_str())
                        });
                if !initial_invite
                    && !options
                    && !pending_cancel
                    && !failed_ack
                    && !(dialog
                        && matches!(
                            method.as_str(),
                            "INVITE" | "ACK" | "BYE" | "REFER" | "NOTIFY"
                        ))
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
                if k.method == "INVITE" && *status >= 200 && self.outbound_final.contains(&k) {
                    return if *status < 300 {
                        self.dialogs.get(&k.call_id).is_some_and(|d| {
                            fields.from_tag == Some(d.from.as_str())
                                && fields.to_tag == Some(d.to.as_str())
                        })
                    } else {
                        self.outbound_failed.get(&k).is_some_and(|(from, to)| {
                            fields.from_tag == Some(from.as_str())
                                && fields.to_tag == Some(to.as_str())
                        })
                    };
                }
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
                if k.method == "INVITE" && *status >= 200 {
                    self.outbound_final.insert(k.clone());
                    if *status >= 300 {
                        let (Some(from), Some(to)) = (fields.from_tag, fields.to_tag) else {
                            return false;
                        };
                        self.outbound_failed
                            .insert(k.clone(), (from.into(), to.into()));
                    }
                }
                if k.method == "BYE" && (200..300).contains(status) {
                    if !self.dialogs.get(&k.call_id).is_some_and(|d| matches!((fields.from_tag, fields.to_tag), (Some(a), Some(b)) if (a == d.from && b == d.to) || (a == d.to && b == d.from))) { return false; }
                    self.dialogs.remove(&k.call_id);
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
    fn stale_registration_response_cannot_reauthorize_and_expiry_denies_new_invites() {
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
        assert!(flow.client(&registration, false));
        assert!(flow.upstream(&ok));
        assert!(!flow.upstream(&ok));
        flow.registered = Some(("1001".into(), Instant::now() - Duration::from_secs(1)));
        let invite = parse(
            "INVITE sip:1002@sip.lab.invalid SIP/2.0",
            "INVITE",
            "1001",
            "1002",
            "",
        );
        assert!(!flow.client(&invite, true));
    }

    #[test]
    fn trusted_upstream_options_are_limited_to_active_flows() {
        let mut flow = Flow::default();
        let options = parse(
            "OPTIONS sip:random@client.invalid SIP/2.0",
            "OPTIONS",
            "1001",
            "1001",
            "",
        );
        assert!(!flow.upstream(&options));
        flow.registered = Some(("1001".into(), Instant::now() + Duration::from_secs(30)));
        assert!(flow.upstream(&options));
    }

    #[test]
    fn expired_registration_retains_only_a_pinned_dialog() {
        let mut flow = Flow {
            registered: Some(("1001".into(), Instant::now() - Duration::from_secs(1))),
            ..Flow::default()
        };
        flow.dialogs.insert(
            "flow123".into(),
            Dialog {
                from: "from1".into(),
                to: "to1".into(),
                remote: "sip:asterisk@server.invalid".into(),
            },
        );
        let wire = "BYE sip:asterisk@server.invalid SIP/2.0\r\nVia: SIP/2.0/WS client.invalid;branch=z9hG4bKbye\r\nFrom: <sip:1001@sip.lab.invalid>;tag=from1\r\nTo: <sip:1002@sip.lab.invalid>;tag=to1\r\nCall-ID: flow123\r\nCSeq: 2 BYE\r\nContent-Length: 0\r\n\r\n";
        let bye = Message::parse_datagram(wire.as_bytes(), &ParseLimits::default()).unwrap();
        assert!(flow.client(&bye, false));
        let wrong = wire.replace("sip:asterisk@server.invalid", "sip:attacker.invalid");
        let wrong = Message::parse_datagram(wrong.as_bytes(), &ParseLimits::default()).unwrap();
        assert!(!flow.client(&wrong, false));
    }

    #[test]
    fn pending_invite_completion_survives_registration_expiry() {
        let mut flow = Flow {
            registered: Some(("1001".into(), Instant::now() + Duration::from_secs(30))),
            ..Flow::default()
        };
        let invite = parse(
            "INVITE sip:1002@sip.lab.invalid SIP/2.0",
            "INVITE",
            "1001",
            "1002",
            "",
        );
        assert!(flow.client(&invite, true));
        flow.registered = Some(("1001".into(), Instant::now() - Duration::from_secs(1)));
        let cancel = parse(
            "CANCEL sip:1002@sip.lab.invalid SIP/2.0",
            "CANCEL",
            "1001",
            "1002",
            "",
        );
        assert!(flow.client(&cancel, false));
        let wrong = "CANCEL sip:1002@sip.lab.invalid SIP/2.0\r\nVia: SIP/2.0/WS client.invalid;branch=z9hG4bKwrong\r\nFrom: <sip:1001@sip.lab.invalid>;tag=from1\r\nTo: <sip:1002@sip.lab.invalid>\r\nCall-ID: flow123\r\nCSeq: 1 CANCEL\r\nContent-Length: 0\r\n\r\n";
        assert!(!flow.client(
            &Message::parse_datagram(wrong.as_bytes(), &ParseLimits::default()).unwrap(),
            false
        ));
        for wrong in [
            "CANCEL sip:1003@sip.lab.invalid SIP/2.0\r\nVia: SIP/2.0/WS client.invalid;branch=z9hG4bK123\r\nFrom: <sip:1001@sip.lab.invalid>;tag=from1\r\nTo: <sip:1002@sip.lab.invalid>\r\nCall-ID: flow123\r\nCSeq: 1 CANCEL\r\nContent-Length: 0\r\n\r\n",
            "CANCEL sip:1002@sip.lab.invalid SIP/2.0\r\nVia: SIP/2.0/WS client.invalid;branch=z9hG4bK123\r\nFrom: <sip:1001@sip.lab.invalid>;tag=wrong\r\nTo: <sip:1002@sip.lab.invalid>\r\nCall-ID: flow123\r\nCSeq: 1 CANCEL\r\nContent-Length: 0\r\n\r\n",
        ] {
            assert!(!flow.client(
                &Message::parse_datagram(wrong.as_bytes(), &ParseLimits::default()).unwrap(),
                false
            ));
        }
        let response = "SIP/2.0 487 Request Terminated\r\nVia: SIP/2.0/WS client.invalid;branch=z9hG4bK123\r\nFrom: <sip:1001@sip.lab.invalid>;tag=from1\r\nTo: <sip:1002@sip.lab.invalid>;tag=to1\r\nCall-ID: flow123\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n";
        assert!(flow.upstream(
            &Message::parse_datagram(response.as_bytes(), &ParseLimits::default()).unwrap()
        ));
        let ack = response
            .replace(
                "SIP/2.0 487 Request Terminated",
                "ACK sip:1002@sip.lab.invalid SIP/2.0",
            )
            .replace("CSeq: 1 INVITE", "CSeq: 1 ACK");
        assert!(flow.client(
            &Message::parse_datagram(ack.as_bytes(), &ParseLimits::default()).unwrap(),
            false
        ));
        assert!(!flow.client(&cancel, false));
        assert!(!flow.client(&invite, true));
    }

    #[test]
    fn upstream_ack_for_rejected_inbound_invite_requires_exact_transaction_and_tags() {
        let mut flow = Flow {
            registered: Some(("1001".into(), Instant::now() + Duration::from_secs(30))),
            ..Flow::default()
        };
        let invite = parse(
            "INVITE sip:random@client.invalid SIP/2.0",
            "INVITE",
            "1002",
            "1001",
            "Contact: <sip:1002@server.invalid>\r\n",
        );
        assert!(flow.upstream(&invite));
        let final_response = "SIP/2.0 486 Busy Here\r\nVia: SIP/2.0/WS client.invalid;branch=z9hG4bK123\r\nFrom: <sip:1002@sip.lab.invalid>;tag=from1\r\nTo: <sip:1001@sip.lab.invalid>;tag=to1\r\nCall-ID: flow123\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n";
        let final_response =
            Message::parse_datagram(final_response.as_bytes(), &ParseLimits::default()).unwrap();
        assert!(flow.client(&final_response, false));
        let ack = "ACK sip:random@client.invalid SIP/2.0\r\nVia: SIP/2.0/WS client.invalid;branch=z9hG4bK123\r\nFrom: <sip:1002@sip.lab.invalid>;tag=from1\r\nTo: <sip:1001@sip.lab.invalid>;tag=to1\r\nCall-ID: flow123\r\nCSeq: 1 ACK\r\nContent-Length: 0\r\n\r\n";
        for bad in [
            ack.replace("tag=to1", "tag=other"),
            ack.replace("z9hG4bK123", "z9hG4bKother"),
            ack.replace("flow123", "other"),
        ] {
            assert!(!flow.upstream(
                &Message::parse_datagram(bad.as_bytes(), &ParseLimits::default()).unwrap()
            ));
        }
        assert!(
            flow.upstream(
                &Message::parse_datagram(ack.as_bytes(), &ParseLimits::default()).unwrap()
            )
        );
    }

    #[test]
    fn successful_bye_retires_dialog_in_both_directions() {
        for client_initiated in [true, false] {
            let mut flow = Flow::default();
            flow.dialogs.insert(
                "flow123".into(),
                Dialog {
                    from: "from1".into(),
                    to: "to1".into(),
                    remote: "sip:asterisk@server.invalid".into(),
                },
            );
            let request = "BYE sip:asterisk@server.invalid SIP/2.0\r\nVia: SIP/2.0/WS client.invalid;branch=z9hG4bKbye\r\nFrom: <sip:1001@sip.lab.invalid>;tag=from1\r\nTo: <sip:1002@sip.lab.invalid>;tag=to1\r\nCall-ID: flow123\r\nCSeq: 2 BYE\r\nContent-Length: 0\r\n\r\n";
            let bye = Message::parse_datagram(request.as_bytes(), &ParseLimits::default()).unwrap();
            let cancel = request.replace("BYE", "CANCEL");
            let cancel =
                Message::parse_datagram(cancel.as_bytes(), &ParseLimits::default()).unwrap();
            assert!(!flow.client(&cancel, false));
            assert!(!flow.upstream(&cancel));
            assert!(if client_initiated {
                flow.client(&bye, false)
            } else {
                flow.upstream(&bye)
            });
            let response = request.replacen(
                "BYE sip:asterisk@server.invalid SIP/2.0",
                "SIP/2.0 200 OK",
                1,
            );
            let response =
                Message::parse_datagram(response.as_bytes(), &ParseLimits::default()).unwrap();
            assert!(if client_initiated {
                flow.upstream(&response)
            } else {
                flow.client(&response, false)
            });
            assert!(!flow.client(&bye, false));
            assert!(!flow.upstream(&bye));
        }
    }

    #[test]
    fn stale_invite_final_cannot_restore_a_retired_dialog() {
        let mut flow = Flow::default();
        let final_response = "SIP/2.0 200 OK\r\nVia: SIP/2.0/WS client.invalid;branch=z9hG4bK123\r\nFrom: <sip:1001@sip.lab.invalid>;tag=from1\r\nTo: <sip:1002@sip.lab.invalid>;tag=to1\r\nCall-ID: flow123\r\nCSeq: 1 INVITE\r\nContact: <sip:asterisk@server.invalid>\r\nContent-Length: 0\r\n\r\n";
        let response =
            Message::parse_datagram(final_response.as_bytes(), &ParseLimits::default()).unwrap();
        let k = key(&response).unwrap();
        flow.outbound.insert(k.clone(), None);
        flow.outbound_final.insert(k);
        assert!(!flow.upstream(&response));
        assert!(flow.dialogs.is_empty());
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

    #[test]
    fn replaces_must_name_a_dialog_and_both_tags_on_this_flow() {
        let mut dialogs = HashMap::new();
        dialogs.insert(
            "call@example.invalid".into(),
            Dialog {
                from: "alpha".into(),
                to: "beta".into(),
                remote: "sip:1001@sip.lab.invalid".into(),
            },
        );
        let valid = "Replaces=call%40example.invalid%3Bto-tag%3Dbeta%3Bfrom-tag%3Dalpha";
        assert!(replaces_matches(
            valid,
            "sip:1001@sip.lab.invalid",
            "current",
            &dialogs
        ));
        assert!(!replaces_matches(
            valid,
            "sip:attacker.invalid",
            "current",
            &dialogs
        ));
        assert!(!replaces_matches(
            valid,
            "sip:1001@sip.lab.invalid",
            "call@example.invalid",
            &dialogs
        ));
        for bad in [
            "Replaces=other%40example.invalid%3Bto-tag%3Dbeta%3Bfrom-tag%3Dalpha",
            "Replaces=call%40example.invalid%3Bto-tag%3Dbeta%3Bfrom-tag%3Dwrong",
            "Replaces=call%40example.invalid%3Bto-tag%3Dbeta%3Bfrom-tag%3Dalpha&Route=sip:outside.invalid",
            "Replaces=call%40example.invalid%0D%0A",
            "Replaces=call%40example.invalid%3Bto-tag%3Dbeta%3Bfrom-tag%3Dalpha%3Bfrom-tag%3Dalpha",
        ] {
            assert!(!replaces_matches(
                bad,
                "sip:1001@sip.lab.invalid",
                "current",
                &dialogs
            ));
        }
    }
}
