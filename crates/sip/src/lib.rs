//! Bounded, datagram-oriented SIP message parsing for the initial KSIP slice.
//! This is not a complete RFC 3261 grammar or transaction implementation.

mod challenges;
mod media;
mod proxy;
mod redirect;
mod registrar;
mod reliable;
mod unavailable;
mod uri;
pub use proxy::{TransactionFields, Via, ViaTransport};
pub use registrar::{
    LocationInvite, Outbound, RegisterContact, RegisterError, RegisterFields, contact_methods,
    contact_qvalue, valid_location_target, valid_websocket_location_contact,
};
pub use reliable::Rack;
pub use uri::{InvalidUri, SipUri, UriParameter};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseError {
    LimitExceeded,
    InvalidStartLine,
    InvalidHeader,
    InvalidLength,
    InvalidMaxForwards,
    InvalidResponse,
    InvalidTransaction,
    InvalidRoute,
}

#[derive(Debug, Clone, Copy)]
pub struct ParseLimits {
    pub max_message_bytes: usize,
    pub max_header_bytes: usize,
    pub max_headers: usize,
    pub max_uri_bytes: usize,
    pub max_body_bytes: usize,
}

impl Default for ParseLimits {
    fn default() -> Self {
        Self {
            max_message_bytes: 65_535,
            max_header_bytes: 16_384,
            max_headers: 128,
            max_uri_bytes: 2_048,
            max_body_bytes: 49_152,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StartLine {
    Request { method: String, uri: String },
    Response { status: u16, reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Header {
    name: String,
    value: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    start: StartLine,
    headers: Vec<Header>,
    body: Vec<u8>,
}

fn token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-.!%*_+`'~".contains(&b))
}
fn safe_value(s: &str) -> bool {
    s.bytes().all(|b| b == b'\t' || (b >= 32 && b != 127))
}
fn canonical(name: &str) -> &str {
    if name.len() != 1 {
        return name;
    }
    if name.eq_ignore_ascii_case("v") {
        "via"
    } else if name.eq_ignore_ascii_case("f") {
        "from"
    } else if name.eq_ignore_ascii_case("t") {
        "to"
    } else if name.eq_ignore_ascii_case("i") {
        "call-id"
    } else if name.eq_ignore_ascii_case("m") {
        "contact"
    } else if name.eq_ignore_ascii_case("l") {
        "content-length"
    } else if name.eq_ignore_ascii_case("c") {
        "content-type"
    } else if name.eq_ignore_ascii_case("e") {
        "content-encoding"
    } else if name.eq_ignore_ascii_case("s") {
        "subject"
    } else if name.eq_ignore_ascii_case("k") {
        "supported"
    } else {
        name
    }
}
/// Validate the supported conservative request URI subset for a SIP method.
pub fn valid_uri(uri: &str, method: &str) -> bool {
    if uri == "*" {
        return method == "OPTIONS";
    }
    SipUri::parse(uri).is_ok()
}
fn decimal(s: &str) -> Option<usize> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

// This is a conservative subset of Via and address grammar for safe local replies.
fn valid_via(value: &str) -> bool {
    value.split(',').all(|via| {
        let Some((protocol, rest)) = via.trim().split_once(char::is_whitespace) else {
            return false;
        };
        let Some(transport) = protocol.strip_prefix("SIP/2.0/") else {
            return false;
        };
        let mut parts = rest.trim().split(';');
        let sent_by = parts.next().unwrap_or("");
        token(transport)
            && uri::valid_sent_by(sent_by)
            && parts.all(|p| {
                let (name, value) = p.split_once('=').map_or((p, None), |(n, v)| (n, Some(v)));
                token(name)
                    && value.is_none_or(|v| {
                        !v.is_empty() && v.is_ascii() && !v.bytes().any(|b| b <= 32 || b == 127)
                    })
            })
    })
}

// Return the To/From tag if one exists. Unsupported syntax fails closed.
fn address_tag(address: &str) -> Result<Option<&str>, ParseError> {
    let (uri, params) = if let Some(open) = address.find('<') {
        let Some(close_offset) = address[open + 1..].find('>') else {
            return Err(ParseError::InvalidResponse);
        };
        let close = open + 1 + close_offset;
        let display = address[..open].trim();
        if !valid_display_name(display) || address[close + 1..].contains(['<', '>']) {
            return Err(ParseError::InvalidResponse);
        }
        (&address[open + 1..close], &address[close + 1..])
    } else {
        if address.contains(['<', '>']) {
            return Err(ParseError::InvalidResponse);
        }
        let end = address.find(';').unwrap_or(address.len());
        (&address[..end], &address[end..])
    };
    if !uri.is_ascii()
        || uri.bytes().any(|b| b <= 32 || b == 127)
        || !valid_uri(uri, "OPTIONS")
        || uri == "*"
    {
        return Err(ParseError::InvalidResponse);
    }
    let mut tag = None;
    if !params.is_empty() {
        let Some(params) = params.strip_prefix(';') else {
            return Err(ParseError::InvalidResponse);
        };
        for param in params.split(';') {
            let (name, value) = param
                .trim()
                .split_once('=')
                .map_or((param.trim(), None), |(n, v)| (n.trim(), Some(v.trim())));
            if !token(name) || value.is_some_and(|v| !token(v)) {
                return Err(ParseError::InvalidResponse);
            }
            if name.eq_ignore_ascii_case("tag") {
                let value = value.ok_or(ParseError::InvalidResponse)?;
                if tag.replace(value).is_some() {
                    return Err(ParseError::InvalidResponse);
                }
            }
        }
    }
    Ok(tag)
}

// Support token words or one quoted string; reject ambiguous mixed syntax.
fn valid_display_name(display: &str) -> bool {
    if display.is_empty() {
        return true;
    }
    if let Some(inner) = display.strip_prefix('"').and_then(|v| v.strip_suffix('"')) {
        let mut escaped = false;
        for b in inner.bytes() {
            if escaped {
                if !(32..=126).contains(&b) {
                    return false;
                }
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' || !(32..=126).contains(&b) {
                return false;
            }
        }
        !escaped
    } else {
        display.split_ascii_whitespace().all(token) && display.is_ascii()
    }
}

impl Message {
    /// Parses exactly one UDP datagram. Bodies require an explicit, exact Content-Length.
    pub fn parse_datagram(data: &[u8], limits: &ParseLimits) -> Result<Self, ParseError> {
        if data.len() > limits.max_message_bytes {
            return Err(ParseError::LimitExceeded);
        }
        let end = data
            .windows(4)
            .position(|x| matches!(x, [b'\r', b'\n', b'\r', b'\n']))
            .ok_or(ParseError::InvalidHeader)?;
        if end + 4 > limits.max_header_bytes {
            return Err(ParseError::LimitExceeded);
        }
        let text = std::str::from_utf8(&data[..end]).map_err(|_| ParseError::InvalidHeader)?;
        let mut lines = text.split("\r\n");
        let first = lines.next().ok_or(ParseError::InvalidStartLine)?;
        let start = if let Some(rest) = first.strip_prefix("SIP/2.0 ") {
            let (code, reason) = rest.split_once(' ').ok_or(ParseError::InvalidStartLine)?;
            if code.len() != 3 || !safe_value(reason) || reason.is_empty() {
                return Err(ParseError::InvalidStartLine);
            }
            let status = decimal(code)
                .filter(|n| (100..=699).contains(n))
                .ok_or(ParseError::InvalidStartLine)? as u16;
            StartLine::Response {
                status,
                reason: reason.to_owned(),
            }
        } else {
            let mut parts = first.split(' ');
            let method = parts.next().unwrap_or("");
            let uri = parts.next().unwrap_or("");
            if !token(method)
                || uri.is_empty()
                || uri.len() > limits.max_uri_bytes
                || !uri.is_ascii()
                || uri.bytes().any(|b| b <= 32 || b == 127)
                || parts.next() != Some("SIP/2.0")
                || parts.next().is_some()
            {
                return Err(ParseError::InvalidStartLine);
            }
            if !valid_uri(uri, method) {
                return Err(ParseError::InvalidStartLine);
            }
            StartLine::Request {
                method: method.to_owned(),
                uri: uri.to_owned(),
            }
        };
        let mut headers = Vec::with_capacity(limits.max_headers.min(12));
        let mut length = None;
        for line in lines {
            if headers.len() >= limits.max_headers {
                return Err(ParseError::LimitExceeded);
            }
            let (name, value) = line.split_once(':').ok_or(ParseError::InvalidHeader)?;
            if !token(name) {
                return Err(ParseError::InvalidHeader);
            }
            let value = value.trim_matches([' ', '\t']);
            if !safe_value(value) {
                return Err(ParseError::InvalidHeader);
            }
            if canonical(name).eq_ignore_ascii_case("content-length") {
                if length.is_some() {
                    return Err(ParseError::InvalidLength);
                }
                length = Some(decimal(value).ok_or(ParseError::InvalidLength)?);
            }
            headers.push(Header {
                name: name.to_owned(),
                value: value.to_owned(),
            });
        }
        let body = &data[end + 4..];
        if body.len() > limits.max_body_bytes {
            return Err(ParseError::LimitExceeded);
        }
        if length.unwrap_or(0) != body.len() {
            return Err(ParseError::InvalidLength);
        }
        Ok(Self {
            start,
            headers,
            body: body.to_vec(),
        })
    }
    pub fn start_line(&self) -> &StartLine {
        &self.start
    }
    pub fn body(&self) -> &[u8] {
        &self.body
    }
    /// Ordered header names and values, preserving compact names.
    pub fn headers(&self) -> impl Iterator<Item = (&str, &str)> {
        self.headers
            .iter()
            .map(|h| (h.name.as_str(), h.value.as_str()))
    }
    pub fn header_values<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> + 'a {
        let name = canonical(name);
        self.headers
            .iter()
            .filter(move |h| canonical(&h.name).eq_ignore_ascii_case(name))
            .map(|h| h.value.as_str())
    }
    /// Consume a hop-local consultation marker. Repeated or malformed values
    /// are errors even when the first value would have been valid.
    pub fn take_consultation(&mut self) -> Result<Option<String>, ParseError> {
        let mut result = Ok(None);
        self.headers.retain(|header| {
            if !header.name.eq_ignore_ascii_case("X-Consultation-Of") {
                return true;
            }
            let value = &header.value;
            result = if matches!(result, Ok(None))
                && (1..=200).contains(&value.len())
                && value
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_.@-".contains(&b))
            {
                Ok(Some(value.clone()))
            } else {
                Err(ParseError::InvalidTransaction)
            };
            false
        });
        result
    }
    pub fn max_forwards(&self) -> Result<Option<u8>, ParseError> {
        let mut values = self.header_values("max-forwards");
        let value = values.next();
        if values.next().is_some() {
            return Err(ParseError::InvalidMaxForwards);
        }
        value
            .map(|v| {
                decimal(v)
                    .and_then(|n| u8::try_from(n).ok())
                    .ok_or(ParseError::InvalidMaxForwards)
            })
            .transpose()
    }
    /// Serializes the validated message, retaining header order and compact names.
    pub fn serialize(&self) -> Vec<u8> {
        let mut out = match &self.start {
            StartLine::Request { method, uri } => {
                format!("{method} {uri} SIP/2.0\r\n").into_bytes()
            }
            StartLine::Response { status, reason } => {
                format!("SIP/2.0 {status} {reason}\r\n").into_bytes()
            }
        };
        for h in &self.headers {
            out.extend_from_slice(h.name.as_bytes());
            out.extend_from_slice(b": ");
            out.extend_from_slice(h.value.as_bytes());
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(b"\r\n");
        out.extend_from_slice(&self.body);
        out
    }
    /// Builds a local response advertising the only supported method.
    pub fn local_response_with_allow(
        &self,
        code: u16,
        reason: &str,
    ) -> Result<Vec<u8>, ParseError> {
        self.local_response_with_methods(code, reason, &["OPTIONS"])
    }
    /// Builds a local response advertising a bounded list of SIP methods.
    pub fn local_response_with_methods(
        &self,
        code: u16,
        reason: &str,
        methods: &[&str],
    ) -> Result<Vec<u8>, ParseError> {
        if methods.is_empty()
            || methods.len() > 32
            || methods.iter().any(|m| m.len() > 64 || !token(m))
        {
            return Err(ParseError::InvalidResponse);
        }
        let mut response = self.local_response(code, reason)?;
        response.truncate(response.len() - 2);
        response.extend_from_slice(format!("Allow: {}\r\n\r\n", methods.join(", ")).as_bytes());
        Ok(response)
    }
    /// Builds a header-only local response. This does not implement transactions.
    pub fn local_response(&self, code: u16, reason: &str) -> Result<Vec<u8>, ParseError> {
        self.local_response_with_tag(code, reason, None)
    }

    fn local_response_with_tag(
        &self,
        code: u16,
        reason: &str,
        response_tag: Option<&str>,
    ) -> Result<Vec<u8>, ParseError> {
        let StartLine::Request { method, .. } = &self.start else {
            return Err(ParseError::InvalidResponse);
        };
        if !(100..=699).contains(&code) || reason.is_empty() || !safe_value(reason) {
            return Err(ParseError::InvalidResponse);
        }
        let vias: Vec<_> = self.header_values("via").collect();
        if vias.is_empty() || vias.iter().any(|v| !valid_via(v)) {
            return Err(ParseError::InvalidResponse);
        }
        let one = |name| {
            let mut values = self.header_values(name);
            let v = values
                .next()
                .filter(|v| !v.is_empty())
                .ok_or(ParseError::InvalidResponse)?;
            if values.next().is_some() {
                return Err(ParseError::InvalidResponse);
            }
            Ok(v)
        };
        let from = one("from")?;
        let to = one("to")?;
        let call_id = one("call-id")?;
        let cseq = one("cseq")?;
        let mut parts = cseq.split_ascii_whitespace();
        let n = parts
            .next()
            .and_then(decimal)
            .filter(|n| *n <= 2_147_483_647)
            .ok_or(ParseError::InvalidResponse)?;
        let _ = n;
        if parts.next() != Some(method.as_str()) || parts.next().is_some() {
            return Err(ParseError::InvalidResponse);
        }
        address_tag(from)?;
        let tag = address_tag(to)?;
        let to_value = if let Some(selected) = response_tag {
            if !token(selected) || tag.is_some_and(|existing| existing != selected) {
                return Err(ParseError::InvalidResponse);
            }
            if tag.is_none() {
                format!("{to};tag={selected}")
            } else {
                to.to_owned()
            }
        } else if tag.is_none() && code != 100 {
            use std::hash::{BuildHasher, Hash, Hasher};
            use std::sync::OnceLock;
            static TAG_KEY: OnceLock<std::collections::hash_map::RandomState> = OnceLock::new();
            let mut hash = TAG_KEY.get_or_init(Default::default).build_hasher();
            vias.hash(&mut hash);
            (from, to, call_id, cseq).hash(&mut hash);
            format!("{to};tag=ksip-{:016x}", hash.finish())
        } else {
            to.to_owned()
        };
        let mut out = format!("SIP/2.0 {code} {reason}\r\n");
        for via in vias {
            out.push_str("Via: ");
            out.push_str(via);
            out.push_str("\r\n");
        }
        for (name, value) in [
            ("From", from),
            ("To", to_value.as_str()),
            ("Call-ID", call_id),
            ("CSeq", cseq),
        ] {
            out.push_str(name);
            out.push_str(": ");
            out.push_str(value);
            out.push_str("\r\n");
        }
        out.push_str("Content-Length: 0\r\n\r\n");
        Ok(out.into_bytes())
    }
}
