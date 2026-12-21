//! Bounded, datagram-oriented SIP message parsing for the initial KSIP slice.
//! This is not a complete RFC 3261 grammar or transaction implementation.

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseError {
    LimitExceeded,
    InvalidStartLine,
    InvalidHeader,
    InvalidLength,
    InvalidMaxForwards,
    InvalidResponse,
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
fn valid_uri(uri: &str, method: &str) -> bool {
    if uri == "*" {
        return method == "OPTIONS";
    }
    let Some(rest) = uri
        .strip_prefix("sip:")
        .or_else(|| uri.strip_prefix("sips:"))
    else {
        return false;
    };
    let authority = rest.split([';', '?']).next().unwrap_or("");
    let hostport = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    if hostport.starts_with('[') {
        let Some(end) = hostport.find(']') else {
            return false;
        };
        let host = &hostport[1..end];
        if host.parse::<std::net::Ipv6Addr>().is_err() {
            return false;
        }
        let suffix = &hostport[end + 1..];
        return suffix.is_empty()
            || suffix
                .strip_prefix(':')
                .and_then(decimal)
                .is_some_and(|p| p <= 65535);
    }
    let (host, port) = hostport
        .split_once(':')
        .map_or((hostport, None), |(h, p)| (h, Some(p)));
    !host.is_empty()
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
        && port.is_none_or(|p| decimal(p).is_some_and(|n| n <= 65535))
}
fn decimal(s: &str) -> Option<usize> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

impl Message {
    /// Parses exactly one UDP datagram. Bodies require an explicit, exact Content-Length.
    pub fn parse_datagram(data: &[u8], limits: &ParseLimits) -> Result<Self, ParseError> {
        if data.len() > limits.max_message_bytes {
            return Err(ParseError::LimitExceeded);
        }
        let end = data
            .windows(4)
            .position(|x| x == b"\r\n\r\n")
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
        let mut headers = Vec::new();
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
        self.headers
            .iter()
            .filter(move |h| canonical(&h.name).eq_ignore_ascii_case(canonical(name)))
            .map(|h| h.value.as_str())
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
        let mut response = self.local_response(code, reason)?;
        response.truncate(response.len() - 2);
        response.extend_from_slice(b"Allow: OPTIONS\r\n\r\n");
        Ok(response)
    }
    /// Builds a header-only local response. This does not implement transactions.
    pub fn local_response(&self, code: u16, reason: &str) -> Result<Vec<u8>, ParseError> {
        let StartLine::Request { method, .. } = &self.start else {
            return Err(ParseError::InvalidResponse);
        };
        if !(100..=699).contains(&code) || reason.is_empty() || !safe_value(reason) {
            return Err(ParseError::InvalidResponse);
        }
        let vias: Vec<_> = self.header_values("via").collect();
        if vias.is_empty()
            || vias
                .iter()
                .any(|v| v.is_empty() || !v.starts_with("SIP/2.0/"))
        {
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
        // Only inspect header parameters after the closing name-addr delimiter.
        let params = to.rsplit_once('>').map_or(to, |(_, p)| p);
        let tags: Vec<_> = params
            .split(';')
            .skip(1)
            .filter_map(|p| {
                let (name, value) = p.trim().split_once('=')?;
                name.trim()
                    .eq_ignore_ascii_case("tag")
                    .then_some(value.trim())
            })
            .collect();
        if tags.len() > 1 || tags.iter().any(|tag| !token(tag)) {
            return Err(ParseError::InvalidResponse);
        }
        let to_value = if tags.is_empty() && code != 100 {
            // Deterministic transaction-derived tag for this local health slice.
            let mut hash = 0xcbf29ce484222325_u64;
            for b in vias
                .iter()
                .copied()
                .chain([from, to, call_id, cseq])
                .flat_map(str::bytes)
            {
                hash = (hash ^ u64::from(b)).wrapping_mul(0x100000001b3);
            }
            format!("{to};tag=ksip-{hash:016x}")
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
