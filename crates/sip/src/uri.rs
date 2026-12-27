//! Borrowed, bounded SIP URI subset. Values are never decoded or normalized.
use std::net::Ipv6Addr;

const MAX_URI_BYTES: usize = 2048;
const MAX_PARAMETERS: usize = 32;
const MAX_QUERY_FIELDS: usize = 32;

/// A conservative URI parse error, without reflecting untrusted input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidUri;

/// One URI parameter, as it appeared on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UriParameter<'a> {
    pub name: &'a str,
    pub value: Option<&'a str>,
}

/// Parsed `sip:` or `sips:` URI, borrowing and preserving the original text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SipUri<'a> {
    pub raw: &'a str,
    pub scheme: &'a str,
    pub user: Option<&'a str>,
    /// IPv6 hosts omit surrounding brackets; other hosts retain their spelling.
    pub host: &'a str,
    pub ipv6: bool,
    pub port: Option<u16>,
    parameters: &'a str,
    /// Raw URI header query, excluding `?`, without decoding.
    pub query: Option<&'a str>,
}

fn component(value: &str, extras: &[u8]) -> bool {
    if value.is_empty() {
        return false;
    }
    let bytes = value.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'%' {
            if i + 2 >= bytes.len() {
                return false;
            }
            let (Some(hi), Some(lo)) = (
                (bytes[i + 1] as char).to_digit(16),
                (bytes[i + 2] as char).to_digit(16),
            ) else {
                return false;
            };
            let decoded = hi * 16 + lo;
            if decoded < 32 || decoded == 127 {
                return false;
            }
            i += 3;
        } else if b.is_ascii_alphanumeric() || b"-_.!~*'()".contains(&b) || extras.contains(&b) {
            i += 1;
        } else {
            return false;
        }
    }
    true
}

// The Via grammar hands us only the host and optional port. Validate it
// against the same rules as a SIP URI without formatting a temporary URI.
pub(super) fn valid_sent_by(value: &str) -> bool {
    value.len() <= MAX_URI_BYTES - 4 && value.is_ascii() && host_port(value).is_ok()
}

#[test]
fn sent_by_matches_the_previous_uri_validation() {
    for host in [
        "example.org",
        "1.2.3.4",
        "[::1]",
        "",
        "non-ascii-ß",
        "x_y",
        "user@example.org",
    ] {
        for port in [
            "", ":", ":0", ":0001", ":65535", ":65536", ":-1", "?a=b", ":xyz",
        ] {
            let value = format!("{host}{port}");
            let previous = !value.contains('@')
                && !value.contains('?')
                && !value.chars().any(char::is_whitespace)
                && SipUri::parse(&format!("sip:{value}")).is_ok();
            assert_eq!(valid_sent_by(&value), previous, "{value}");
        }
    }
}

fn host_port(hostport: &str) -> Result<(&str, bool, Option<u16>), InvalidUri> {
    let (host, ipv6, port_text) = if let Some(after) = hostport.strip_prefix('[') {
        let (host, suffix) = after.split_once(']').ok_or(InvalidUri)?;
        host.parse::<Ipv6Addr>().map_err(|_| InvalidUri)?;
        let port = if suffix.is_empty() {
            None
        } else {
            Some(suffix.strip_prefix(':').ok_or(InvalidUri)?)
        };
        (host, true, port)
    } else {
        let (host, port) = hostport
            .split_once(':')
            .map_or((hostport, None), |(h, p)| (h, Some(p)));
        if host.is_empty()
            || host.len() > 253
            || !host.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    && !label.starts_with('-')
                    && !label.ends_with('-')
            })
        {
            return Err(InvalidUri);
        }
        (host, false, port)
    };
    let port = port_text
        .map(|p| {
            if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
                return Err(InvalidUri);
            }
            p.parse::<u16>().map_err(|_| InvalidUri)
        })
        .transpose()?;
    Ok((host, ipv6, port))
}

impl<'a> SipUri<'a> {
    /// Parse a bounded subset of SIP URIs. Only lowercase `sip`/`sips`, DNS or
    /// bracketed IPv6 hosts, nonempty query values, and at most 32 parameters
    /// and query fields are supported. Passwords, non-ASCII, raw delimiters in
    /// userinfo, and IPv6 zone identifiers are intentionally unsupported.
    /// Percent escapes remain encoded; escaped control characters are rejected.
    pub fn parse(raw: &'a str) -> Result<Self, InvalidUri> {
        if raw.len() > MAX_URI_BYTES || !raw.is_ascii() {
            return Err(InvalidUri);
        }
        let (scheme, remainder) = raw.split_once(':').ok_or(InvalidUri)?;
        if scheme != "sip" && scheme != "sips" {
            return Err(InvalidUri);
        }
        let (address, query) = remainder
            .split_once('?')
            .map_or((remainder, None), |(a, q)| (a, Some(q)));
        if let Some(query) = query {
            let mut count = 0;
            for field in query.split('&') {
                count += 1;
                let (name, value) = field.split_once('=').ok_or(InvalidUri)?;
                if count > MAX_QUERY_FIELDS
                    || !component(name, b"[]/:+$")
                    || !component(value, b"[]/:+$=")
                {
                    return Err(InvalidUri);
                }
            }
        }
        let (authority, parameters) = address
            .split_once(';')
            .map_or((address, ""), |(a, p)| (a, p));
        if address.contains(';') {
            let mut count = 0;
            for parameter in parameters.split(';') {
                count += 1;
                let (name, value) = parameter
                    .split_once('=')
                    .map_or((parameter, None), |(n, v)| (n, Some(v)));
                if count > MAX_PARAMETERS
                    || !component(name, b"[]/:&+$")
                    || value.is_some_and(|v| !component(v, b"[]/:&+$"))
                {
                    return Err(InvalidUri);
                }
            }
        }
        let (user, hostport) = authority
            .split_once('@')
            .map_or((None, authority), |(u, h)| (Some(u), h));
        if user.is_some_and(|u| !component(u, b"&=+$,")) || hostport.contains('@') {
            return Err(InvalidUri);
        }
        let (host, ipv6, port) = host_port(hostport)?;
        Ok(Self {
            raw,
            scheme,
            user,
            host,
            ipv6,
            port,
            parameters,
            query,
        })
    }

    /// Iterate URI parameters in wire order without allocation or decoding.
    pub fn parameters(&self) -> impl Iterator<Item = UriParameter<'a>> {
        self.parameters
            .split(';')
            .filter(|p| !p.is_empty())
            .map(|p| {
                let (name, value) = p.split_once('=').map_or((p, None), |(n, v)| (n, Some(v)));
                UriParameter { name, value }
            })
    }
}
