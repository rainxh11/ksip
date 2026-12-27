//! Conservative REGISTER wire helpers for the isolated UDP registrar.
//! These helpers do not authenticate or mutate registrar state.
use super::{
    Message, ParseError, ParseLimits, StartLine, address_tag, canonical, token, valid_uri,
};
use std::net::SocketAddr;

mod web_location;
pub use web_location::valid_websocket_location_contact;

// This narrow profile handles a directly connected UDP client only. Values
// supplied by a request can never choose the observed source tuple.
fn received_via(message: &Message) -> Result<bool, RegisterError> {
    let via = message
        .header_values("via")
        .next()
        .ok_or(RegisterError::Malformed)?;
    let top = via.split(',').next().ok_or(RegisterError::Malformed)?;
    let (_, rest) = top
        .split_once(char::is_whitespace)
        .ok_or(RegisterError::Malformed)?;
    let mut rport = false;
    for param in rest.trim().split(';').skip(1) {
        let (name, value) = param
            .split_once('=')
            .map_or((param, None), |(n, v)| (n, Some(v)));
        if name.eq_ignore_ascii_case("received") {
            return Err(RegisterError::Malformed);
        }
        if name.eq_ignore_ascii_case("rport") {
            if rport || value.is_some() {
                return Err(RegisterError::Malformed);
            }
            rport = true;
        }
    }
    Ok(rport)
}

fn valid_udp_endpoint(addr: SocketAddr) -> bool {
    addr.port() != 0
        && match addr.ip() {
            std::net::IpAddr::V4(ip) => {
                !ip.is_unspecified() && !ip.is_multicast() && !ip.is_broadcast()
            }
            std::net::IpAddr::V6(ip) => !ip.is_unspecified() && !ip.is_multicast(),
        }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegisterError {
    Malformed,
    Unauthorized,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegisterContact<'a> {
    Query,
    Wildcard,
    Binding { uri: &'a str, expires: u32 },
}
/// Validated RFC 5626 flow identity. The caller normalizes the instance as needed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Outbound<'a> {
    pub instance: &'a str,
    pub reg_id: u32,
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct RegisterFields<'a> {
    pub user: &'a str,
    pub aor: &'a str,
    pub contact: RegisterContact<'a>,
    pub q: u16,
    pub methods: Option<&'a str>,
    pub outbound: Option<Outbound<'a>>,
    pub supports_outbound: bool,
    pub authorization: Option<&'a str>,
    pub call_id: &'a str,
    pub cseq: u32,
}
fn one<'a>(m: &'a Message, name: &'a str) -> Result<&'a str, RegisterError> {
    let mut values = m.header_values(name);
    let value = values
        .next()
        .filter(|v| !v.is_empty())
        .ok_or(RegisterError::Malformed)?;
    if values.next().is_some() {
        return Err(RegisterError::Malformed);
    }
    Ok(value)
}
fn optional<'a>(m: &'a Message, name: &'a str) -> Result<Option<&'a str>, RegisterError> {
    let mut values = m.header_values(name);
    let first = values.next();
    if values.next().is_some() || first.is_some_and(|v| v.is_empty()) {
        return Err(RegisterError::Malformed);
    }
    Ok(first)
}
fn expiry(value: &str) -> Result<u32, RegisterError> {
    if value.is_empty() || value.len() > 10 || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(RegisterError::Malformed);
    }
    let n = value.parse::<u32>().map_err(|_| RegisterError::Malformed)?;
    if n > 3600 {
        return Err(RegisterError::Malformed);
    }
    Ok(n)
}
fn name_addr(value: &str) -> Result<(&str, &str), RegisterError> {
    let rest = value
        .trim()
        .strip_prefix('<')
        .ok_or(RegisterError::Malformed)?;
    let (uri, params) = rest.split_once('>').ok_or(RegisterError::Malformed)?;
    if uri.is_empty()
        || uri.len() > 512
        || !uri.is_ascii()
        || uri
            .bytes()
            .any(|b| b <= 32 || b >= 127 || b"<>,\"".contains(&b))
        || params.contains(['<', '>', ','])
    {
        return Err(RegisterError::Malformed);
    }
    Ok((uri, params))
}
fn aor_user<'a>(uri: &'a str, domain: &str) -> Result<&'a str, RegisterError> {
    let value = uri.strip_prefix("sip:").ok_or(RegisterError::Malformed)?;
    let (user, host) = value.split_once('@').ok_or(RegisterError::Malformed)?;
    if user.len() > 64 || !token(user) || host.is_empty() || host.contains(['@', ';', '?', ':']) {
        return Err(RegisterError::Malformed);
    }
    if !host.eq_ignore_ascii_case(domain) {
        return Err(RegisterError::Unauthorized);
    }
    Ok(user)
}
impl Message {
    /// Strict local identity for matching dialogs at an authenticated ingress.
    /// The header alone is never proof of caller ownership.
    pub fn local_from_user(&self, domain: &str) -> Option<&str> {
        let value = one(self, "from").ok()?;
        address_tag(value).ok()?;
        let (uri, _) = name_addr(&value[value.find('<')?..]).ok()?;
        aor_user(uri, domain).ok()
    }
}
fn append_header(response: &mut Vec<u8>, name: &str, value: &str) {
    response.truncate(response.len() - 2);
    response.extend_from_slice(name.as_bytes());
    response.extend_from_slice(b": ");
    response.extend_from_slice(value.as_bytes());
    response.extend_from_slice(b"\r\n\r\n");
}

/// Parse a Contact preference in thousandths, without rounding.
pub fn contact_qvalue(value: &str) -> Result<u16, RegisterError> {
    let (whole, fraction) = value
        .split_once('.')
        .map_or((value, None), |(w, f)| (w, Some(f)));
    if !matches!(whole, "0" | "1") {
        return Err(RegisterError::Malformed);
    }
    let fraction = fraction.unwrap_or("");
    if fraction.len() > 3
        || !fraction.bytes().all(|b| b.is_ascii_digit())
        || (whole == "1" && fraction.bytes().any(|b| b != b'0'))
    {
        return Err(RegisterError::Malformed);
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
/// Validate a bounded list and return it without the surrounding quotes.
pub fn contact_methods(value: &str) -> Result<&str, RegisterError> {
    let list = if let Some(inner) = value.strip_prefix('"').and_then(|v| v.strip_suffix('"')) {
        inner
    } else {
        if value.contains(',') {
            return Err(RegisterError::Malformed);
        }
        value
    };
    let mut seen = [""; 16];
    for (index, method) in list.split(',').map(str::trim).enumerate() {
        if method.is_empty()
            || method.len() > 32
            || !method.is_ascii()
            || !method
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-.!%*_+`'~".contains(&b))
            || index == seen.len()
            || seen[..index].contains(&method)
        {
            return Err(RegisterError::Malformed);
        }
        seen[index] = method;
    }
    Ok(list)
}

fn valid_instance(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() == 45
        && value
            .get(..9)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("urn:uuid:"))
        && bytes[9..].iter().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                *b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
}

type WebContact<'a> = (&'a str, u32, u16, Option<&'a str>, Option<Outbound<'a>>);

fn websocket_contact(
    value: &str,
    header_expiry: Option<u32>,
    secure: bool,
    supports_outbound: bool,
) -> Result<WebContact<'_>, RegisterError> {
    let rest = value
        .trim()
        .strip_prefix('<')
        .ok_or(RegisterError::Malformed)?;
    let (uri, params) = rest.split_once('>').ok_or(RegisterError::Malformed)?;
    if !valid_websocket_location_contact(uri, secure) {
        return Err(RegisterError::Malformed);
    }
    let mut contact_expiry = None;
    let mut q = None;
    let mut methods = None;
    let mut instance = None;
    let mut reg_id = None;
    let mut ice = false;
    if !params.is_empty() && !params.starts_with(';') {
        return Err(RegisterError::Malformed);
    }
    for param in params.split(';').skip(1) {
        if param.eq_ignore_ascii_case("+sip.ice") {
            if ice {
                return Err(RegisterError::Malformed);
            }
            ice = true;
            continue;
        }
        let (name, value) = param.split_once('=').ok_or(RegisterError::Malformed)?;
        if name.eq_ignore_ascii_case("expires") {
            if contact_expiry.replace(expiry(value)?).is_some() {
                return Err(RegisterError::Malformed);
            }
        } else if name.eq_ignore_ascii_case("q") && q.is_none() {
            q = Some(contact_qvalue(value)?);
        } else if name.eq_ignore_ascii_case("methods") && methods.is_none() {
            methods = Some(contact_methods(value)?);
        } else if name.eq_ignore_ascii_case("+sip.instance") {
            if instance.is_some()
                || value.len() < 2
                || value.len() > 160
                || !value.starts_with('"')
                || !value.ends_with('"')
                || value[1..value.len() - 1]
                    .bytes()
                    .any(|b| b <= 32 || b >= 127 || b == b'"' || b == b'\\' || b == b',')
            {
                return Err(RegisterError::Malformed);
            }
            instance = Some(&value[1..value.len() - 1]);
        } else if name.eq_ignore_ascii_case("reg-id") {
            if reg_id.is_some() || value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                return Err(RegisterError::Malformed);
            }
            reg_id = Some(value);
        } else {
            return Err(RegisterError::Malformed);
        }
    }
    if contact_expiry
        .zip(header_expiry)
        .is_some_and(|(a, b)| a != b)
    {
        return Err(RegisterError::Malformed);
    }
    let outbound = match (instance, reg_id) {
        (Some(instance), Some(reg_id)) => {
            let bare = instance.strip_prefix('<').and_then(|v| v.strip_suffix('>'));
            let number = reg_id
                .parse::<u32>()
                .ok()
                .filter(|v| (1..=2_147_483_647).contains(v));
            match (bare.filter(|v| valid_instance(v)), number) {
                (Some(instance), Some(reg_id)) => Some(Outbound { instance, reg_id }),
                _ if supports_outbound => return Err(RegisterError::Malformed),
                _ => None,
            }
        }
        (Some(instance), None) if supports_outbound => {
            if !instance
                .strip_prefix('<')
                .and_then(|v| v.strip_suffix('>'))
                .is_some_and(valid_instance)
            {
                return Err(RegisterError::Malformed);
            }
            None
        }
        _ => None,
    };
    Ok((
        uri,
        contact_expiry.or(header_expiry).unwrap_or(3600),
        q.unwrap_or(1000),
        methods,
        outbound,
    ))
}

impl Message {
    /// Parse one local REGISTER, requiring matching From/To and binding Contact to its UDP source.
    pub fn register_fields<'a>(
        &'a self,
        domain: &str,
        source: SocketAddr,
    ) -> Result<RegisterFields<'a>, RegisterError> {
        self.register_fields_for(domain, Some(source), false, false)
    }
    /// Parse a direct UDP REGISTER for the opt-in received-flow profile.
    /// This is syntax validation only; the host must authenticate before commit.
    pub fn register_fields_received<'a>(
        &'a self,
        domain: &str,
        source: SocketAddr,
    ) -> Result<RegisterFields<'a>, RegisterError> {
        if !valid_udp_endpoint(source) {
            return Err(RegisterError::Malformed);
        }
        self.register_fields_for(domain, Some(source), false, true)
    }
    /// Parse a REGISTER received on a native-owned WS/WSS flow. Contact host
    /// is not a network destination; the caller must retain the live flow ID.
    pub fn register_fields_websocket<'a>(
        &'a self,
        domain: &str,
        secure: bool,
    ) -> Result<RegisterFields<'a>, RegisterError> {
        self.register_fields_for(domain, None, secure, false)
    }
    fn register_fields_for<'a>(
        &'a self,
        domain: &str,
        source: Option<SocketAddr>,
        secure: bool,
        received: bool,
    ) -> Result<RegisterFields<'a>, RegisterError> {
        if domain.is_empty()
            || domain.len() > 253
            || !domain.is_ascii()
            || !domain
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        {
            return Err(RegisterError::Malformed);
        }
        match self.start_line() {
            StartLine::Request { method, uri }
                if method == "REGISTER"
                    && uri
                        .strip_prefix("sip:")
                        .is_some_and(|host| host.eq_ignore_ascii_case(domain)) => {}
            StartLine::Request { method, .. } if method == "REGISTER" => {
                return Err(RegisterError::Unauthorized);
            }
            _ => return Err(RegisterError::Malformed),
        }
        self.max_forwards().map_err(|_| RegisterError::Malformed)?;
        self.local_response(100, "Trying")
            .map_err(|_| RegisterError::Malformed)?;
        let tx = self
            .transaction_fields()
            .map_err(|_| RegisterError::Malformed)?;
        if !(if source.is_some() {
            tx.via.transport.eq_ignore_ascii_case("UDP")
        } else if secure {
            tx.via.transport.eq_ignore_ascii_case("WSS")
                || tx.via.transport.eq_ignore_ascii_case("WS")
        } else {
            tx.via.transport.eq_ignore_ascii_case("WS")
        }) || tx.from_tag.is_none()
            || tx.to_tag.is_some()
            || tx.call_id.len() > 128
        {
            return Err(RegisterError::Malformed);
        }
        let from = one(self, "from")?;
        let to = one(self, "to")?;
        address_tag(from).map_err(|_| RegisterError::Malformed)?;
        address_tag(to).map_err(|_| RegisterError::Malformed)?;
        // address_tag validated the display name and delimiters above. The
        // authenticated identity is always the URI inside the name-addr.
        let address = |value: &'a str| {
            if source.is_none()
                && let Some(start) = value.find('<')
            {
                return name_addr(&value[start..]);
            }
            name_addr(value)
        };
        let (from_uri, _) = address(from)?;
        let (to_uri, _) = address(to)?;
        let user = aor_user(to_uri, domain)?;
        if aor_user(from_uri, domain)? != user {
            return Err(RegisterError::Unauthorized);
        }
        let header_expiry = optional(self, "expires")?.map(expiry).transpose()?;
        let rport = if received { received_via(self)? } else { false };
        let supports_outbound = source.is_none()
            && self
                .header_values("supported")
                .flat_map(|value| value.split(','))
                .any(|tag| tag.trim().eq_ignore_ascii_case("outbound"));
        let mut q = 1000;
        let mut methods = None;
        let mut outbound = None;
        let contact = match optional(self, "contact")? {
            None if header_expiry.is_none() => RegisterContact::Query,
            None => return Err(RegisterError::Malformed),
            Some("*") if header_expiry == Some(0) => RegisterContact::Wildcard,
            Some("*") => return Err(RegisterError::Malformed),
            Some(value) => {
                if source.is_none() {
                    let (uri, expires, preference, allowed, flow) =
                        websocket_contact(value, header_expiry, secure, supports_outbound)?;
                    outbound = flow;
                    q = preference;
                    methods = allowed;
                    RegisterContact::Binding { uri, expires }
                } else {
                    let (uri, params) = name_addr(value)?;
                    let rest = uri.strip_prefix("sip:").ok_or(RegisterError::Malformed)?;
                    let (authority, transport) = rest
                        .split_once(';')
                        .map_or((rest, None), |(a, p)| (a, Some(p)));
                    if transport.is_some_and(|p| !p.eq_ignore_ascii_case("transport=udp")) {
                        return Err(RegisterError::Malformed);
                    }
                    let (contact_user, hostport) =
                        authority.split_once('@').ok_or(RegisterError::Malformed)?;
                    if !token(contact_user) {
                        return Err(RegisterError::Malformed);
                    }
                    if contact_user != user {
                        return Err(RegisterError::Unauthorized);
                    }
                    let contact_source = hostport
                        .parse::<SocketAddr>()
                        .map_err(|_| RegisterError::Malformed)?;
                    if !valid_udp_endpoint(contact_source)
                        || (Some(contact_source) != source && (!received || !rport))
                    {
                        return Err(RegisterError::Unauthorized);
                    }
                    let contact_expiry = if params.is_empty() {
                        None
                    } else {
                        Some(expiry(
                            params
                                .strip_prefix(";expires=")
                                .ok_or(RegisterError::Malformed)?,
                        )?)
                    };
                    if contact_expiry
                        .zip(header_expiry)
                        .is_some_and(|(a, b)| a != b)
                    {
                        return Err(RegisterError::Malformed);
                    }
                    RegisterContact::Binding {
                        uri,
                        expires: contact_expiry.or(header_expiry).unwrap_or(3600),
                    }
                }
            }
        };
        if source.is_none() && (supports_outbound || outbound.is_some()) {
            let mut vias = self.header_values("via");
            let first = vias.next().ok_or(RegisterError::Malformed)?;
            if first.contains(',')
                || vias.next().is_some()
                || self.header_values("path").next().is_some()
            {
                return Err(RegisterError::Malformed);
            }
        }
        let authorization = optional(self, "authorization")?;
        if authorization.is_some_and(|v| v.len() > 4096 || !v.is_ascii())
            || optional(self, "proxy-authorization")?.is_some()
        {
            return Err(RegisterError::Malformed);
        }
        Ok(RegisterFields {
            user,
            aor: to_uri,
            contact,
            q,
            methods,
            outbound,
            supports_outbound,
            authorization,
            call_id: tx.call_id,
            cseq: tx.cseq_number,
        })
    }

    /// Set a requested bare rport and received from the actual UDP peer in an
    /// already constructed response. The caller must send only to that peer.
    pub fn response_to_received_udp(
        &self,
        response: &[u8],
        peer: SocketAddr,
    ) -> Result<Vec<u8>, RegisterError> {
        if !valid_udp_endpoint(peer) {
            return Err(RegisterError::Malformed);
        }
        if !received_via(self)? {
            return Ok(response.to_vec());
        }
        let mut result = Message::parse_datagram(response, &ParseLimits::default())
            .map_err(|_| RegisterError::Malformed)?;
        let via = result
            .headers
            .iter_mut()
            .find(|header| canonical(&header.name).eq_ignore_ascii_case("via"))
            .ok_or(RegisterError::Malformed)?;
        let (top, rest) = via
            .value
            .split_once(',')
            .map_or((via.value.as_str(), None), |(top, rest)| (top, Some(rest)));
        let mut parts = top.split(';');
        let mut value = parts.next().ok_or(RegisterError::Malformed)?.to_owned();
        for param in parts {
            if param.eq_ignore_ascii_case("rport") {
                value.push_str(&format!(";received={};rport={}", peer.ip(), peer.port()));
            } else {
                value.push(';');
                value.push_str(param);
            }
        }
        if let Some(rest) = rest {
            value.push(',');
            value.push_str(rest);
        }
        via.value = value;
        Ok(result.serialize())
    }

    /// Construct a bounded SHA-256 Digest challenge. The caller owns nonce generation.
    pub fn register_challenge(&self, realm: &str, nonce: &str) -> Result<Vec<u8>, ParseError> {
        if !matches!(self.start_line(), StartLine::Request { method, .. } if method == "REGISTER")
            || realm.len() > 253
            || nonce.len() > 256
            || !token(realm)
            || !token(nonce)
        {
            return Err(ParseError::InvalidResponse);
        }
        let mut response = self.local_response(401, "Unauthorized")?;
        append_header(
            &mut response,
            "WWW-Authenticate",
            &format!(
                "Digest realm=\"{realm}\", nonce=\"{nonce}\", algorithm=SHA-256, qop=\"auth\""
            ),
        );
        Ok(response)
    }
    /// Construct a bounded 200 response with RFC 5626 flow identities.
    pub fn register_flow_ok(
        &self,
        contacts: &[(&str, u32, Option<Outbound<'_>>)],
        require_outbound: bool,
    ) -> Result<Vec<u8>, ParseError> {
        if contacts.len() > 8 {
            return Err(ParseError::InvalidResponse);
        }
        let plain: Vec<_> = contacts
            .iter()
            .map(|(uri, expires, _)| (*uri, *expires))
            .collect();
        // Reuse the ordinary response's complete URI and count validation.
        let _ = self.register_ok(&plain)?;
        let mut response = self.local_response(200, "OK")?;
        for &(uri, expires, flow) in contacts {
            let mut value = format!("<{uri}>;expires={expires}");
            if let Some(flow) = flow {
                if !valid_instance(flow.instance) || !(1..=2_147_483_647).contains(&flow.reg_id) {
                    return Err(ParseError::InvalidResponse);
                }
                value.push_str(&format!(
                    ";+sip.instance=\"<{}>\";reg-id={}",
                    flow.instance, flow.reg_id
                ));
            }
            append_header(&mut response, "Contact", &value);
        }
        if require_outbound {
            append_header(&mut response, "Supported", "outbound");
            append_header(&mut response, "Require", "outbound");
        }
        Ok(response)
    }
    /// Construct a 200 response containing a bounded set of Contact bindings.
    pub fn register_ok(&self, contacts: &[(&str, u32)]) -> Result<Vec<u8>, ParseError> {
        if !matches!(self.start_line(), StartLine::Request { method, .. } if method == "REGISTER")
            || contacts.len() > 8
        {
            return Err(ParseError::InvalidResponse);
        }
        let mut response = self.local_response(200, "OK")?;
        for &(uri, expires) in contacts {
            if expires > 3600
                || uri.is_empty()
                || uri.len() > 512
                || !uri.is_ascii()
                || uri
                    .bytes()
                    .any(|b| b <= 32 || b >= 127 || b"<>,\"".contains(&b))
                || !valid_uri(uri, "REGISTER")
                || !(uri.starts_with("sip:") || uri.starts_with("sips:"))
            {
                return Err(ParseError::InvalidResponse);
            }
            append_header(
                &mut response,
                "Contact",
                &format!("<{uri}>;expires={expires}"),
            );
        }
        Ok(response)
    }
}

/// Validated initial local INVITE identities. Authentication and authorization are native host duties.
#[derive(Clone, PartialEq, Eq)]
pub struct LocationInvite<'a> {
    pub source_aor: String,
    pub caller_contact_uri: &'a str,
    pub recipient_aor: String,
    pub recipient_user: &'a str,
}

/// Accept only the logical location service for the exact requested user.
pub fn valid_location_target(uri: &str, recipient_user: &str) -> bool {
    if recipient_user.len() > 64 || !token(recipient_user) {
        return false;
    }
    let Some((user, host)) = uri
        .strip_prefix("sip:")
        .and_then(|rest| rest.split_once('@'))
    else {
        return false;
    };
    user == recipient_user && host.eq_ignore_ascii_case("location.invalid")
}

impl Message {
    /// Extract strict local initial INVITE identities, bound to the UDP source tuple.
    pub fn location_invite<'a>(
        &'a self,
        domain: &str,
        source: SocketAddr,
    ) -> Result<LocationInvite<'a>, RegisterError> {
        self.location_invite_for(domain, source, false)
    }
    /// Validate a UDP INVITE in received-flow mode; the host must separately
    /// recheck the current authenticated Contact and packet source.
    pub fn location_invite_received<'a>(
        &'a self,
        domain: &str,
        source: SocketAddr,
    ) -> Result<LocationInvite<'a>, RegisterError> {
        if !valid_udp_endpoint(source) {
            return Err(RegisterError::Malformed);
        }
        self.location_invite_for(domain, source, true)
    }
    fn location_invite_for<'a>(
        &'a self,
        domain: &str,
        source: SocketAddr,
        received: bool,
    ) -> Result<LocationInvite<'a>, RegisterError> {
        if domain.is_empty()
            || domain.len() > 253
            || !domain.is_ascii()
            || !domain
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        {
            return Err(RegisterError::Malformed);
        }
        let uri = match self.start_line() {
            StartLine::Request { method, uri } if method == "INVITE" => uri.as_str(),
            _ => return Err(RegisterError::Malformed),
        };
        self.max_forwards().map_err(|_| RegisterError::Malformed)?;
        self.local_response(100, "Trying")
            .map_err(|_| RegisterError::Malformed)?;
        let tx = self
            .transaction_fields()
            .map_err(|_| RegisterError::Malformed)?;
        if !tx.via.transport.eq_ignore_ascii_case("UDP")
            || tx.from_tag.is_none()
            || tx.to_tag.is_some()
            || tx.call_id.len() > 128
            || self.header_values("route").next().is_some()
        {
            return Err(RegisterError::Malformed);
        }
        let (from_uri, _) = name_addr(one(self, "from")?)?;
        let (to_uri, _) = name_addr(one(self, "to")?)?;
        let caller = aor_user(from_uri, domain)?;
        let recipient_user = aor_user(to_uri, domain)?;
        let uri_user = aor_user(uri, domain)?;
        if uri_user != recipient_user {
            return Err(RegisterError::Unauthorized);
        }
        let (contact_uri, params) = name_addr(one(self, "contact")?)?;
        if !params.is_empty() {
            return Err(RegisterError::Malformed);
        }
        let rest = contact_uri
            .strip_prefix("sip:")
            .ok_or(RegisterError::Malformed)?;
        let (authority, transport) = rest
            .split_once(';')
            .map_or((rest, None), |(a, p)| (a, Some(p)));
        if transport.is_some_and(|p| !p.eq_ignore_ascii_case("transport=udp")) {
            return Err(RegisterError::Malformed);
        }
        let (contact_user, hostport) = authority.split_once('@').ok_or(RegisterError::Malformed)?;
        if !token(contact_user) {
            return Err(RegisterError::Malformed);
        }
        if contact_user != caller {
            return Err(RegisterError::Unauthorized);
        }
        let contact_source = hostport
            .parse::<SocketAddr>()
            .map_err(|_| RegisterError::Malformed)?;
        if !valid_udp_endpoint(contact_source)
            || (contact_source != source && (!received || !received_via(self)?))
        {
            return Err(RegisterError::Unauthorized);
        }
        Ok(LocationInvite {
            source_aor: format!("sip:{caller}@{}", domain.to_ascii_lowercase()),
            caller_contact_uri: contact_uri,
            recipient_aor: format!("sip:{recipient_user}@{}", domain.to_ascii_lowercase()),
            recipient_user,
        })
    }
}
