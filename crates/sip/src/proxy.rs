//! Conservative transaction and proxy wire helpers. These helpers do not
//! authorize a target or implement a transaction state machine.
use super::{
    Header, Message, ParseError, ParseLimits, StartLine, address_tag, canonical, decimal, token,
    valid_uri, valid_via,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ViaTransport {
    Udp,
    Tcp,
    Tls,
    Ws,
    Wss,
}
impl ViaTransport {
    fn token(self) -> &'static str {
        match self {
            Self::Udp => "UDP",
            Self::Tcp => "TCP",
            Self::Tls => "TLS",
            Self::Ws => "WS",
            Self::Wss => "WSS",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Via<'a> {
    pub transport: &'a str,
    pub sent_by: &'a str,
    pub branch: &'a str,
}

impl Via<'_> {
    /// Compare transaction-relevant identity while ignoring unrelated Via parameters.
    pub fn same_transaction_hop(&self, other: &Self) -> bool {
        self.transport.eq_ignore_ascii_case(other.transport)
            && self.sent_by.eq_ignore_ascii_case(other.sent_by)
            && self.branch == other.branch
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransactionFields<'a> {
    pub via: Via<'a>,
    pub cseq_number: u32,
    pub cseq_method: &'a str,
    pub call_id: &'a str,
    pub from_tag: Option<&'a str>,
    pub to_tag: Option<&'a str>,
}

fn one<'a>(message: &'a Message, name: &'a str) -> Result<&'a str, ParseError> {
    let mut values = message.header_values(name);
    let value = values
        .next()
        .filter(|v| !v.is_empty())
        .ok_or(ParseError::InvalidTransaction)?;
    if values.next().is_some() {
        return Err(ParseError::InvalidTransaction);
    }
    Ok(value)
}

// Both callers validate the complete header before splitting it. The branch
// rules below are stricter than the general Via grammar used by local replies.
fn transaction_hop(value: &str) -> Result<Via<'_>, ParseError> {
    let (protocol, rest) = value
        .trim()
        .split_once(char::is_whitespace)
        .ok_or(ParseError::InvalidTransaction)?;
    let transport = protocol
        .strip_prefix("SIP/2.0/")
        .ok_or(ParseError::InvalidTransaction)?;
    let mut params = rest.trim().split(';');
    let sent_by = params.next().ok_or(ParseError::InvalidTransaction)?;
    let mut branch = None;
    for param in params {
        let (name, value) = param
            .split_once('=')
            .map_or((param, None), |(n, v)| (n, Some(v)));
        if name.eq_ignore_ascii_case("branch") {
            let value = value
                .filter(|v| token(v) && v.starts_with("z9hG4bK"))
                .ok_or(ParseError::InvalidTransaction)?;
            if branch.replace(value).is_some() {
                return Err(ParseError::InvalidTransaction);
            }
        }
    }
    Ok(Via {
        transport,
        sent_by,
        branch: branch.ok_or(ParseError::InvalidTransaction)?,
    })
}

fn top_via(message: &Message) -> Result<Via<'_>, ParseError> {
    let value = message
        .header_values("via")
        .next()
        .ok_or(ParseError::InvalidTransaction)?;
    if !valid_via(value) {
        return Err(ParseError::InvalidTransaction);
    }
    transaction_hop(
        value
            .split(',')
            .next()
            .ok_or(ParseError::InvalidTransaction)?,
    )
}

fn checked(message: Message) -> Result<Message, ParseError> {
    Message::parse_datagram(&message.serialize(), &ParseLimits::default())
}

fn is_name(header: &Header, name: &str) -> bool {
    canonical(&header.name).eq_ignore_ascii_case(canonical(name))
}

// The initial route subset accepts one unquoted name-addr per list element.
fn route_uri(value: &str) -> Result<&str, ParseError> {
    let value = value.trim();
    let uri = value
        .strip_prefix('<')
        .and_then(|v| v.strip_suffix('>'))
        .ok_or(ParseError::InvalidRoute)?;
    if !uri.is_ascii()
        || uri
            .bytes()
            .any(|b| b <= 32 || b == 127 || b"<>,\"".contains(&b))
        || !valid_uri(uri, "OPTIONS")
        || uri == "*"
    {
        return Err(ParseError::InvalidRoute);
    }
    let params = uri.split_once(';').map(|(_, p)| p).unwrap_or("");
    if !params.split(';').any(|p| p.eq_ignore_ascii_case("lr")) {
        return Err(ParseError::InvalidRoute);
    }
    Ok(uri)
}

fn insert_record_route(message: &mut Message, uri: &str) -> Result<(), ParseError> {
    if uri.len() > ParseLimits::default().max_uri_bytes {
        return Err(ParseError::LimitExceeded);
    }
    let value = format!("<{uri}>");
    route_uri(&value)?;
    message.headers.insert(
        0,
        Header {
            name: "Record-Route".into(),
            value,
        },
    );
    Ok(())
}

impl Message {
    /// Extract every Via hop in wire order, including comma-separated values.
    /// All hops require an unambiguous RFC 3261 magic-cookie branch.
    pub fn via_chain(&self) -> Result<Vec<Via<'_>>, ParseError> {
        let mut chain = Vec::new();
        for value in self.header_values("via") {
            if !valid_via(value) {
                return Err(ParseError::InvalidTransaction);
            }
            for hop in value.split(',') {
                chain.push(transaction_hop(hop)?);
            }
        }
        if chain.is_empty() {
            return Err(ParseError::InvalidTransaction);
        }
        Ok(chain)
    }
    /// Extract strict RFC 3261 magic-cookie transaction fields. Legacy branches
    /// and ambiguous singleton fields are intentionally unsupported.
    pub fn transaction_fields(&self) -> Result<TransactionFields<'_>, ParseError> {
        let via = top_via(self)?;
        let cseq = one(self, "cseq")?;
        let mut parts = cseq.split_ascii_whitespace();
        let cseq_number = parts
            .next()
            .and_then(decimal)
            .filter(|n| *n <= 2_147_483_647)
            .ok_or(ParseError::InvalidTransaction)? as u32;
        let cseq_method = parts
            .next()
            .filter(|m| token(m))
            .ok_or(ParseError::InvalidTransaction)?;
        if parts.next().is_some() {
            return Err(ParseError::InvalidTransaction);
        }
        if let StartLine::Request { method, .. } = &self.start
            && method != cseq_method
        {
            return Err(ParseError::InvalidTransaction);
        }
        let call_id = one(self, "call-id")?;
        if !call_id.is_ascii() || call_id.bytes().any(|b| b <= 32 || b == 127) {
            return Err(ParseError::InvalidTransaction);
        }
        let from_tag =
            address_tag(one(self, "from")?).map_err(|_| ParseError::InvalidTransaction)?;
        let to_tag = address_tag(one(self, "to")?).map_err(|_| ParseError::InvalidTransaction)?;
        Ok(TransactionFields {
            via,
            cseq_number,
            cseq_method,
            call_id,
            from_tag,
            to_tag,
        })
    }

    /// Create a forwarded UDP request, using an already authorized next hop.
    pub fn forward_request(
        &self,
        via_sent_by: &str,
        branch: &str,
        request_uri: Option<&str>,
        record_route: Option<&str>,
    ) -> Result<Self, ParseError> {
        self.forward_request_on(
            via_sent_by,
            branch,
            request_uri,
            record_route,
            ViaTransport::Udp,
        )
    }

    /// Create a forwarded request with the Via transport of its authorized egress.
    pub fn forward_request_on(
        &self,
        via_sent_by: &str,
        branch: &str,
        request_uri: Option<&str>,
        record_route: Option<&str>,
        transport: ViaTransport,
    ) -> Result<Self, ParseError> {
        self.transaction_fields()?;
        let StartLine::Request { method, .. } = &self.start else {
            return Err(ParseError::InvalidTransaction);
        };
        if via_sent_by.is_empty()
            || via_sent_by
                .bytes()
                .any(|b| b <= 32 || b == 127 || b"@;?,".contains(&b))
            || !valid_uri(&format!("sip:{via_sent_by}"), "OPTIONS")
            || !token(branch)
            || !branch.starts_with("z9hG4bK")
        {
            return Err(ParseError::InvalidTransaction);
        }
        let max = self.max_forwards()?;
        let forwarded_max = match max {
            Some(0) => return Err(ParseError::InvalidMaxForwards),
            Some(value) => value - 1,
            None => 70,
        };
        let mut out = self.clone();
        if let Some(uri) = request_uri {
            if uri.len() > ParseLimits::default().max_uri_bytes
                || !uri.is_ascii()
                || uri.bytes().any(|b| b <= 32 || b == 127)
                || !valid_uri(uri, method)
            {
                return Err(ParseError::InvalidStartLine);
            }
            if let StartLine::Request { uri: target, .. } = &mut out.start {
                *target = uri.to_owned();
            }
        }
        if let Some(route) = record_route {
            insert_record_route(&mut out, route)?;
        }
        if let Some(h) = out.headers.iter_mut().find(|h| is_name(h, "max-forwards")) {
            h.value = forwarded_max.to_string();
        } else {
            out.headers.insert(
                0,
                Header {
                    name: "Max-Forwards".into(),
                    value: forwarded_max.to_string(),
                },
            );
        }
        out.headers.insert(
            0,
            Header {
                name: "Via".into(),
                value: format!(
                    "SIP/2.0/{} {via_sent_by};branch={branch}",
                    transport.token()
                ),
            },
        );
        checked(out)
    }

    /// Prepend a loose Record-Route to a request without forwarding it again.
    /// The URI uses the same conservative subset as `forward_request_on`;
    /// transaction fields and default parser limits are checked before return.
    pub fn prepend_record_route(&self, uri: &str) -> Result<Self, ParseError> {
        self.transaction_fields()?;
        if !matches!(self.start, StartLine::Request { .. }) {
            return Err(ParseError::InvalidTransaction);
        }
        let mut out = self.clone();
        insert_record_route(&mut out, uri)?;
        checked(out)
    }

    /// Remove exactly the first Via, including when multiple values share a line.
    pub fn remove_top_via(&self) -> Result<Self, ParseError> {
        top_via(self)?;
        let mut out = self.clone();
        let index = out
            .headers
            .iter()
            .position(|h| is_name(h, "via"))
            .ok_or(ParseError::InvalidTransaction)?;
        if let Some((_, rest)) = out.headers[index].value.split_once(',') {
            out.headers[index].value = rest.trim().to_owned();
        } else {
            out.headers.remove(index);
        }
        checked(out)
    }

    /// Consume our own first loose Route. Strict routes and ambiguous syntax fail closed.
    pub fn consume_loose_route(&self, proxy_uri: &str) -> Result<Self, ParseError> {
        if !matches!(self.start, StartLine::Request { .. }) {
            return Err(ParseError::InvalidRoute);
        }
        let mut out = self.clone();
        let index = out
            .headers
            .iter()
            .position(|h| is_name(h, "route"))
            .ok_or(ParseError::InvalidRoute)?;
        let value = &out.headers[index].value;
        let (first, rest) = value
            .split_once(',')
            .map_or((value.as_str(), None), |(f, r)| (f, Some(r)));
        if route_uri(first)? != proxy_uri {
            return Err(ParseError::InvalidRoute);
        }
        if let Some(rest) = rest {
            if rest.trim().is_empty() {
                return Err(ParseError::InvalidRoute);
            }
            for route in rest.split(',') {
                route_uri(route)?;
            }
            out.headers[index].value = rest.trim().to_owned();
        } else {
            out.headers.remove(index);
        }
        checked(out)
    }

    /// Derive a downstream CANCEL from a forwarded INVITE.
    pub fn derive_cancel(&self) -> Result<Self, ParseError> {
        self.derived_invite_request("CANCEL", None)
    }

    /// Derive a transaction-layer ACK for a matching non-2xx final response.
    pub fn derive_non2xx_ack(&self, response: &Self) -> Result<Self, ParseError> {
        let StartLine::Response {
            status: 300..=699, ..
        } = response.start
        else {
            return Err(ParseError::InvalidResponse);
        };
        let request_fields = self.transaction_fields()?;
        let response_fields = response.transaction_fields()?;
        if request_fields.via != response_fields.via
            || request_fields.cseq_number != response_fields.cseq_number
            || response_fields.cseq_method != "INVITE"
            || request_fields.call_id != response_fields.call_id
            || request_fields.from_tag != response_fields.from_tag
            || response_fields.to_tag.is_none()
        {
            return Err(ParseError::InvalidResponse);
        }
        self.derived_invite_request("ACK", Some(one(response, "to")?))
    }

    fn derived_invite_request(&self, method: &str, to: Option<&str>) -> Result<Self, ParseError> {
        let fields = self.transaction_fields()?;
        let StartLine::Request {
            method: original,
            uri,
        } = &self.start
        else {
            return Err(ParseError::InvalidTransaction);
        };
        if original != "INVITE" {
            return Err(ParseError::InvalidTransaction);
        }
        let mut headers = Vec::new();
        let mut via_added = false;
        for header in &self.headers {
            if is_name(header, "via") {
                if !via_added {
                    headers.push(Header {
                        name: header.name.clone(),
                        value: header
                            .value
                            .split(',')
                            .next()
                            .unwrap_or("")
                            .trim()
                            .to_owned(),
                    });
                    via_added = true;
                }
            } else if is_name(header, "from")
                || is_name(header, "to")
                || is_name(header, "call-id")
                || is_name(header, "route")
                || is_name(header, "max-forwards")
            {
                let mut header = header.clone();
                if is_name(&header, "to")
                    && let Some(to) = to
                {
                    header.value = to.to_owned();
                }
                headers.push(header);
            } else if is_name(header, "cseq") {
                headers.push(Header {
                    name: header.name.clone(),
                    value: format!("{} {method}", fields.cseq_number),
                });
            }
        }
        headers.push(Header {
            name: "Content-Length".into(),
            value: "0".into(),
        });
        checked(Self {
            start: StartLine::Request {
                method: method.into(),
                uri: uri.clone(),
            },
            headers,
            body: Vec::new(),
        })
    }
}
