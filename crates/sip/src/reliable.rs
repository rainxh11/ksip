//! Bounded RFC 3262 header views. Dialog, transaction and sequence matching
//! remain native engine responsibilities; parsing never authorizes a request.
use super::{Message, ParseError, ParseLimits, token};

const MAX_NUMBER_BYTES: usize = 10;
const MAX_METHOD_BYTES: usize = 64;
const MAX_SEQUENCE_HEADER_BYTES: usize = 128;
const MAX_OPTION_TAGS: usize = 128;
const MAX_OPTION_BYTES: usize = 64;

/// The acknowledged reliable response and its original CSeq. Method spelling
/// is retained because RFC 3262 requires case-sensitive method matching.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rack<'a> {
    pub rseq: u32,
    pub cseq: u32,
    pub method: &'a str,
}

fn number(value: &str, minimum: u32, maximum: u32) -> Result<u32, ParseError> {
    if value.len() > MAX_NUMBER_BYTES {
        return Err(ParseError::LimitExceeded);
    }
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(ParseError::InvalidTransaction);
    }
    value
        .parse::<u32>()
        .ok()
        .filter(|value| (minimum..=maximum).contains(value))
        .ok_or(ParseError::InvalidTransaction)
}

fn one<'a>(message: &'a Message, name: &'static str) -> Result<Option<&'a str>, ParseError> {
    let mut values = message.header_values(name);
    let value = values.next();
    if values.next().is_some() {
        return Err(ParseError::InvalidTransaction);
    }
    if value.is_some_and(|value| value.len() > MAX_SEQUENCE_HEADER_BYTES) {
        return Err(ParseError::LimitExceeded);
    }
    Ok(value)
}

fn option_100rel(
    message: &Message,
    name: &'static str,
    allow_empty: bool,
) -> Result<bool, ParseError> {
    let mut found = false;
    let mut count = 0usize;
    let mut fields = 0usize;
    let mut bytes = 0usize;
    for value in message.header_values(name) {
        fields += 1;
        bytes = bytes
            .checked_add(value.len())
            .ok_or(ParseError::LimitExceeded)?;
        if fields > ParseLimits::default().max_headers
            || bytes > ParseLimits::default().max_header_bytes
        {
            return Err(ParseError::LimitExceeded);
        }
        if allow_empty && value.is_empty() {
            continue;
        }
        for option in value.split(',') {
            let option = option.trim_matches([' ', '\t']);
            count += 1;
            if count > MAX_OPTION_TAGS || option.len() > MAX_OPTION_BYTES {
                return Err(ParseError::LimitExceeded);
            }
            if !token(option) {
                return Err(ParseError::InvalidTransaction);
            }
            found |= option.eq_ignore_ascii_case("100rel");
        }
    }
    Ok(found)
}

impl Message {
    /// Parse all repeated/comma-separated Require values as option tags before
    /// returning whether 100rel is required. Empty or malformed lists fail.
    pub fn requires_100rel(&self) -> Result<bool, ParseError> {
        option_100rel(self, "require", false)
    }

    /// Parse Supported option tags, including compact `k`. An empty Supported
    /// field is valid and does not claim support for any extension.
    pub fn supports_100rel(&self) -> Result<bool, ParseError> {
        option_100rel(self, "supported", true)
    }

    /// Read one RSeq in the RFC 3262 range 1..=u32::MAX. The first-response
    /// upper bound and subsequent increments are enforced by transaction state.
    /// Decimal representations are limited to ten bytes, including leading zeros.
    pub fn rseq(&self) -> Result<Option<u32>, ParseError> {
        one(self, "rseq")?
            .map(|value| number(value, 1, u32::MAX))
            .transpose()
    }

    /// Read one RAck with exactly three fields. The response number follows
    /// RSeq bounds; its CSeq number is less than 2^31 as required by RFC 3261.
    pub fn rack(&self) -> Result<Option<Rack<'_>>, ParseError> {
        let Some(value) = one(self, "rack")? else {
            return Ok(None);
        };
        let mut parts = value.split_ascii_whitespace();
        let rseq = number(
            parts.next().ok_or(ParseError::InvalidTransaction)?,
            1,
            u32::MAX,
        )?;
        let cseq = number(
            parts.next().ok_or(ParseError::InvalidTransaction)?,
            0,
            i32::MAX as u32,
        )?;
        let method = parts.next().ok_or(ParseError::InvalidTransaction)?;
        if parts.next().is_some() || !token(method) {
            return Err(ParseError::InvalidTransaction);
        }
        if method.len() > MAX_METHOD_BYTES {
            return Err(ParseError::LimitExceeded);
        }
        Ok(Some(Rack { rseq, cseq, method }))
    }
}
