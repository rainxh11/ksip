//! Reconstruct only an allowlist. Never forward an arbitrary header value,
//! request URI, display name, reason phrase, Contact, or body.
use ksip_sip::{Message, StartLine};
use ring::hmac;

pub struct Sanitized<'a> {
    pub bytes: Vec<u8>,
    pub method: &'a str,
    pub call_id: &'a str,
    pub status: Option<u16>,
}
pub fn sample(key: &hmac::Key, call: &str, rate: u16) -> bool {
    if rate >= 10000 {
        return true;
    }
    let digest = hmac::sign(key, call.as_bytes());
    let bucket = u32::from_be_bytes(digest.as_ref()[..4].try_into().unwrap());
    u64::from(bucket) * 10000 < u64::from(rate) << 32
}

pub fn sanitize<'a>(msg: &'a Message, key: &hmac::Key) -> Option<Sanitized<'a>> {
    let fields = msg.transaction_fields().ok()?;
    let method = fields.cseq_method;
    if !matches!(
        method,
        "ACK"
            | "BYE"
            | "CANCEL"
            | "INFO"
            | "INVITE"
            | "MESSAGE"
            | "NOTIFY"
            | "OPTIONS"
            | "PRACK"
            | "PUBLISH"
            | "REFER"
            | "REGISTER"
            | "SUBSCRIBE"
            | "UPDATE"
    ) {
        return None;
    }
    let call_id = fields.call_id;
    if !valid_call_id(call_id) {
        return None;
    }
    let status = match msg.start_line() {
        StartLine::Request { .. } => None,
        StartLine::Response { status, .. } => Some(*status),
    };
    let line = match status {
        Some(code) => format!("SIP/2.0 {code} Redacted"),
        None => format!("{method} sip:hidden@redacted.invalid SIP/2.0"),
    };
    let pseudonym = |v: &str| {
        let tag = hmac::sign(key, v.as_bytes());
        format!(
            "{:016x}",
            u64::from_be_bytes(tag.as_ref()[..8].try_into().unwrap())
        )
    };
    let tag = |v: Option<&str>| {
        v.map(|s| format!(";tag={}", pseudonym(s)))
            .unwrap_or_default()
    };
    let transport = fields.via.transport.to_ascii_uppercase();
    if !matches!(&*transport, "UDP" | "TCP" | "TLS" | "WS" | "WSS") {
        return None;
    }
    let branch = pseudonym(fields.via.branch);
    let from = tag(fields.from_tag);
    let to = tag(fields.to_tag);
    let cseq = fields.cseq_number;
    let bytes=format!("{line}\r\nVia: SIP/2.0/{transport} redacted.invalid;branch=z9hG4bK{branch}\r\nFrom: <sip:src@redacted.invalid>{from}\r\nTo: <sip:dst@redacted.invalid>{to}\r\nCall-ID: {call_id}\r\nCSeq: {cseq} {method}\r\nContent-Length: 0\r\n\r\n").into_bytes();
    Some(Sanitized {
        bytes,
        method,
        call_id,
        status,
    })
}

pub(crate) fn valid_call_id(value: &str) -> bool {
    (1..=255).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"@._+-:~[]".contains(&b))
}
