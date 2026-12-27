//! Deterministic mutation smoke tests. This parser has no shared framing code.
use ksip_observe::{
    hep::{Record, Transport},
    privacy::sanitize,
};
use ksip_sip::{Message, ParseLimits};
use ring::hmac;
use std::time::{Duration, UNIX_EPOCH};

fn payload(data: &[u8]) -> Option<&[u8]> {
    if data.len() < 6
        || data.get(..4)? != b"HEP3"
        || usize::from(u16::from_be_bytes([data[4], data[5]])) != data.len()
    {
        return None;
    }
    let mut cursor = &data[6..];
    let mut seen = 0u32;
    let mut result = None;
    while !cursor.is_empty() {
        let [0, 0, 0, kind, a, b, ..] = *cursor else {
            return None;
        };
        let bit = 1u32.checked_shl(kind.into())?;
        if seen & bit != 0 {
            return None;
        }
        seen |= bit;
        let n = usize::from(u16::from_be_bytes([a, b]));
        let value = cursor.get(6..n)?;
        if value.is_empty() {
            return None;
        }
        if kind == 15 {
            result = Some(value)
        }
        cursor = cursor.get(n..)?;
    }
    result
}
#[test]
fn generated_lengths_and_mutations() {
    let mut seed = 0x58ab96533177u64;
    let mut next = || {
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
        seed
    };
    let mut data = [0u8; 4096];
    for _ in 0..4096 {
        let len = 1 + next() as usize % data.len();
        data[len - 1] = next() as u8;
        let r = Record {
            src: "[::1]:5060".parse().unwrap(),
            dst: "[2001:db8::1]:6000".parse().unwrap(),
            transport: Transport::Tls,
            capture_id: 25,
            at: UNIX_EPOCH + Duration::from_micros(next() % 4_000_000_000_000_000),
            sip: &data[..len],
        };
        let mut encoded = r.encode(65535, None, None).unwrap();
        assert_eq!(payload(&encoded), Some(r.sip));
        assert!(r.encode(encoded.len() - 1, None, None).is_err());
        let cut = next() as usize % encoded.len();
        assert!(payload(&encoded[..cut]).is_none());
        encoded[10..12].copy_from_slice(&[0, 5]);
        assert!(payload(&encoded).is_none());
        encoded[cut] ^= next() as u8;
        let _ = payload(&encoded);
    }
}
#[test]
fn malformed_metadata_never_produces_a_frame() {
    for src in ["0.0.0.0:5060", "192.0.2.1:0", "[::]:5060", "239.1.2.3:5060"] {
        let r = Record {
            src: src.parse().unwrap(),
            dst: "192.0.2.2:5060".parse().unwrap(),
            transport: Transport::Udp,
            capture_id: 42,
            at: UNIX_EPOCH,
            sip: b"data",
        };
        assert!(r.encode(65535, None, None).is_err());
    }
}
#[test]
fn sdp_and_folded_header_mutations() {
    let key = hmac::Key::new(hmac::HMAC_SHA256, b"test");
    let body = "v=0\r\na=ice-pwd:MARKER\r\na=crypto:1 inline:MARKER\r\n";
    let text = format!(
        "INVITE sip:dst@lab.invalid;pn-prid=MARKER SIP/2.0\r\nv: SIP/2.0/UDP localhost;branch=z9hG4bKabc\r\nf: <sip:a@lab.invalid>;tag=one\r\nt: <sip:b@lab.invalid>\r\ni: sample@lab\r\nCSeq: 1 INVITE\r\nContact: <sip:dst@lab.invalid;pn-param=MARKER>\r\nAuthentication-Info: MARKER\r\nc: application/sdp\r\nl: {}\r\n\r\n{body}",
        body.len()
    );
    let raw = text.as_bytes();
    let limits = ParseLimits::default();
    let msg = Message::parse_datagram(raw, &limits).unwrap();
    let safe = sanitize(&msg, &key).unwrap();
    assert_eq!(msg.body(), body.as_bytes());
    assert!(!safe.bytes.windows(6).any(|s| s == b"MARKER"));
    assert!(
        Message::parse_datagram(&safe.bytes, &limits)
            .unwrap()
            .body()
            .is_empty()
    );
    for i in 0..raw.len() {
        for byte in [0, b'\r', b'\n', 0xff] {
            let mut changed = raw.to_vec();
            changed[i] = byte;
            if let Ok(m) = Message::parse_datagram(&changed, &limits)
                && let Some(s) = sanitize(&m, &key)
            {
                assert!(!s.bytes.windows(6).any(|s| s == b"MARKER"));
            }
        }
    }
}
