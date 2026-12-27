use ksip_observe::{
    hep::{Error, Record, Transport},
    privacy::*,
};
use ksip_sip::{Message, ParseLimits};
use ring::hmac;
use std::time::{Duration, UNIX_EPOCH};

fn fixture() -> Record<'static> {
    Record {
        src: "192.0.2.10:5060".parse().unwrap(),
        dst: "198.51.100.20:5061".parse().unwrap(),
        transport: Transport::Udp,
        at: UNIX_EPOCH + Duration::new(1700000000, 123456000),
        capture_id: 1001,
        sip: b"A\r\n\0\xff",
    }
}
#[test]
fn golden_udp() {
    let bytes = fixture().encode(65535, None, None).unwrap();
    let hex = bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    assert_eq!(
        hex,
        concat!(
            "484550330068",
            "00000001000702",
            "00000002000711",
            "00000003000ac000020a",
            "00000004000ac6336414",
            "00000007000813c4",
            "00000008000813c5",
            "00000009000a6553f100",
            "0000000a000a0001e240",
            "0000000b000701",
            "0000000c000a000003e9",
            "0000000f000b410d0a00ff"
        )
    );
}
#[test]
fn families_and_extensions() {
    let mut r = fixture();
    r.src = "[::ffff:192.0.2.10]:5060".parse().unwrap();
    assert_eq!(
        r.encode(4096, None, None),
        fixture().encode(4096, None, None)
    );
    r.dst = "[2001:db8::2]:5061".parse().unwrap();
    assert_eq!(r.encode(4096, None, None), Err(Error::Endpoint));
    r.src = "[2001:db8::1]:5060".parse().unwrap();
    r.transport = Transport::Wss;
    let b = r.encode(4096, Some(b"test"), Some(b"link")).unwrap();
    assert_eq!((b[12], b[19], b[23], b[45]), (10, 6, 5, 6));
    assert!(b.windows(10).any(|x| x == b"\0\0\0\x11\0\x0alink"));
    assert!(b.windows(10).any(|x| x == b"\0\0\0\x0e\0\x0atest"));
    assert_eq!(r.encode(4096, Some(b""), None), Err(Error::Metadata));
}
#[test]
fn exact_limit_and_time() {
    let mut r = fixture();
    r.at = UNIX_EPOCH - Duration::from_nanos(1);
    assert_eq!(r.encode(4096, None, None), Err(Error::Timestamp));
    r.at = UNIX_EPOCH + Duration::new(u32::MAX.into(), 999999999);
    let overhead = r.encode(4096, None, None).unwrap().len() - r.sip.len();
    let body = vec![0; 65536 - overhead];
    r.sip = &body;
    assert_eq!(r.encode(65536, None, None), Err(Error::Size));
    r.sip = &body[1..];
    assert_eq!(r.encode(65535, None, None).unwrap().len(), 65535);
    assert_eq!(r.encode(65534, None, None), Err(Error::Size));
    r.at += Duration::from_nanos(1);
    assert_eq!(r.encode(65535, None, None), Err(Error::Timestamp));
}
#[test]
fn allowlist_and_sampling() {
    let raw=b"MESSAGE sip:b@lab.invalid;pn-prid=SECRET SIP/2.0\r\nv: SIP/2.0/UDP localhost;branch=z9hG4bKSECRET\r\nf: <sip:a@lab.invalid>;tag=SECRET\r\nt: <sip:b@lab.invalid>\r\ni: test@lab\r\nCSeq: 1 MESSAGE\r\nm: <sip:b@lab.invalid;pn-param=SECRET>\r\nAuthorization: SECRET\r\naUthORIZATION: SECRET\r\nProxy-Authorization: SECRET\r\nX-Token: SECRET\r\nContent-Type: multipart/mixed\r\nl: 6\r\n\r\nSECRET";
    let key = hmac::Key::new(hmac::HMAC_SHA256, b"test");
    let parse = |x: &[u8]| Message::parse_datagram(x, &ParseLimits::default()).unwrap();
    let msg = parse(raw);
    let clean = sanitize(&msg, &key).unwrap();
    assert_eq!(clean.call_id, "test@lab");
    assert!(!clean.bytes.windows(6).any(|x| x == b"SECRET"));
    assert!(parse(&clean.bytes).body().is_empty());
    assert_eq!(msg.body(), b"SECRET");
    for field in ["i: duplicate", " folded: SECRET", "l: 0"] {
        let text = String::from_utf8_lossy(raw).replace("l: 6", &format!("l: 6\r\n{field}"));
        assert!(
            Message::parse_datagram(text.as_bytes(), &ParseLimits::default())
                .ok()
                .and_then(|m| sanitize(&m, &key).map(|s| s.bytes))
                .is_none()
        );
    }
    let n = (0..10000)
        .filter(|i| sample(&key, &i.to_string(), 1000))
        .count();
    assert!((900..1100).contains(&n));
    assert!(!sample(&key, "test", 0));
}
