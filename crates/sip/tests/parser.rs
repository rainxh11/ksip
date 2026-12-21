use ksip_sip::{Message, ParseError, ParseLimits, StartLine};

const OPTIONS: &[u8] = b"OPTIONS sip:health@example.test SIP/2.0\r\nv: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK-1\r\nf: <sip:a@example.test>;tag=a\r\nt: <sip:b@example.test>\r\ni: abc@example.test\r\nCSeq: 1 OPTIONS\r\nMax-Forwards: 70\r\nX-Test: one\r\nX-Test: two\r\nl: 0\r\n\r\n";
fn parse(s: &[u8]) -> Result<Message, ParseError> {
    Message::parse_datagram(s, &ParseLimits::default())
}

#[test]
fn corpus_round_trip_and_compact_headers() {
    let binary = b"MESSAGE sip:b@example.test SIP/2.0\r\nContent-Length: 4\r\n\r\n\x00\xff\r\n";
    let response = b"SIP/2.0 200 OK\r\nVia: SIP/2.0/UDP host\r\nContent-Length: 0\r\n\r\n";
    for fixture in [OPTIONS, binary.as_slice(), response.as_slice()] {
        let message = parse(fixture).unwrap();
        assert_eq!(parse(&message.serialize()).unwrap(), message);
    }
    let msg = parse(OPTIONS).unwrap();
    assert!(matches!(msg.start_line(), StartLine::Request { method, .. } if method == "OPTIONS"));
    assert_eq!(msg.header_values("Via").count(), 1);
    assert_eq!(
        msg.header_values("X-Test").collect::<Vec<_>>(),
        ["one", "two"]
    );
    assert_eq!(msg.max_forwards(), Ok(Some(70)));
    assert_eq!(parse(binary).unwrap().body(), b"\x00\xff\r\n");
}

#[test]
fn rejects_malformed_and_ambiguous_datagrams() {
    for fixture in [
        b"OPTIONS sip:x SIP/2.0\n\n".as_slice(),
        b"OPTIONS sip:x SIP/2.0\r\nBad Header: x\r\n\r\n",
        b"OPTIONS sip:x SIP/2.0\r\nX: a\r\n injected: x\r\n\r\n",
        b"OPTIONS sip:x SIP/2.0\r\nX: a\nInjected: x\r\n\r\n",
        b"OPTIONS sip:x SIP/2.0\r\nContent-Length: 0\r\nl: 0\r\n\r\n",
        b"OPTIONS sip:x SIP/2.0\r\nContent-Length: 2\r\n\r\na",
        b"OPTIONS sip:x SIP/2.0\r\n\r\na",
        b"OPTIONS sip:x SIP/3.0\r\n\r\n",
        b"OPTIONS sip: SIP/2.0\r\n\r\n",
    ] {
        assert!(parse(fixture).is_err(), "accepted {:?}", fixture);
    }
    let msg = parse(b"OPTIONS sip:x SIP/2.0\r\nMax-Forwards: 256\r\n\r\n").unwrap();
    assert_eq!(msg.max_forwards(), Err(ParseError::InvalidMaxForwards));
    let limits = ParseLimits {
        max_message_bytes: 5,
        ..ParseLimits::default()
    };
    assert_eq!(
        Message::parse_datagram(OPTIONS, &limits),
        Err(ParseError::LimitExceeded)
    );
}

#[test]
fn local_response_copies_only_validated_fields() {
    let m = parse(OPTIONS).unwrap();
    let bytes = m.local_response(200, "OK").unwrap();
    let response = parse(&bytes).unwrap();
    assert_eq!(response.header_values("via").count(), 1);
    assert_eq!(
        response.header_values("call-id").next(),
        Some("abc@example.test")
    );
    assert!(m.local_response(200, "OK\r\nInjected: yes").is_err());
    let missing = parse(b"OPTIONS sip:x SIP/2.0\r\n\r\n").unwrap();
    assert!(missing.local_response(200, "OK").is_err());
    let bad_cseq = String::from_utf8(OPTIONS.to_vec())
        .unwrap()
        .replace("1 OPTIONS", "1 INVITE");
    assert!(
        parse(bad_cseq.as_bytes())
            .unwrap()
            .local_response(200, "OK")
            .is_err()
    );
}

#[test]
fn deterministic_mutation_fuzz_smoke() {
    let mut seed = 0x9e37_79b9_u32;
    for i in 0..20_000 {
        let mut input = OPTIONS.to_vec();
        for _ in 0..(i % 8 + 1) {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            let pos = (seed as usize) % input.len();
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            input[pos] = seed as u8;
        }
        if let Ok(m) = parse(&input) {
            assert_eq!(parse(&m.serialize()).unwrap(), m);
        }
    }
}

#[test]
fn wildcard_host_compact_lengths_and_response_tags() {
    for data in [
        b"INVITE * SIP/2.0\r\n\r\n".as_slice(),
        b"OPTIONS sip:@ SIP/2.0\r\n\r\n",
        b"OPTIONS sip:host:bogus SIP/2.0\r\n\r\n",
        b"OPTIONS sip:x SIP/2.0\r\nContent-Length: 0\r\nL: 0\r\n\r\n",
    ] {
        assert!(parse(data).is_err());
    }
    let m = parse(OPTIONS).unwrap();
    let first = m
        .local_response_with_allow(405, "Method Not Allowed")
        .unwrap();
    assert_eq!(
        first,
        m.local_response_with_allow(405, "Method Not Allowed")
            .unwrap()
    );
    let r = parse(&first).unwrap();
    assert!(r.header_values("to").next().unwrap().contains(";tag=ksip-"));
    assert_eq!(r.header_values("allow").next(), Some("OPTIONS"));
    let tagged = String::from_utf8(OPTIONS.to_vec())
        .unwrap()
        .replace("<sip:b@example.test>", "<sip:b@example.test>;tag=existing");
    let response = parse(tagged.as_bytes())
        .unwrap()
        .local_response(200, "OK")
        .unwrap();
    let parsed = parse(&response).unwrap();
    assert_eq!(
        parsed.header_values("to").next(),
        Some("<sip:b@example.test>;tag=existing")
    );
    assert_eq!(m.headers().next().unwrap().0, "v");
}

#[test]
fn local_response_rejects_invalid_via_and_addresses() {
    let original = String::from_utf8(OPTIONS.to_vec()).unwrap();
    let via = "SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK-1";
    for bad in [
        "SIP/2.0/",
        "SIP/2.0/UDP",
        "SIP/2.0/UDP :5060",
        "SIP/2.0/UDP host:bad",
        "SIP/2.0/UDP host:65536",
        "SIP/2.0/UDP host, SIP/2.0/",
    ] {
        let data = original.replace(via, bad);
        assert!(
            parse(data.as_bytes())
                .unwrap()
                .local_response(200, "OK")
                .is_err(),
            "accepted Via {bad}"
        );
    }
    for bad in [
        "",
        "nonsense",
        "<sip:>",
        "<sip:@host>",
        "<sip:a@host",
        "<sip:a@host>;tag",
        "<sip:a@host>;tag=",
        "<sip:a@host>;tag=a;TAG=b",
    ] {
        for original_value in ["<sip:a@example.test>;tag=a", "<sip:b@example.test>"] {
            let data = original.replace(original_value, bad);
            assert!(
                parse(data.as_bytes())
                    .unwrap()
                    .local_response(200, "OK")
                    .is_err(),
                "accepted address {bad}"
            );
        }
    }
    let good = original.replace(
        via,
        "SIP/2.0/UDP [::1]:5060;branch=z9hG4bK-1, SIP/2.0/TCP example.test:5070",
    );
    assert!(
        parse(good.as_bytes())
            .unwrap()
            .local_response(200, "OK")
            .is_ok()
    );
}
