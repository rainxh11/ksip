use ksip_sip::{Message, ParseLimits, SipUri, UriParameter, valid_uri};

#[test]
fn parses_borrowed_ipv6_user_port_parameters_and_query() {
    let wire = "sips:al%69ce@[2001:db8::1]:5061;transport=tcp;lr?subject=hello%2Dworld";
    let uri = SipUri::parse(wire).unwrap();
    assert_eq!(uri.raw, wire);
    assert_eq!(uri.scheme, "sips");
    assert_eq!(uri.user, Some("al%69ce"));
    assert_eq!(uri.host, "2001:db8::1");
    assert!(uri.ipv6);
    assert_eq!(uri.port, Some(5061));
    assert_eq!(uri.query, Some("subject=hello%2Dworld"));
    assert_eq!(
        uri.parameters().collect::<Vec<_>>(),
        [
            UriParameter {
                name: "transport",
                value: Some("tcp")
            },
            UriParameter {
                name: "lr",
                value: None
            },
        ]
    );
    let plain = SipUri::parse("sip:ALICE@example.test;ob").unwrap();
    assert_eq!(
        (plain.user, plain.host, plain.ipv6, plain.port),
        (Some("ALICE"), "example.test", false, None)
    );
    assert_eq!(plain.parameters().next().unwrap().name, "ob");
    assert_eq!(
        SipUri::parse("sip:Alice%20Smith@example.test")
            .unwrap()
            .user,
        Some("Alice%20Smith")
    );
}

#[test]
fn rejects_malformed_escapes_delimiters_and_bounded_inputs() {
    for uri in [
        "sip:%@example.test",
        "sip:%2@example.test",
        "sip:%GG@example.test",
        "sip:alice%0D@example.test",
        "sip:alice%0a@example.test",
        "sip:alice%00@example.test",
        "sip:a@@example.test",
        "sip:user:password@example.test",
        "sip:a@host:65536",
        "sip:a@[::1",
        "sip:a@[::1]junk",
        "sip:a@[fe80::1%25eth0]",
        "sip:a@host;",
        "sip:a@host;=bad",
        "sip:a@host;transport=",
        "sip:a@host;lr;;ob",
        "sip:a@host;bad=<x>",
        "sip:a@host?subject",
        "sip:a@host?subject=bad%0Dvalue",
        "sip:a@host?subject=x&",
        "sip:a@host\r\nInjected:x",
        "sip:é@example.test",
    ] {
        assert!(SipUri::parse(uri).is_err(), "accepted {uri:?}");
        assert!(!valid_uri(uri, "INVITE"));
    }
    let too_many = format!("sip:a@host{}", ";lr".repeat(33));
    assert!(SipUri::parse(&too_many).is_err());
    let too_many_headers = format!("sip:a@host?{}", vec!["x=y"; 33].join("&"));
    assert!(SipUri::parse(&too_many_headers).is_err());
    assert!(SipUri::parse(&format!("sip:{}@host", "a".repeat(2048))).is_err());
    assert!(valid_uri("*", "OPTIONS"));
    assert!(!valid_uri("*", "INVITE"));
}

#[test]
fn invalid_uri_is_rejected_at_ingress() {
    for uri in [
        "sip:alice%0D@example.test",
        "sip:alice%@example.test",
        "sip:a@host;bad=<x>",
    ] {
        let wire = format!("OPTIONS {uri} SIP/2.0\r\nContent-Length: 0\r\n\r\n");
        assert!(Message::parse_datagram(wire.as_bytes(), &ParseLimits::default()).is_err());
    }
}

#[test]
fn request_parse_and_serialization_keep_wire_uri_header_and_body_bytes() {
    let wire = b"MESSAGE sip:al%69ce@[2001:db8::1]:5060;transport=udp SIP/2.0\r\nVia: SIP/2.0/UDP caller.invalid;branch=z9hG4bK-test\r\nFrom: \"Alice Smith\" <sip:alice@caller.invalid>;tag=a\r\nTo: <sip:bob@example.test>\r\nCall-ID: a@caller.invalid\r\nCSeq: 1 MESSAGE\r\nX-Order: one\r\nX-Order: two\r\nContent-Length: 4\r\n\r\n\x00\xff\r\n";
    let m = Message::parse_datagram(wire, &ParseLimits::default()).unwrap();
    assert_eq!(m.serialize(), wire);
    assert!(m.local_response(200, "OK").is_ok());
    for display in [
        "Alice \"broken",
        "\"unterminated",
        "\"mixed\" trailing",
        "Alice, Bob",
        "\"dangling\\\"",
    ] {
        let original = std::str::from_utf8(&wire[..wire.len() - 4])
            .unwrap()
            .replace("\"Alice Smith\"", display)
            .replace("Content-Length: 4", "Content-Length: 0");
        let parsed = Message::parse_datagram(original.as_bytes(), &ParseLimits::default()).unwrap();
        assert!(
            parsed.local_response(200, "OK").is_err(),
            "accepted display {display:?}"
        );
    }
}
