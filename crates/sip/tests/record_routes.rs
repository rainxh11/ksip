use ksip_sip::{Message, ParseError, ParseLimits, ViaTransport};

const INVITE: &str = "INVITE sip:100@sip.lab.invalid SIP/2.0\r\nv: SIP/2.0/UDP caller.invalid:5060;branch=z9hG4bK-in\r\nFrom: <sip:a@caller.invalid>;tag=caller\r\nTo: <sip:100@sip.lab.invalid>\r\nCall-ID: routes@caller.invalid\r\nCSeq: 3 INVITE\r\nMax-Forwards: 70\r\nX-Unknown: first\r\nX-Unknown: second\r\nContent-Length: 4\r\n\r\ntest";

fn parse(wire: &str) -> Message {
    Message::parse_datagram(wire.as_bytes(), &ParseLimits::default()).unwrap()
}

fn forwarded() -> Message {
    parse(INVITE)
        .forward_request_on(
            "proxy.invalid:5060",
            "z9hG4bK-out",
            None,
            Some("sip:proxy.invalid:5060;transport=udp;lr"),
            ViaTransport::Udp,
        )
        .unwrap()
}

#[test]
fn two_record_routes_preserve_the_forwarded_request_for_each_transport() {
    for (transport, egress, ingress) in [
        (
            ViaTransport::Udp,
            "sip:proxy.invalid:5060;transport=udp;lr",
            "sip:[2001:db8::1]:5060;transport=udp;lr",
        ),
        (
            ViaTransport::Tcp,
            "sip:[2001:db8::2]:5060;transport=tcp;lr",
            "sip:proxy.invalid:5060;transport=tcp;lr",
        ),
        (
            ViaTransport::Tls,
            "sips:proxy.invalid:5061;transport=tls;lr",
            "sips:[2001:db8::1]:5061;transport=tls;lr",
        ),
        (
            ViaTransport::Ws,
            "sip:proxy.invalid:5080;transport=ws;lr",
            "sip:[2001:db8::1]:5080;transport=ws;lr",
        ),
        (
            ViaTransport::Wss,
            "sips:[2001:db8::2]:5443;transport=wss;lr",
            "sips:proxy.invalid:5443;transport=wss;lr",
        ),
    ] {
        let sent = parse(INVITE)
            .forward_request_on(
                "proxy.invalid:5060",
                "z9hG4bK-out",
                Some("sip:100@asterisk.invalid"),
                Some(egress),
                transport,
            )
            .unwrap();
        let original_wire = sent.serialize();
        let double = sent.prepend_record_route(ingress).unwrap();
        assert_eq!(
            double.header_values("record-route").collect::<Vec<_>>(),
            vec![format!("<{ingress}>"), format!("<{egress}>")]
        );
        assert_eq!(double.start_line(), sent.start_line());
        assert_eq!(double.transaction_fields(), sent.transaction_fields());
        assert_eq!(double.max_forwards(), Ok(Some(69)));
        assert_eq!(double.body(), b"test");
        assert_eq!(
            double.headers().skip(1).collect::<Vec<_>>(),
            sent.headers().collect::<Vec<_>>()
        );
        let expected = format!("Record-Route: <{ingress}>\r\n");
        let start_end = original_wire.windows(2).position(|w| w == b"\r\n").unwrap() + 2;
        let mut expected_wire = original_wire[..start_end].to_vec();
        expected_wire.extend_from_slice(expected.as_bytes());
        expected_wire.extend_from_slice(&original_wire[start_end..]);
        assert_eq!(double.serialize(), expected_wire);
        assert_eq!(parse(&String::from_utf8(expected_wire).unwrap()), double);
        assert_eq!(sent.serialize(), original_wire);
    }
}

#[test]
fn prepend_keeps_existing_repeated_and_combined_record_routes_in_order() {
    let incoming = parse(&INVITE.replace(
        "X-Unknown: first\r\n",
        "Record-Route: <sip:first.invalid;lr>, <sips:[2001:db8::2];lr>\r\nrecord-route: <sip:last.invalid;lr>\r\nX-Unknown: first\r\n",
    ));
    let forwarded = incoming
        .forward_request(
            "proxy.invalid",
            "z9hG4bK-out",
            None,
            Some("sip:egress.invalid;lr"),
        )
        .unwrap();
    let prepended = forwarded
        .prepend_record_route("sips:ingress.invalid;lr")
        .unwrap();
    assert_eq!(
        prepended.header_values("record-route").collect::<Vec<_>>(),
        vec![
            "<sips:ingress.invalid;lr>",
            "<sip:egress.invalid;lr>",
            "<sip:first.invalid;lr>, <sips:[2001:db8::2];lr>",
            "<sip:last.invalid;lr>",
        ]
    );
    assert_eq!(
        prepended.headers().skip(1).collect::<Vec<_>>(),
        forwarded.headers().collect::<Vec<_>>()
    );
}

#[test]
fn loose_route_consumption_handles_repeated_and_combined_double_routes() {
    for routes in [
        "Route: <sip:proxy.invalid;transport=udp;lr>\r\nRoute: <sips:[2001:db8::1]:5061;transport=tls;lr>\r\nRoute: <sip:next.invalid;lr>\r\n",
        "Route: <sip:proxy.invalid;transport=udp;lr>, <sips:[2001:db8::1]:5061;transport=tls;lr>, <sip:next.invalid;lr>\r\n",
    ] {
        let original = parse(&INVITE.replace("X-Unknown: first\r\n", routes));
        let once = original
            .consume_loose_route("sip:proxy.invalid;transport=udp;lr")
            .unwrap();
        let twice = once
            .consume_loose_route("sips:[2001:db8::1]:5061;transport=tls;lr")
            .unwrap();
        assert_eq!(
            twice.header_values("route").collect::<Vec<_>>(),
            vec!["<sip:next.invalid;lr>"]
        );
        assert_eq!(twice.transaction_fields(), original.transaction_fields());
        assert_eq!(twice.max_forwards(), original.max_forwards());
        assert_eq!(twice.body(), original.body());
        assert_eq!(parse(&String::from_utf8(twice.serialize()).unwrap()), twice);
        assert!(
            twice
                .consume_loose_route("sip:proxy.invalid;transport=udp;lr")
                .is_err()
        );
    }
}

#[test]
fn prepend_rejects_malformed_or_strict_routes_without_mutating_input() {
    let sent = forwarded();
    let wire = sent.serialize();
    for uri in [
        "sip:proxy.invalid",
        "sip:proxy.invalid;lr=value",
        "sip:proxy.invalid;lr\r\nX-Injected: yes",
        "sip:proxy.invalid;lr, <sip:other.invalid;lr>",
        "<sip:proxy.invalid;lr>",
        "sip:proxy.invalid;lr>",
        "sip:proxy.invalid;lr\t",
        "sip:proxy.invalid;lr;bad=%0d%0a",
        "sip:[2001:db8::bad::1];lr",
        "sip:proxy.invalid:65536;lr",
        "https:proxy.invalid;lr",
        "*",
        "",
    ] {
        assert_eq!(
            sent.prepend_record_route(uri),
            Err(ParseError::InvalidRoute),
            "{uri:?}"
        );
        assert!(
            parse(INVITE)
                .forward_request("proxy.invalid", "z9hG4bK-out", None, Some(uri))
                .is_err()
        );
    }
    assert_eq!(sent.serialize(), wire);
}

#[test]
fn prepend_requires_a_valid_request_transaction() {
    let response = parse(
        "SIP/2.0 200 OK\r\nVia: SIP/2.0/UDP proxy.invalid;branch=z9hG4bK-out\r\nFrom: <sip:a@caller.invalid>;tag=caller\r\nTo: <sip:100@sip.lab.invalid>;tag=callee\r\nCall-ID: routes@caller.invalid\r\nCSeq: 3 INVITE\r\nContent-Length: 0\r\n\r\n",
    );
    for message in [
        response,
        parse(&INVITE.replace("3 INVITE", "3 OPTIONS")),
        parse(&INVITE.replace("z9hG4bK-in", "legacy")),
    ] {
        assert_eq!(
            message.prepend_record_route("sip:proxy.invalid;lr"),
            Err(ParseError::InvalidTransaction)
        );
    }
}

#[test]
fn prepend_enforces_uri_and_header_limits() {
    let sent = forwarded();
    let oversized = format!(
        "sip:proxy.invalid;lr;x={}",
        "a".repeat(ParseLimits::default().max_uri_bytes)
    );
    assert_eq!(
        sent.prepend_record_route(&oversized),
        Err(ParseError::LimitExceeded)
    );

    let wire = String::from_utf8(sent.serialize()).unwrap();
    let header_count = sent.headers().count();
    let full = parse(&wire.replace(
        "X-Unknown: first\r\n",
        &format!(
            "{}X-Unknown: first\r\n",
            "X-Fill: x\r\n".repeat(ParseLimits::default().max_headers - header_count)
        ),
    ));
    assert_eq!(full.headers().count(), ParseLimits::default().max_headers);
    assert_eq!(
        full.prepend_record_route("sip:proxy.invalid;lr"),
        Err(ParseError::LimitExceeded)
    );

    let header_bytes = sent
        .serialize()
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap()
        + 4;
    let full = parse(&wire.replace(
        "X-Unknown: first\r\n",
        &format!(
            "X-Unknown: first{}\r\n",
            "x".repeat(ParseLimits::default().max_header_bytes - header_bytes)
        ),
    ));
    assert_eq!(
        full.prepend_record_route("sip:proxy.invalid;lr"),
        Err(ParseError::LimitExceeded)
    );
}
