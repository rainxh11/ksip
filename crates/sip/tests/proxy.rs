use ksip_sip::{Message, ParseError, ParseLimits, StartLine, ViaTransport};

const INVITE: &str = "INVITE sip:100@sip.lab.invalid SIP/2.0\r\nv: SIP/2.0/UDP caller.invalid:5060;branch=z9hG4bK-in\r\nFrom: <sip:a@caller.invalid>;tag=caller\r\nTo: <sip:100@sip.lab.invalid>\r\nCall-ID: abc@caller.invalid\r\nCSeq: 3 INVITE\r\nMax-Forwards: 70\r\nX-Unknown: keep\r\nRoute: <sip:proxy.invalid;lr>, <sip:next.invalid;lr>\r\nContent-Length: 4\r\n\r\ntest";

fn parse(s: &str) -> Message {
    Message::parse_datagram(s.as_bytes(), &ParseLimits::default()).unwrap()
}

#[test]
fn via_fast_path_keeps_host_validation_and_checks_the_whole_field() {
    for address in ["proxy.example:5060", "[2001:db8::1]:5060", "10.0.0.1"] {
        let message = parse(&INVITE.replace("caller.invalid:5060", address));
        assert_eq!(message.transaction_fields().unwrap().via.sent_by, address);
        assert_eq!(message.via_chain().unwrap().len(), 1);
    }
    for address in [
        "bad..name",
        "bad.invalid:65536",
        "[::1",
        "a@b",
        "a?b=c",
        "x y",
        "-bad",
    ] {
        let message = parse(&INVITE.replace("caller.invalid:5060", address));
        assert!(message.transaction_fields().is_err(), "{address}");
        assert!(message.via_chain().is_err(), "{address}");
    }
    let multiple = parse(&INVITE.replace(
        "z9hG4bK-in",
        "z9hG4bK-in, SIP/2.0/UDP bad..host;branch=z9hG4bK-2",
    ));
    assert!(multiple.transaction_fields().is_err());
    assert!(multiple.via_chain().is_err());
}

#[test]
fn forwarded_via_uses_authorized_egress_transport() {
    for (transport, expected) in [
        (ViaTransport::Udp, "UDP"),
        (ViaTransport::Tcp, "TCP"),
        (ViaTransport::Tls, "TLS"),
        (ViaTransport::Ws, "WS"),
        (ViaTransport::Wss, "WSS"),
    ] {
        let forwarded = parse(INVITE)
            .forward_request_on("proxy.invalid:5060", "z9hG4bK-out", None, None, transport)
            .unwrap();
        assert_eq!(
            forwarded.transaction_fields().unwrap().via.transport,
            expected
        );
        assert_eq!(
            forwarded
                .remove_top_via()
                .unwrap()
                .transaction_fields()
                .unwrap()
                .via
                .transport,
            "UDP"
        );
    }
}

#[test]
fn transaction_fields_and_forward_preserve_original_content() {
    let incoming = parse(INVITE);
    let fields = incoming.transaction_fields().unwrap();
    assert_eq!(
        (fields.via.transport, fields.via.sent_by, fields.via.branch),
        ("UDP", "caller.invalid:5060", "z9hG4bK-in")
    );
    assert_eq!(
        (fields.cseq_number, fields.cseq_method, fields.call_id),
        (3, "INVITE", "abc@caller.invalid")
    );
    assert_eq!((fields.from_tag, fields.to_tag), (Some("caller"), None));
    let sent = incoming
        .forward_request(
            "proxy.invalid:5060",
            "z9hG4bK-out",
            Some("sip:100@asterisk.invalid"),
            Some("sip:proxy.invalid;lr"),
        )
        .unwrap();
    assert!(
        matches!(sent.start_line(), StartLine::Request { uri, .. } if uri == "sip:100@asterisk.invalid")
    );
    assert_eq!(sent.transaction_fields().unwrap().via.branch, "z9hG4bK-out");
    assert_eq!(sent.header_values("via").count(), 2);
    assert_eq!(sent.max_forwards(), Ok(Some(69)));
    assert_eq!(
        sent.header_values("record-route").next(),
        Some("<sip:proxy.invalid;lr>")
    );
    assert_eq!(sent.header_values("x-unknown").next(), Some("keep"));
    assert_eq!(sent.body(), b"test");
    assert_eq!(
        sent.remove_top_via().unwrap().header_values("via").next(),
        incoming.header_values("via").next()
    );
    assert_eq!(incoming.max_forwards(), Ok(Some(70)));
}

#[test]
fn combined_via_and_loose_route_removal_keep_order() {
    let msg = parse(&INVITE.replace(
        ";branch=z9hG4bK-in\r\n",
        ";branch=z9hG4bK-in, SIP/2.0/UDP next.invalid;branch=z9hG4bK-next\r\n",
    ));
    let stripped = msg.remove_top_via().unwrap();
    assert_eq!(
        stripped.transaction_fields().unwrap().via.branch,
        "z9hG4bK-next"
    );
    let routed = msg.consume_loose_route("sip:proxy.invalid;lr").unwrap();
    assert_eq!(
        routed.header_values("route").next(),
        Some("<sip:next.invalid;lr>")
    );
    assert_eq!(
        msg.consume_loose_route("sip:other.invalid;lr"),
        Err(ParseError::InvalidRoute)
    );
    let strict = parse(&INVITE.replace("<sip:proxy.invalid;lr>", "<sip:proxy.invalid>"));
    assert_eq!(
        strict.consume_loose_route("sip:proxy.invalid"),
        Err(ParseError::InvalidRoute)
    );
}

#[test]
fn cancel_and_non2xx_ack_match_forwarded_invite() {
    let sent = parse(INVITE)
        .forward_request(
            "proxy.invalid:5060",
            "z9hG4bK-out",
            Some("sip:100@asterisk.invalid"),
            None,
        )
        .unwrap();
    let cancel = sent.derive_cancel().unwrap();
    assert!(
        matches!(cancel.start_line(), StartLine::Request { method, uri } if method == "CANCEL" && uri == "sip:100@asterisk.invalid")
    );
    assert_eq!(
        cancel.transaction_fields().unwrap().via.branch,
        "z9hG4bK-out"
    );
    assert_eq!(cancel.transaction_fields().unwrap().cseq_number, 3);
    assert_eq!(cancel.header_values("via").count(), 1);
    assert!(cancel.body().is_empty());
    let response = parse(
        "SIP/2.0 486 Busy Here\r\nVia: SIP/2.0/UDP proxy.invalid:5060;branch=z9hG4bK-out\r\nFrom: <sip:a@caller.invalid>;tag=caller\r\nTo: <sip:100@sip.lab.invalid>;tag=callee\r\nCall-ID: abc@caller.invalid\r\nCSeq: 3 INVITE\r\nContent-Length: 0\r\n\r\n",
    );
    let ack = sent.derive_non2xx_ack(&response).unwrap();
    let fields = ack.transaction_fields().unwrap();
    assert_eq!(
        (
            fields.via.branch,
            fields.cseq_number,
            fields.cseq_method,
            fields.to_tag
        ),
        ("z9hG4bK-out", 3, "ACK", Some("callee"))
    );
    assert!(ack.body().is_empty());
    let wrong = parse(
        &String::from_utf8(response.serialize())
            .unwrap()
            .replace("z9hG4bK-out", "z9hG4bK-wrong"),
    );
    assert_eq!(
        sent.derive_non2xx_ack(&wrong),
        Err(ParseError::InvalidResponse)
    );
    let annotated = parse(&String::from_utf8(response.serialize()).unwrap().replace(
        "branch=z9hG4bK-out",
        "branch=z9hG4bK-out;received=127.0.0.1;rport=5060",
    ));
    assert!(sent.derive_non2xx_ack(&annotated).is_ok());
    let other_sent_by = parse(
        &String::from_utf8(response.serialize())
            .unwrap()
            .replace("proxy.invalid:5060", "other.invalid:5060"),
    );
    assert_eq!(
        sent.derive_non2xx_ack(&other_sent_by),
        Err(ParseError::InvalidResponse)
    );
    let success = parse(
        &String::from_utf8(response.serialize())
            .unwrap()
            .replace("486 Busy Here", "200 OK"),
    );
    assert_eq!(
        sent.derive_non2xx_ack(&success),
        Err(ParseError::InvalidResponse)
    );
}

#[test]
fn rejects_invalid_transaction_and_forward_inputs() {
    for bad in [
        INVITE.replace("z9hG4bK-in", "legacy"),
        INVITE.replace(
            "branch=z9hG4bK-in",
            "branch=z9hG4bK-in;branch=z9hG4bK-duplicate",
        ),
        INVITE.replace("3 INVITE", "3 OPTIONS"),
        INVITE.replace(
            "Call-ID: abc@caller.invalid\r\n",
            "Call-ID: abc@caller.invalid\r\nCall-ID: other\r\n",
        ),
    ] {
        assert!(parse(&bad).transaction_fields().is_err(), "{bad}");
    }
    let m = parse(INVITE);
    assert!(
        m.forward_request("proxy.invalid\r\nX: bad", "z9hG4bK-out", None, None)
            .is_err()
    );
    assert!(
        m.forward_request("proxy.invalid", "bad\r\nVia: bad", None, None)
            .is_err()
    );
    assert!(
        m.forward_request(
            "proxy.invalid",
            "z9hG4bK-out",
            Some("sip:x\r\nX: bad"),
            None
        )
        .is_err()
    );
    assert!(
        m.forward_request(
            "proxy.invalid",
            "z9hG4bK-out",
            None,
            Some("sip:proxy.invalid")
        )
        .is_err()
    );
    let zero = parse(&INVITE.replace("Max-Forwards: 70", "Max-Forwards: 0"));
    assert_eq!(
        zero.forward_request("proxy.invalid", "z9hG4bK-out", None, None),
        Err(ParseError::InvalidMaxForwards)
    );
    let absent = parse(&INVITE.replace("Max-Forwards: 70\r\n", ""));
    assert_eq!(
        absent
            .forward_request("proxy.invalid", "z9hG4bK-out", None, None)
            .unwrap()
            .max_forwards(),
        Ok(Some(70))
    );
}

#[test]
fn allow_methods_are_validated() {
    let m = parse(INVITE);
    let bytes = m
        .local_response_with_methods(405, "Method Not Allowed", &["INVITE", "ACK", "CANCEL"])
        .unwrap();
    let response = Message::parse_datagram(&bytes, &ParseLimits::default()).unwrap();
    assert_eq!(
        response.header_values("allow").next(),
        Some("INVITE, ACK, CANCEL")
    );
    assert!(
        m.local_response_with_methods(405, "Method Not Allowed", &["INVITE\r\nX: bad"])
            .is_err()
    );
    assert!(
        m.local_response_with_methods(405, "Method Not Allowed", &[])
            .is_err()
    );
}

#[test]
fn via_chain_compares_identity_independent_of_parameters_and_case() {
    let first = parse(&INVITE.replace("v: SIP/2.0/UDP caller.invalid:5060;branch=z9hG4bK-in", "v: SIP/2.0/UDP Proxy.Invalid:5060;branch=z9hG4bK-proxy;rport, SIP/2.0/UDP caller.invalid:5060;branch=z9hG4bK-in"));
    let second = parse(&INVITE.replace("v: SIP/2.0/UDP caller.invalid:5060;branch=z9hG4bK-in", "Via: SIP/2.0/udp proxy.invalid:5060;received=127.0.0.1;rport=5060;branch=z9hG4bK-proxy\r\nv: SIP/2.0/UDP CALLER.INVALID:5060;rport;branch=z9hG4bK-in"));
    let a = first.via_chain().unwrap();
    let b = second.via_chain().unwrap();
    assert_eq!(a.len(), 2);
    assert_eq!(b.len(), 2);
    assert!(a.iter().zip(&b).all(|(a, b)| a.same_transaction_hop(b)));
    let different = parse(&INVITE.replace("z9hG4bK-in", "z9hG4bK-other"));
    assert!(!a[1].same_transaction_hop(&different.via_chain().unwrap()[0]));
    let missing = parse(&INVITE.replace(";branch=z9hG4bK-in", ""));
    assert!(missing.via_chain().is_err());
    let duplicate = parse(&INVITE.replace(
        ";branch=z9hG4bK-in",
        ";branch=z9hG4bK-in;branch=z9hG4bK-another",
    ));
    assert!(duplicate.via_chain().is_err());
}
