use ksip_sip::{Message, ParseLimits, valid_websocket_location_contact};

fn wire() -> String {
    "INVITE sip:bob@sip.lab.invalid SIP/2.0\r\nVia: SIP/2.0/WS browser.invalid;branch=z9hG4bK-1\r\nFrom: Alice <sip:alice@sip.lab.invalid>;tag=a\r\nTo: <sip:bob@sip.lab.invalid>\r\nCall-ID: call1\r\nCSeq: 1 INVITE\r\nMax-Forwards: 70\r\nContact: <sip:opaque@browser.invalid;transport=ws>\r\nContent-Length: 0\r\n\r\n".into()
}
fn parse(wire: &str) -> Message {
    Message::parse_datagram(wire.as_bytes(), &ParseLimits::default()).unwrap()
}

#[test]
fn extracts_local_identities_and_exact_opaque_contact() {
    let request = parse(&wire());
    let fields = request
        .location_invite_websocket("sip.lab.invalid", false)
        .unwrap();
    assert_eq!(fields.source_aor, "sip:alice@sip.lab.invalid");
    assert_eq!(fields.recipient_aor, "sip:bob@sip.lab.invalid");
    assert_eq!(fields.recipient_user, "bob");
    assert_eq!(
        fields.caller_contact_uri,
        "sip:opaque@browser.invalid;transport=ws"
    );
    let wss = wire().replace("SIP/2.0/WS ", "SIP/2.0/WSS ").replace(
        "sip:opaque@browser.invalid;transport=ws",
        "sips:opaque@browser.invalid;transport=wss",
    );
    assert!(
        parse(&wss)
            .location_invite_websocket("sip.lab.invalid", true)
            .is_ok()
    );
    assert!(
        parse(&wss)
            .location_invite_websocket("sip.lab.invalid", false)
            .is_err()
    );
    assert!(
        request
            .location_invite_websocket("sip.lab.invalid", true)
            .is_ok()
    );
}

#[test]
fn rejects_routing_injection_multiple_hops_and_bad_identities() {
    let base = wire();
    for changed in [
        base.replace("Max-Forwards: 70", "Route: <sip:evil.invalid;lr>\r\nMax-Forwards: 70"),
        base.replace("Max-Forwards: 70", "Record-Route: <sip:evil.invalid;lr>\r\nMax-Forwards: 70"),
        base.replace("Max-Forwards: 70", "Path: <sip:evil.invalid;lr>\r\nMax-Forwards: 70"),
        base.replace("From: Alice", "Via: SIP/2.0/WS evil.invalid;branch=z9hG4bK-2\r\nFrom: Alice"),
        base.replace(";branch=z9hG4bK-1", ";branch=z9hG4bK-1, SIP/2.0/WS evil.invalid;branch=z9hG4bK-2"),
        base.replace("INVITE sip:bob@", "INVITE sip:alice@"),
        base.replace("To: <sip:bob@", "To: <sip:bob@elsewhere.invalid>\r\nX: <sip:bob@"),
        base.replace("To: <sip:bob@sip.lab.invalid>", "To: <sip:bob@sip.lab.invalid>;tag=old"),
        base.replace("Contact: <sip:opaque@browser.invalid;transport=ws>", "Contact: <sip:opaque@browser.invalid;transport=ws>\r\nContact: <sip:other@browser.invalid>"),
        base.replace("Contact: <sip:opaque@browser.invalid;transport=ws>", "Contact: <sip:opaque@browser.invalid;transport=ws>;expires=1"),
    ] {
        assert!(parse(&changed).location_invite_websocket("sip.lab.invalid", false).is_err());
    }
}

#[test]
fn contact_helper_matches_registration_uri_profile() {
    for valid in [
        "sip:opaque@browser.invalid",
        "sip:opaque@browser.invalid;transport=ws;ob",
    ] {
        assert!(valid_websocket_location_contact(valid, false));
    }
    for invalid in [
        "sip:browser.invalid",
        "sip:a@browser.invalid:0",
        "sip:a@browser.invalid?x=y",
        "sip:a@browser.invalid;transport=udp",
        "sip:a@browser.invalid;transport=ws;transport=ws",
        "sips:a@browser.invalid",
        "sip:a@browser.invalid;transport=wss",
        "sip:a@browser.invalid\r\nX:y",
    ] {
        assert!(!valid_websocket_location_contact(invalid, false));
    }
    assert!(valid_websocket_location_contact(
        "sips:a@browser.invalid;transport=wss",
        true
    ));
}
