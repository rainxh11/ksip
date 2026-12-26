use ksip_sip::{Message, ParseLimits, RegisterContact, RegisterError, StartLine};
use std::net::SocketAddr;

fn parse(wire: &str) -> Message {
    Message::parse_datagram(wire.as_bytes(), &ParseLimits::default()).unwrap()
}
fn source() -> SocketAddr {
    "127.0.0.1:5061".parse().unwrap()
}
fn register(extra: &str) -> String {
    format!(
        "REGISTER sip:sip.lab.invalid SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:5061;branch=z9hG4bK-reg\r\nFrom: <sip:alice@sip.lab.invalid>;tag=a\r\nTo: <sip:alice@sip.lab.invalid>\r\nCall-ID: reg1\r\nCSeq: 1 REGISTER\r\nMax-Forwards: 70\r\n{extra}Content-Length: 0\r\n\r\n"
    )
}
#[test]
fn parses_binding_query_and_wildcard() {
    let input = parse(&register(
        "Contact: <sip:alice@127.0.0.1:5061;transport=udp>;expires=60\r\nExpires: 60\r\nAuthorization: Digest abc\r\n",
    ));
    let fields = input.register_fields("sip.lab.invalid", source()).unwrap();
    assert_eq!(fields.user, "alice");
    assert_eq!(fields.aor, "sip:alice@sip.lab.invalid");
    assert_eq!(
        fields.contact,
        RegisterContact::Binding {
            uri: "sip:alice@127.0.0.1:5061;transport=udp",
            expires: 60
        }
    );
    assert_eq!(fields.authorization, Some("Digest abc"));
    assert_eq!(fields.cseq, 1);
    assert_eq!(
        parse(&register(""))
            .register_fields("sip.lab.invalid", source())
            .unwrap()
            .contact,
        RegisterContact::Query
    );
    assert_eq!(
        parse(&register("Contact: *\r\nExpires: 0\r\n"))
            .register_fields("sip.lab.invalid", source())
            .unwrap()
            .contact,
        RegisterContact::Wildcard
    );
}
#[test]
fn rejects_identity_and_source_mismatches() {
    let base = register("Contact: <sip:alice@127.0.0.1:5061>\r\n");
    for wire in [
        base.replace("From: <sip:alice@", "From: <sip:bob@"),
        base.replace("Contact: <sip:alice@", "Contact: <sip:bob@"),
        base.replace("alice@127.0.0.1:5061", "alice@127.0.0.1:5099"),
        base.replace("REGISTER sip:sip.lab.invalid", "REGISTER sip:other.invalid"),
    ] {
        assert!(matches!(
            parse(&wire).register_fields("sip.lab.invalid", source()),
            Err(RegisterError::Unauthorized)
        ));
    }
}
#[test]
fn rejects_ambiguous_or_malformed_registrations() {
    for extra in [
        "Contact: *\r\n",
        "Contact: *\r\nExpires: 1\r\n",
        "Expires: 60\r\n",
        "Contact: <sip:alice@127.0.0.1:5061>\r\nContact: <sip:alice@127.0.0.1:5061>\r\n",
        "Contact: <sip:alice@127.0.0.1:5061>;expires=1\r\nExpires: 2\r\n",
        "Contact: <sip:alice@127.0.0.1:5061>;expires=3601\r\n",
        "Authorization: Digest a\r\nAuthorization: Digest b\r\n",
    ] {
        assert!(matches!(
            parse(&register(extra)).register_fields("sip.lab.invalid", source()),
            Err(RegisterError::Malformed)
        ));
    }
    let malformed = register("").replace("Max-Forwards: 70", "Max-Forwards: 1000");
    assert!(matches!(
        parse(&malformed).register_fields("sip.lab.invalid", source()),
        Err(RegisterError::Malformed)
    ));
}
#[test]
fn response_builders_are_bounded_and_do_not_inject_headers() {
    let request = parse(&register("Contact: <sip:alice@127.0.0.1:5061>\r\n"));
    let challenge = Message::parse_datagram(
        &request
            .register_challenge("sip.lab.invalid", "deadbeef")
            .unwrap(),
        &ParseLimits::default(),
    )
    .unwrap();
    assert!(matches!(
        challenge.start_line(),
        StartLine::Response { status: 401, .. }
    ));
    assert_eq!(challenge.header_values("www-authenticate").count(), 1);
    let ok = Message::parse_datagram(
        &request
            .register_ok(&[("sip:alice@127.0.0.1:5061", 60)])
            .unwrap(),
        &ParseLimits::default(),
    )
    .unwrap();
    assert!(matches!(
        ok.start_line(),
        StartLine::Response { status: 200, .. }
    ));
    assert_eq!(
        ok.header_values("contact").next(),
        Some("<sip:alice@127.0.0.1:5061>;expires=60")
    );
    assert!(request.register_ok(&[]).is_ok());
    assert!(
        request
            .register_challenge("evil\r\nX: yes", "nonce")
            .is_err()
    );
    assert!(
        request
            .register_challenge("sip.lab.invalid", "bad\"nonce")
            .is_err()
    );
    assert!(
        request
            .register_ok(&[("sip:alice@host\r\nX:y", 60)])
            .is_err()
    );
    assert!(request.register_ok(&[("sip:alice@host", 3601)]).is_err());
}

fn invite() -> String {
    "INVITE sip:bob@sip.lab.invalid SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:5061;branch=z9hG4bK-invite\r\nFrom: <sip:alice@sip.lab.invalid>;tag=a\r\nTo: <sip:bob@sip.lab.invalid>\r\nCall-ID: call1\r\nCSeq: 1 INVITE\r\nMax-Forwards: 70\r\nContact: <sip:alice@127.0.0.1:5061>\r\nContent-Length: 0\r\n\r\n".into()
}
#[test]
fn location_invite_extracts_exact_local_source_and_recipient() {
    let request = parse(&invite());
    let fields = request
        .location_invite("sip.lab.invalid", source())
        .unwrap();
    assert_eq!(fields.source_aor, "sip:alice@sip.lab.invalid");
    assert_eq!(fields.caller_contact_uri, "sip:alice@127.0.0.1:5061");
    assert_eq!(fields.recipient_aor, "sip:bob@sip.lab.invalid");
    assert_eq!(fields.recipient_user, "bob");
    let mixed = parse(&invite().replace("sip.lab.invalid", "SIP.LAB.INVALID"));
    let normalized = mixed.location_invite("sip.lab.invalid", source()).unwrap();
    assert_eq!(normalized.source_aor, "sip:alice@sip.lab.invalid");
    assert_eq!(normalized.recipient_aor, "sip:bob@sip.lab.invalid");
    assert!(ksip_sip::valid_location_target(
        "sip:bob@location.invalid",
        "bob"
    ));
    for target in [
        "sip:alice@location.invalid",
        "sip:bob@elsewhere.invalid",
        "sip:bob@location.invalid;transport=udp",
        "sip:bob@location.invalid:5060",
    ] {
        assert!(!ksip_sip::valid_location_target(target, "bob"));
    }
}
#[test]
fn location_invite_rejects_spoofed_ambiguous_and_preloaded_route() {
    let base = invite();
    for wire in [
        base.replace("From: <sip:alice@", "From: <sip:mallory@"),
        base.replace("alice@127.0.0.1:5061", "alice@127.0.0.1:5099"),
        base.replace("INVITE sip:bob@", "INVITE sip:alice@"),
        base.replace(
            "INVITE sip:bob@sip.lab.invalid",
            "INVITE sip:bob@elsewhere.invalid",
        ),
    ] {
        assert!(matches!(
            parse(&wire).location_invite("sip.lab.invalid", source()),
            Err(RegisterError::Unauthorized)
        ));
    }
    for wire in [
        base.replace(
            "Contact: <sip:alice@127.0.0.1:5061>",
            "Contact: <sip:alice@127.0.0.1:5061>\r\nContact: <sip:alice@127.0.0.1:5061>",
        ),
        base.replace(
            "Max-Forwards: 70",
            "Route: <sip:evil.invalid;lr>\r\nMax-Forwards: 70",
        ),
        base.replace(
            "To: <sip:bob@sip.lab.invalid>",
            "To: <sip:bob@sip.lab.invalid>;tag=existing",
        ),
        base.replace("Max-Forwards: 70", "Max-Forwards: invalid"),
    ] {
        assert!(matches!(
            parse(&wire).location_invite("sip.lab.invalid", source()),
            Err(RegisterError::Malformed)
        ));
    }
}

#[test]
fn received_udp_requires_rport_for_source_mismatch_and_never_weakens_default() {
    let base = register("Contact: <sip:alice@10.2.3.4:5061>;expires=60\r\n")
        .replace(";branch=z9hG4bK-reg", ";branch=z9hG4bK-reg;rport");
    let request = parse(&base);
    assert!(matches!(
        request.register_fields("sip.lab.invalid", source()),
        Err(RegisterError::Unauthorized)
    ));
    let fields = request
        .register_fields_received("sip.lab.invalid", source())
        .unwrap();
    assert!(matches!(
        fields.contact,
        RegisterContact::Binding {
            uri: "sip:alice@10.2.3.4:5061",
            ..
        }
    ));
    for wire in [
        base.replace(";rport", ""),
        base.replace(";rport", ";rport=5099"),
        base.replace(";rport", ";rport;rport"),
        base.replace(";rport", ";rport;received=192.0.2.1"),
        base.replace("alice@10.2.3.4", "bob@10.2.3.4"),
        base.replace("sip:sip.lab.invalid", "sip:other.invalid"),
        base.replace("10.2.3.4:5061", "224.0.0.1:5061"),
    ] {
        assert!(
            parse(&wire)
                .register_fields_received("sip.lab.invalid", source())
                .is_err()
        );
    }
    let response = request
        .register_challenge("sip.lab.invalid", "nonce")
        .unwrap();
    let rewritten = request
        .response_to_received_udp(&response, source())
        .unwrap();
    let decoded = Message::parse_datagram(&rewritten, &ParseLimits::default()).unwrap();
    let via = decoded.header_values("via").next().unwrap();
    assert!(via.contains("received=127.0.0.1;rport=5061"));
    assert!(!via.contains("192.0.2.1"));
}

#[test]
fn received_udp_invite_keeps_identity_checks_and_requires_rport() {
    let base = invite()
        .replace("alice@127.0.0.1:5061", "alice@10.2.3.4:5061")
        .replace(";branch=z9hG4bK-invite", ";branch=z9hG4bK-invite;rport");
    let input = parse(&base);
    assert!(input.location_invite("sip.lab.invalid", source()).is_err());
    assert_eq!(
        input
            .location_invite_received("sip.lab.invalid", source())
            .unwrap()
            .caller_contact_uri,
        "sip:alice@10.2.3.4:5061"
    );
    for wire in [
        base.replace(";rport", ""),
        base.replace(";rport", ";rport=8888"),
        base.replace("From: <sip:alice@", "From: <sip:mallory@"),
        base.replace(
            "INVITE sip:bob@sip.lab.invalid",
            "INVITE sip:bob@other.invalid",
        ),
    ] {
        assert!(
            parse(&wire)
                .location_invite_received("sip.lab.invalid", source())
                .is_err()
        );
    }
}
