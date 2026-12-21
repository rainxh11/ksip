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
