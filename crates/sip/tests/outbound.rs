use ksip_sip::{Message, Outbound, ParseLimits};

const INSTANCE: &str = "urn:uuid:01234567-89AB-cdef-0123-456789abcdef";

fn register(extra: &str) -> Message {
    let wire = format!(
        "REGISTER sip:sip.lab.invalid SIP/2.0\r\nVia: SIP/2.0/WS client.invalid;branch=z9hG4bK-reg\r\nFrom: <sip:alice@sip.lab.invalid>;tag=a\r\nTo: <sip:alice@sip.lab.invalid>\r\nCall-ID: reg1\r\nCSeq: 1 REGISTER\r\nMax-Forwards: 70\r\n{extra}Content-Length: 0\r\n\r\n"
    );
    Message::parse_datagram(wire.as_bytes(), &ParseLimits::default()).unwrap()
}
fn contact(instance: &str, id: &str) -> String {
    format!(
        "Contact: <sip:alice@client.invalid;transport=ws>;+sip.instance=\"<{instance}>\";reg-id={id}\r\n"
    )
}

#[test]
fn extracts_flow_identity_and_negotiation_independently() {
    let request = register(&format!(
        "{}k: timer, OuTbOuNd\r\n",
        contact(INSTANCE, "12")
    ));
    let fields = request
        .register_fields_websocket("sip.lab.invalid", false)
        .unwrap();
    assert!(fields.supports_outbound);
    assert_eq!(
        fields.outbound,
        Some(Outbound {
            instance: INSTANCE,
            reg_id: 12
        })
    );
    let request = register(&contact(INSTANCE, "1"));
    let fields = request
        .register_fields_websocket("sip.lab.invalid", false)
        .unwrap();
    assert!(!fields.supports_outbound);
    assert_eq!(fields.outbound.unwrap().instance, INSTANCE);
    let wss = register(&contact(INSTANCE, "1"));
    assert!(
        wss.register_fields_websocket("sip.lab.invalid", true)
            .is_ok()
    );
}

#[test]
fn rejects_negotiated_invalid_tuple_and_preserves_legacy_identity() {
    for (instance, id) in [
        ("urn:uuid:01234567-89ab-cdef-0123-456789abcdeg", "1"),
        ("urn:uuid:01234567-89ab-cdef-0123-456789abcdef", "0"),
        (
            "urn:uuid:01234567-89ab-cdef-0123-456789abcdef",
            "2147483648",
        ),
        (
            "urn:uuid:01234567-89ab-cdef-0123-456789abcdef",
            "999999999999999999999",
        ),
    ] {
        let request = register(&format!(
            "{}Supported: outbound\r\nAuthorization: Digest abc\r\n",
            contact(instance, id)
        ));
        assert!(
            request
                .register_fields_websocket("sip.lab.invalid", false)
                .is_err()
        );
    }
    let request = register(&contact("legacy-device", "42"));
    assert!(
        request
            .register_fields_websocket("sip.lab.invalid", false)
            .unwrap()
            .outbound
            .is_none()
    );
    let request =
        register("Contact: <sip:alice@client.invalid>;reg-id=1\r\nSupported: outbound\r\n");
    assert!(
        request
            .register_fields_websocket("sip.lab.invalid", false)
            .unwrap()
            .outbound
            .is_none()
    );
    let request = register(&contact(INSTANCE, "2147483647"));
    assert_eq!(
        request
            .register_fields_websocket("sip.lab.invalid", false)
            .unwrap()
            .outbound
            .unwrap()
            .reg_id,
        2147483647
    );
}

#[test]
fn outbound_requires_a_direct_flow() {
    for extra in [
        format!("{}Path: <sip:proxy.invalid;lr>\r\n", contact(INSTANCE, "1")),
        format!(
            "{}Via: SIP/2.0/WS proxy.invalid;branch=z9hG4bK-other\r\n",
            contact(INSTANCE, "1")
        ),
        "Supported: outbound\r\nPath: <sip:proxy.invalid;lr>\r\n".to_owned(),
    ] {
        assert!(
            register(&extra)
                .register_fields_websocket("sip.lab.invalid", false)
                .is_err()
        );
    }
}

#[test]
fn response_echoes_validated_flow_and_negotiation_even_for_removal() {
    let request = register(&contact(INSTANCE, "1"));
    let flow = Outbound {
        instance: INSTANCE,
        reg_id: 1,
    };
    for expires in [0, 60] {
        let wire = request
            .register_flow_ok(&[("sip:alice@client.invalid", expires, Some(flow))], true)
            .unwrap();
        let response = Message::parse_datagram(&wire, &ParseLimits::default()).unwrap();
        assert_eq!(
            response.header_values("contact").next().unwrap(),
            format!(
                "<sip:alice@client.invalid>;expires={expires};+sip.instance=\"<{INSTANCE}>\";reg-id=1"
            )
        );
        assert_eq!(response.header_values("supported").next(), Some("outbound"));
        assert_eq!(response.header_values("require").next(), Some("outbound"));
    }
    let wire = request.register_flow_ok(&[], true).unwrap();
    let response = Message::parse_datagram(&wire, &ParseLimits::default()).unwrap();
    assert_eq!(response.header_values("require").next(), Some("outbound"));
    let wire = request
        .register_flow_ok(&[("sip:alice@client.invalid", 60, Some(flow))], false)
        .unwrap();
    let response = Message::parse_datagram(&wire, &ParseLimits::default()).unwrap();
    assert!(response.header_values("supported").next().is_none());
    assert!(response.header_values("require").next().is_none());
    for bad in [
        Outbound {
            instance: "bad\r\nX: value",
            reg_id: 1,
        },
        Outbound {
            instance: INSTANCE,
            reg_id: 0,
        },
        Outbound {
            instance: INSTANCE,
            reg_id: 2147483648,
        },
    ] {
        assert!(
            request
                .register_flow_ok(&[("sip:alice@client.invalid", 60, Some(bad))], true)
                .is_err()
        );
    }
    assert!(
        request
            .register_flow_ok(&[("sip:alice@host\r\nX: y", 60, None)], true)
            .is_err()
    );
    assert!(
        request
            .register_flow_ok(&[("sip:alice@host", 60, None); 9], true)
            .is_err()
    );
}
