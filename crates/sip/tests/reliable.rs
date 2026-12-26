use ksip_sip::{Message, ParseError, ParseLimits, Rack};

fn message(headers: &str) -> Message {
    Message::parse_datagram(
        format!("PRACK sip:b@lab.invalid SIP/2.0\r\n{headers}Content-Length: 0\r\n\r\n").as_bytes(),
        &ParseLimits::default(),
    )
    .unwrap()
}

#[test]
fn option_tags_accept_repeated_comma_lists_and_supported_compact_form() {
    for headers in [
        "Require: 100rel\r\n",
        "rEqUiRe: timer, \t100REL , replaces\r\n",
        "Require: timer\r\nRequire: replaces,100rel\r\n",
        "Require: 100rel\r\nRequire: 100rel\r\n",
    ] {
        assert_eq!(message(headers).requires_100rel(), Ok(true));
    }
    for headers in [
        "",
        "Require: timer,replaces\r\n",
        "Require: x100rel,100reliable\r\n",
    ] {
        assert_eq!(message(headers).requires_100rel(), Ok(false));
    }
    for headers in [
        "Supported: timer,100rel\r\n",
        "Supported: timer\r\nk: 100Rel\r\n",
        "Supported: \t\r\nk: 100rel\r\n",
    ] {
        assert_eq!(message(headers).supports_100rel(), Ok(true));
    }
    assert_eq!(message("Supported:\r\nk:\r\n").supports_100rel(), Ok(false));
    assert_eq!(message("Require: 100rel\r\n").supports_100rel(), Ok(false));
    assert_eq!(
        message("Supported: 100rel\r\n").requires_100rel(),
        Ok(false)
    );
}

#[test]
fn malformed_option_lists_fail_even_when_a_valid_100rel_was_seen() {
    for value in [
        "",
        ",100rel",
        "100rel,",
        "100rel,,timer",
        "100rel;timer",
        "\"100rel\"",
        "100 rel",
        "100rel,\"timer\"",
        "100rel, timer=on",
        "100rel,é",
    ] {
        assert!(
            message(&format!("Require: {value}\r\n"))
                .requires_100rel()
                .is_err(),
            "accepted {value:?}"
        );
        if !value.is_empty() {
            assert!(
                message(&format!("Supported: {value}\r\n"))
                    .supports_100rel()
                    .is_err(),
                "accepted {value:?}"
            );
        }
    }
    assert!(
        message("Require: 100rel\r\nRequire: ,timer\r\n")
            .requires_100rel()
            .is_err()
    );
    assert!(
        message("k: 100rel\r\nSupported: timer,\r\n")
            .supports_100rel()
            .is_err()
    );
}

#[test]
fn rseq_accepts_the_full_wire_range_without_imposing_first_response_state() {
    assert_eq!(message("").rseq(), Ok(None));
    for (value, expected) in [
        ("1", 1),
        ("0000000001", 1),
        ("2147483647", i32::MAX as u32),
        ("2147483648", 2_147_483_648),
        ("4294967295", u32::MAX),
    ] {
        assert_eq!(
            message(&format!("rSeQ: {value}\r\n")).rseq(),
            Ok(Some(expected))
        );
    }
}

#[test]
fn rseq_rejects_zero_overflow_duplicates_and_ambiguous_syntax() {
    for value in [
        "",
        "0",
        "0000000000",
        "4294967296",
        "9999999999",
        "-1",
        "+1",
        "1.0",
        "0x1",
        "1 2",
        "1,2",
        "1;foo",
        "1\t2",
        "١",
    ] {
        assert!(
            message(&format!("RSeq: {value}\r\n")).rseq().is_err(),
            "accepted {value:?}"
        );
    }
    for headers in ["RSeq: 1\r\nRSeq: 1\r\n", "RSeq: 1\r\nrseq: 2\r\n"] {
        assert!(message(headers).rseq().is_err());
    }
    assert_eq!(
        message("RSeq: 00000000001\r\n").rseq(),
        Err(ParseError::LimitExceeded)
    );
}

#[test]
fn rack_preserves_method_case_and_accepts_zero_cseq_and_wire_rseq_maximum() {
    assert_eq!(message("").rack(), Ok(None));
    for (value, expected) in [
        (
            "1 0 INVITE",
            Rack {
                rseq: 1,
                cseq: 0,
                method: "INVITE",
            },
        ),
        (
            "4294967295\t2147483647\tINVITE",
            Rack {
                rseq: u32::MAX,
                cseq: i32::MAX as u32,
                method: "INVITE",
            },
        ),
        (
            "0001 0002 invite",
            Rack {
                rseq: 1,
                cseq: 2,
                method: "invite",
            },
        ),
        (
            "1\t 2 \tX-CUSTOM",
            Rack {
                rseq: 1,
                cseq: 2,
                method: "X-CUSTOM",
            },
        ),
    ] {
        let parsed = message(&format!("rAcK: {value}\r\n"));
        assert_eq!(parsed.rack(), Ok(Some(expected)));
        assert_eq!(
            Message::parse_datagram(&parsed.serialize(), &ParseLimits::default())
                .unwrap()
                .rack(),
            Ok(Some(expected))
        );
    }
}

#[test]
fn rack_rejects_duplicate_missing_extra_non_decimal_and_out_of_range_fields() {
    for value in [
        "",
        "1",
        "1 1",
        "1 1 INVITE extra",
        "1 1 INVITE,",
        "1 1 INVITE;foo",
        "1 1 \"INVITE\"",
        "0 1 INVITE",
        "4294967296 1 INVITE",
        "1 2147483648 INVITE",
        "1 4294967295 INVITE",
        "+1 1 INVITE",
        "1 -1 INVITE",
        "1 +1 INVITE",
        "1 1.0 INVITE",
        "1,2 1 INVITE",
        "1 1,2 INVITE",
        "1 1 INVITÉ",
    ] {
        assert!(
            message(&format!("RAck: {value}\r\n")).rack().is_err(),
            "accepted {value:?}"
        );
    }
    for headers in [
        "RAck: 1 1 INVITE\r\nRAck: 1 1 INVITE\r\n",
        "RAck: 1 1 INVITE\r\nrack: 2 1 INVITE\r\n",
    ] {
        assert!(message(headers).rack().is_err());
    }
}

#[test]
fn reliable_header_resource_bounds_are_explicit_without_mutating_other_headers() {
    let method = "X".repeat(65);
    assert_eq!(
        message(&format!("RAck: 1 1 {method}\r\n")).rack(),
        Err(ParseError::LimitExceeded)
    );
    let tag = "x".repeat(65);
    assert_eq!(
        message(&format!("Require: {tag}\r\n")).requires_100rel(),
        Err(ParseError::LimitExceeded)
    );
    let tags = vec!["timer"; 129].join(",");
    assert_eq!(
        message(&format!("Require: {tags}\r\n")).requires_100rel(),
        Err(ParseError::LimitExceeded)
    );
    let original = message(
        "X-Unrelated: preserved\r\nRequire: timer,100rel\r\nRSeq: 1\r\nRAck: 1 1 INVITE\r\n",
    );
    let oversized = format!(
        "PRACK sip:b@lab.invalid SIP/2.0\r\n{}Content-Length: 0\r\n\r\n",
        "Supported:\r\n".repeat(129)
    );
    let parsed = Message::parse_datagram(
        oversized.as_bytes(),
        &ParseLimits {
            max_headers: 256,
            ..ParseLimits::default()
        },
    )
    .unwrap();
    assert_eq!(parsed.supports_100rel(), Err(ParseError::LimitExceeded));
    let bytes = original.serialize();
    assert_eq!(original.requires_100rel(), Ok(true));
    assert_eq!(original.rseq(), Ok(Some(1)));
    assert!(original.rack().unwrap().is_some());
    assert_eq!(original.serialize(), bytes);
    assert_eq!(
        original.header_values("x-unrelated").next(),
        Some("preserved")
    );
}
