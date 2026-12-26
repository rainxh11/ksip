use ksip_sip::{Message, ParseLimits, StartLine};
use ksip_transaction::{Action, Config, Engine, RouteDecision};
use std::net::SocketAddr;

fn addr(s: &str) -> SocketAddr {
    s.parse().unwrap()
}
fn ingress() -> SocketAddr {
    addr("127.0.0.1:5061")
}
fn upstream() -> SocketAddr {
    addr("127.0.0.1:5070")
}
fn engine() -> Engine {
    Engine::new(Config {
        advertised: addr("127.0.0.1:5060"),
        trusted_ingress: ingress(),
        upstream: upstream(),
        alternate: None,
        domain: "sip.lab.invalid".into(),
        target_domain: "asterisk-a.invalid".into(),
        max_transactions: 8,
    })
}
fn msg(s: &str) -> Message {
    Message::parse_datagram(s.as_bytes(), &ParseLimits::default()).unwrap()
}
fn text(m: &Message) -> String {
    String::from_utf8(m.serialize()).unwrap()
}
fn invite() -> Message {
    msg(
        "INVITE sip:100@sip.lab.invalid SIP/2.0\r\nVia: SIP/2.0/UDP client.invalid:5061;branch=z9hG4bK-original\r\nFrom: <sip:a@client.invalid>;tag=caller\r\nTo: <sip:100@sip.lab.invalid>\r\nCall-ID: edge1\r\nCSeq: 1 INVITE\r\nMax-Forwards: 70\r\nContact: <sip:a@client.invalid>\r\nContent-Length: 0\r\n\r\n",
    )
}
fn sent(action: &Action) -> (SocketAddr, Message) {
    match action {
        Action::Send { peer, bytes } => (
            *peer,
            Message::parse_datagram(bytes, &ParseLimits::default()).unwrap(),
        ),
        _ => panic!("expected send"),
    }
}
fn begin(e: &mut Engine) -> Message {
    let out = e.receive(invite(), ingress(), 0);
    let (id, revision) = out
        .actions
        .iter()
        .find_map(|a| match a {
            Action::Route { id, revision, .. } => Some((*id, *revision)),
            _ => None,
        })
        .unwrap();
    let actions = e.complete_route(
        id,
        revision,
        RouteDecision::Relay {
            uri: "sip:100@asterisk-a.invalid".into(),
        },
        1,
    );
    assert_eq!(actions.len(), 1);
    let (peer, request) = sent(&actions[0]);
    assert_eq!(peer, upstream());
    request
}
fn response(fwd: &Message, status: u16, reason: &str) -> Message {
    let bytes = fwd.local_response(status, reason).unwrap();
    let wire = String::from_utf8(bytes).unwrap();
    if status == 200
        && matches!(fwd.start_line(), StartLine::Request { method, .. } if method == "INVITE")
    {
        msg(&wire.replace(
            "Content-Length:",
            "Contact: <sip:100@asterisk-a.invalid>\r\nContent-Length:",
        ))
    } else {
        msg(&wire)
    }
}
fn dialog_request(method: &str, to_tag: &str, route: &str) -> Message {
    let cseq = if method == "ACK" { 1 } else { 2 };
    msg(&format!(
        "{method} sip:100@asterisk-a.invalid SIP/2.0\r\nVia: SIP/2.0/UDP client.invalid:5061;branch=z9hG4bK-{method}\r\nFrom: <sip:a@client.invalid>;tag=caller\r\nTo: <sip:100@sip.lab.invalid>;tag={to_tag}\r\nCall-ID: edge1\r\nCSeq: {cseq} {method}\r\nRoute: <{route}>\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n"
    ))
}

#[test]
fn changed_remaining_via_is_rejected_without_poisoning_valid_response() {
    let mut e = engine();
    let fwd = begin(&mut e);
    let valid = response(&fwd, 200, "OK");
    let forged = msg(&text(&valid).replace(
        "client.invalid:5061;branch=z9hG4bK-original",
        "evil.invalid:5061;branch=z9hG4bK-evil",
    ));
    assert!(e.receive(forged, upstream(), 10).actions.is_empty());
    let out = e.receive(valid, upstream(), 11);
    assert_eq!(out.actions.len(), 1);
    assert_eq!(sent(&out.actions[0]).0, ingress());
}

#[test]
fn merged_invite_is_not_routed_a_second_time() {
    let mut e = engine();
    let _ = begin(&mut e);
    let merged = msg(&text(&invite()).replace("branch=z9hG4bK-original", "branch=z9hG4bK-other"));
    let out = e.receive(merged, ingress(), 2);
    assert!(
        !out.actions
            .iter()
            .any(|a| matches!(a, Action::Route { .. }))
    );
    assert!(out.actions.iter().any(|a| matches!(
        sent(a).1.start_line(),
        StartLine::Response { status: 482, .. }
    )));
}

#[test]
fn wrong_tag_and_wrong_route_cannot_forward_ack_or_bye() {
    let mut e = engine();
    let fwd = begin(&mut e);
    let ok = response(&fwd, 200, "OK");
    let tag = ok.transaction_fields().unwrap().to_tag.unwrap().to_owned();
    assert_eq!(e.receive(ok, upstream(), 10).actions.len(), 1);
    for method in ["ACK", "BYE"] {
        for (tag_value, route) in [
            ("wrong-tag", "sip:127.0.0.1:5060;lr"),
            (tag.as_str(), "sip:evil.invalid;lr"),
        ] {
            let result = e.receive(dialog_request(method, tag_value, route), ingress(), 11);
            assert!(
                result.actions.is_empty(),
                "{method} with invalid dialog or route produced an action"
            );
        }
        let untrusted = e.receive(
            dialog_request(method, &tag, "sip:127.0.0.1:5060;lr"),
            addr("127.0.0.1:5099"),
            12,
        );
        assert!(untrusted.actions.is_empty());
    }
}

#[test]
fn wrong_non2xx_ack_tag_does_not_stop_final_retransmission() {
    let mut e = engine();
    let fwd = begin(&mut e);
    let busy = response(&fwd, 486, "Busy Here");
    assert_eq!(e.receive(busy, upstream(), 10).actions.len(), 2);
    let ack = msg(&text(&invite())
        .replace("INVITE sip:", "ACK sip:")
        .replace("CSeq: 1 INVITE", "CSeq: 1 ACK")
        .replace(
            "To: <sip:100@sip.lab.invalid>",
            "To: <sip:100@sip.lab.invalid>;tag=wrong",
        ));
    assert!(e.receive(ack, ingress(), 11).actions.is_empty());
    assert!(e.tick(510).iter().any(|a| matches!(
        sent(a).1.start_line(),
        StartLine::Response { status: 486, .. }
    )));
}

#[test]
fn timeout_late_success_forwards_and_preserves_distinct_accepted_dialogs() {
    let mut e = engine();
    let fwd = begin(&mut e);
    assert!(e.tick(32_000).iter().any(|a| matches!(
        sent(a).1.start_line(),
        StartLine::Response { status: 408, .. }
    )));
    let first = response(&fwd, 200, "OK");
    let tag = first
        .transaction_fields()
        .unwrap()
        .to_tag
        .unwrap()
        .to_owned();
    assert_eq!(
        e.receive(first.clone(), upstream(), 32_001).actions.len(),
        1
    );
    let second = msg(&text(&first).replace(&format!(";tag={tag}"), ";tag=alternate"));
    assert_eq!(e.receive(second, upstream(), 32_002).actions.len(), 1);
    for tag_value in [tag.as_str(), "alternate"] {
        let ack = dialog_request("ACK", tag_value, "sip:127.0.0.1:5060;lr");
        let wrong_cseq = msg(&text(&ack).replace("CSeq: 1 ACK", "CSeq: 2 ACK"));
        assert!(e.receive(wrong_cseq, ingress(), 32_003).actions.is_empty());
        assert_eq!(e.receive(ack, ingress(), 32_004).actions.len(), 1);
    }
}

#[test]
fn changed_via_on_trying_cannot_stop_invite_retransmission() {
    let mut e = engine();
    let fwd = begin(&mut e);
    let trying = response(&fwd, 100, "Trying");
    let forged = msg(&text(&trying).replace(
        "client.invalid:5061;branch=z9hG4bK-original",
        "evil.invalid:5061;branch=z9hG4bK-evil",
    ));
    assert!(e.receive(forged, upstream(), 10).actions.is_empty());
    assert!(e.tick(501).iter().any(|a| matches!(sent(a).1.start_line(), StartLine::Request { method, .. } if method == "INVITE")));
}

#[test]
fn changed_via_on_cancel_response_cannot_stop_retransmission() {
    let mut e = engine();
    let fwd = begin(&mut e);
    e.receive(invite().derive_cancel().unwrap(), ingress(), 2);
    let trying = e.receive(response(&fwd, 100, "Trying"), upstream(), 3);
    let cancel = trying
        .actions
        .iter()
        .filter_map(|a| match a {
            Action::Send { .. } => Some(sent(a).1),
            _ => None,
        })
        .find(|m| matches!(m.start_line(), StartLine::Request { method, .. } if method == "CANCEL"))
        .unwrap();
    let valid = response(&cancel, 200, "OK");
    let original = text(&valid);
    let forged_text = original.replacen(
        "From:",
        "Via: SIP/2.0/UDP evil.invalid;branch=z9hG4bK-evil\r\nFrom:",
        1,
    );
    assert_ne!(original, forged_text);
    let forged = msg(&forged_text);
    assert!(e.receive(forged, upstream(), 4).actions.is_empty());
    assert!(e.tick(503).iter().any(|a| matches!(sent(a).1.start_line(), StartLine::Request { method, .. } if method == "CANCEL")));
    assert!(e.receive(valid, upstream(), 504).actions.is_empty());
    assert!(!e.tick(1503).iter().any(|a| matches!(sent(a).1.start_line(), StartLine::Request { method, .. } if method == "CANCEL")));
}

#[test]
fn forged_late_success_does_not_poison_legitimate_late_success() {
    let mut e = engine();
    let fwd = begin(&mut e);
    e.tick(32_000);
    let valid = response(&fwd, 200, "OK");
    let forged = msg(&text(&valid).replace(
        "client.invalid:5061;branch=z9hG4bK-original",
        "evil.invalid:5061;branch=z9hG4bK-evil",
    ));
    assert!(e.receive(forged, upstream(), 32_001).actions.is_empty());
    let out = e.receive(valid, upstream(), 32_002);
    assert_eq!(out.actions.len(), 1);
    assert_eq!(sent(&out.actions[0]).0, ingress());
}

#[test]
fn equivalent_remaining_via_hostname_case_is_accepted() {
    let mut e = engine();
    let fwd = begin(&mut e);
    let valid = response(&fwd, 200, "OK");
    let original = text(&valid);
    let changed = original.replace(
        "SIP/2.0/UDP client.invalid:5061;branch=z9hG4bK-original",
        "SIP/2.0/UDP CLIENT.INVALID:5061;branch=z9hG4bK-original",
    );
    assert_ne!(original, changed);
    let out = e.receive(msg(&changed), upstream(), 10);
    assert_eq!(out.actions.len(), 1);
    assert_eq!(sent(&out.actions[0]).0, ingress());
}

fn rejects_arbitrary_dialog_target(method: &str) {
    let mut e = engine();
    let fwd = begin(&mut e);
    let ok = response(&fwd, 200, "OK");
    let tag = ok.transaction_fields().unwrap().to_tag.unwrap().to_owned();
    assert_eq!(e.receive(ok, upstream(), 10).actions.len(), 1);
    let valid = dialog_request(method, &tag, "sip:127.0.0.1:5060;lr");
    let forged =
        msg(&text(&valid).replace("sip:100@asterisk-a.invalid", "sip:attacker@other.invalid"));
    assert!(
        e.receive(forged, ingress(), 11).actions.is_empty(),
        "{method} arbitrary URI was forwarded"
    );
}

#[test]
fn valid_dialog_tags_do_not_authorize_arbitrary_ack_target() {
    rejects_arbitrary_dialog_target("ACK");
}

#[test]
fn valid_dialog_tags_do_not_authorize_arbitrary_bye_target() {
    rejects_arbitrary_dialog_target("BYE");
}

fn rejects_extra_dialog_route(method: &str) {
    let mut e = engine();
    let fwd = begin(&mut e);
    let ok = response(&fwd, 200, "OK");
    let tag = ok.transaction_fields().unwrap().to_tag.unwrap().to_owned();
    assert_eq!(e.receive(ok, upstream(), 10).actions.len(), 1);
    let valid = dialog_request(method, &tag, "sip:127.0.0.1:5060;lr");
    let forged = msg(&text(&valid).replace(
        "Route: <sip:127.0.0.1:5060;lr>",
        "Route: <sip:127.0.0.1:5060;lr>\r\nRoute: <sip:evil.invalid;lr>",
    ));
    assert!(
        e.receive(forged, ingress(), 11).actions.is_empty(),
        "{method} with additional route forwarded"
    );
    assert_eq!(
        e.receive(valid, ingress(), 12).actions.len(),
        1,
        "valid {method} should remain usable"
    );
}

#[test]
fn valid_dialog_tags_do_not_authorize_extra_ack_route() {
    rejects_extra_dialog_route("ACK");
}

#[test]
fn valid_dialog_tags_do_not_authorize_extra_bye_route() {
    rejects_extra_dialog_route("BYE");
}
