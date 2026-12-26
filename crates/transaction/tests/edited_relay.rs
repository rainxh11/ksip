use ksip_sip::{Message, ParseLimits, StartLine};
use ksip_transaction::{
    Action, Config, Engine, RouteDecision, TransactionId, edited_relay::StagedRequest,
};
use std::net::SocketAddr;
fn addr(s: &str) -> SocketAddr {
    s.parse().unwrap()
}
fn parse(s: &str) -> Message {
    Message::parse_datagram(s.as_bytes(), &ParseLimits::default()).unwrap()
}
fn original() -> Message {
    parse(
        "INVITE sip:100@source.invalid SIP/2.0\r\nVia: SIP/2.0/UDP client.invalid:5061;branch=z9hG4bK-original\r\nFrom: <sip:a@client.invalid>;tag=caller\r\nTo: <sip:100@source.invalid>\r\nCall-ID: edit-test\r\nCSeq: 1 INVITE\r\nMax-Forwards: 70\r\nContact: <sip:a@client.invalid>\r\nAuthorization: Digest opaque-secret\r\nX-Remove: old\r\nX-Keep: preserved\r\nContent-Length: 0\r\n\r\n",
    )
}
fn edited() -> Message {
    let wire = String::from_utf8(original().serialize())
        .unwrap()
        .replace(
            "sip:100@source.invalid SIP/2.0",
            "sip:100@target.invalid SIP/2.0",
        )
        .replace("X-Remove: old\r\n", "")
        .replace(
            "Content-Length:",
            "X-Policy-Trace: staged\r\nContent-Length:",
        );
    parse(&wire)
}
fn engine() -> Engine {
    Engine::new(Config {
        advertised: addr("127.0.0.1:5060"),
        trusted_ingress: addr("127.0.0.1:5061"),
        upstream: addr("127.0.0.1:5070"),
        alternate: None,
        domain: "source.invalid".into(),
        target_domain: "target.invalid".into(),
        max_transactions: 8,
    })
}
fn pending(e: &mut Engine) -> (TransactionId, u64) {
    e.receive(original(), addr("127.0.0.1:5061"), 0)
        .actions
        .into_iter()
        .find_map(|a| match a {
            Action::Route { id, revision, .. } => Some((id, revision)),
            _ => None,
        })
        .unwrap()
}
fn proposal(message: Message, generation: u64, uri: &str) -> RouteDecision {
    RouteDecision::EditedRelay {
        uri: uri.into(),
        edited: StagedRequest(message),
        generation,
    }
}
fn messages(actions: &[Action]) -> Vec<(SocketAddr, Message)> {
    actions
        .iter()
        .filter_map(|a| match a {
            Action::Send { peer, bytes } => Some((
                *peer,
                Message::parse_datagram(bytes, &ParseLimits::default()).unwrap(),
            )),
            _ => None,
        })
        .collect()
}
#[test]
fn applies_authorized_snapshot_only_after_revision_and_generation_match() {
    let mut e = engine();
    let (id, revision) = pending(&mut e);
    assert!(
        e.complete_route(
            id,
            revision,
            proposal(edited(), 2, "sip:100@target.invalid"),
            1
        )
        .is_empty()
    );
    let actions = e.complete_route(
        id,
        revision,
        proposal(edited(), 1, "sip:100@target.invalid"),
        2,
    );
    let sent = messages(&actions);
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].0, addr("127.0.0.1:5070"));
    assert!(
        matches!(sent[0].1.start_line(),StartLine::Request{uri,..} if uri=="sip:100@target.invalid")
    );
    assert_eq!(
        sent[0].1.header_values("x-policy-trace").next(),
        Some("staged")
    );
    assert!(sent[0].1.header_values("x-remove").next().is_none());
    assert_eq!(sent[0].1.header_values("x-keep").next(), Some("preserved"));
    assert_eq!(
        sent[0].1.header_values("authorization").next(),
        Some("Digest opaque-secret")
    );
    assert!(
        e.complete_route(
            id,
            revision,
            proposal(edited(), 1, "sip:100@target.invalid"),
            3
        )
        .is_empty()
    );
}
#[test]
fn protected_headers_and_unauthorized_uri_or_target_are_denied_atomically() {
    for candidate in [
        String::from_utf8(edited().serialize())
            .unwrap()
            .replace("tag=caller", "tag=attacker"),
        String::from_utf8(edited().serialize())
            .unwrap()
            .replace("X-Keep: preserved", "X-Keep: changed"),
        String::from_utf8(edited().serialize()).unwrap().replace(
            "sip:100@target.invalid SIP/2.0",
            "sip:999@target.invalid SIP/2.0",
        ),
        String::from_utf8(edited().serialize()).unwrap().replace(
            "Content-Length:",
            "P-Asserted-Identity: <sip:admin@source.invalid>\r\nContent-Length:",
        ),
        String::from_utf8(edited().serialize())
            .unwrap()
            .replace("Content-Length:", "X-Remove: injected\r\nContent-Length:"),
        String::from_utf8(edited().serialize()).unwrap().replace(
            "X-Policy-Trace: staged",
            &format!("X-Policy-Trace: {}", "x".repeat(257)),
        ),
        String::from_utf8(edited().serialize())
            .unwrap()
            .replace("Content-Length: 0\r\n\r\n", "Content-Length: 1\r\n\r\nx"),
    ] {
        let mut e = engine();
        let (id, rev) = pending(&mut e);
        let result = messages(&e.complete_route(
            id,
            rev,
            proposal(parse(&candidate), 1, "sip:100@target.invalid"),
            1,
        ));
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].0, addr("127.0.0.1:5061"));
        assert!(matches!(
            result[0].1.start_line(),
            StartLine::Response { status: 403, .. }
        ));
    }
    let mut e = engine();
    let (id, rev) = pending(&mut e);
    let result =
        messages(&e.complete_route(id, rev, proposal(edited(), 1, "sip:999@target.invalid"), 1));
    assert!(matches!(
        result[0].1.start_line(),
        StartLine::Response { status: 403, .. }
    ));
}
#[test]
fn cancel_wins_over_late_edited_proposal() {
    let mut e = engine();
    let (id, revision) = pending(&mut e);
    let cancel = original().derive_cancel().unwrap();
    e.receive(cancel, addr("127.0.0.1:5061"), 1);
    assert!(
        e.complete_route(
            id,
            revision,
            proposal(edited(), 1, "sip:100@target.invalid"),
            2
        )
        .is_empty()
    );
}
