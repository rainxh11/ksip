use ksip_sip::{Message, ParseLimits};
use ksip_transaction::{Action, Config, Engine, RouteDecision};
use std::net::SocketAddr;

fn address(s: &str) -> SocketAddr {
    s.parse().unwrap()
}
fn engine(domain: &str, target: &str) -> Engine {
    Engine::new(Config {
        advertised: address("127.0.0.1:5060"),
        trusted_ingress: address("127.0.0.1:5061"),
        upstream: address("127.0.0.1:5070"),
        alternate: None,
        domain: domain.into(),
        target_domain: target.into(),
        max_transactions: 8,
    })
}
fn invite(user: &str, domain: &str) -> Message {
    let wire = format!(
        "INVITE sip:{user}@{domain} SIP/2.0\r\nVia: SIP/2.0/UDP client.invalid:5061;branch=z9hG4bK-client\r\nFrom: <sip:a@client.invalid>;tag=caller\r\nTo: <sip:{user}@{domain}>\r\nCall-ID: c1\r\nCSeq: 1 INVITE\r\nMax-Forwards: 70\r\nContact: <sip:a@client.invalid>\r\nContent-Length: 0\r\n\r\n"
    );
    Message::parse_datagram(wire.as_bytes(), &ParseLimits::default()).unwrap()
}
fn route(
    engine: &mut Engine,
    user: &str,
    domain: &str,
    peer: SocketAddr,
    target: &str,
) -> Vec<Action> {
    let result = engine.receive(invite(user, domain), peer, 0);
    let Some((id, revision)) = result.actions.iter().find_map(|action| match action {
        Action::Route { id, revision, .. } => Some((*id, *revision)),
        _ => None,
    }) else {
        return result.actions;
    };
    engine.complete_route(id, revision, RouteDecision::Relay { uri: target.into() }, 1)
}
fn sends_request(actions: &[Action]) -> bool {
    actions
        .iter()
        .any(|a| matches!(a, Action::Send { bytes, .. } if bytes.starts_with(b"INVITE ")))
}

#[test]
fn explicit_aliases_route_in_both_configured_directions() {
    let trusted = address("127.0.0.1:5061");
    for (local, remote, user) in [
        ("ws.invalid", "pbx.invalid", "bob"),
        ("pbx.invalid", "ws.invalid", "m-alice"),
    ] {
        let target = format!("sip:{user}@{remote}");
        assert!(!sends_request(&route(
            &mut engine(local, remote),
            user,
            local,
            trusted,
            &target
        )));
        let mut allowed = engine(local, remote);
        assert!(allowed.authorize_uri_user(user));
        assert!(sends_request(&route(
            &mut allowed,
            user,
            local,
            trusted,
            &target
        )));
        let mut other = engine(local, remote);
        assert!(other.authorize_uri_user(user));
        assert!(!sends_request(&route(
            &mut other,
            user,
            local,
            address("127.0.0.1:5999"),
            &target
        )));
        let mut wrong_target = engine(local, remote);
        assert!(wrong_target.authorize_uri_user(user));
        assert!(!sends_request(&route(
            &mut wrong_target,
            user,
            local,
            trusted,
            "sip:other@evil.invalid"
        )));
        let mut unknown = engine(local, remote);
        assert!(unknown.authorize_uri_user(user));
        assert!(!sends_request(&route(
            &mut unknown,
            "mallory",
            local,
            trusted,
            "sip:mallory@pbx.invalid"
        )));
    }
}

#[test]
fn aliases_are_validated_bounded_and_numeric_default_is_preserved() {
    let mut e = engine("ws.invalid", "pbx.invalid");
    for bad in [
        "",
        ".alice",
        "alice-",
        "a@evil",
        "a;param",
        "a/b",
        "ü",
        &"a".repeat(65),
    ] {
        assert!(!e.authorize_uri_user(bad));
    }
    assert!(sends_request(&route(
        &mut e,
        "123",
        "ws.invalid",
        address("127.0.0.1:5061"),
        "sip:123@pbx.invalid"
    )));
    let mut bounded = engine("ws.invalid", "pbx.invalid");
    for n in 0..1024 {
        assert!(bounded.authorize_uri_user(&format!("user{n}")));
    }
    assert!(bounded.authorize_uri_user("user0"));
    assert!(!bounded.authorize_uri_user("overflow"));
}
