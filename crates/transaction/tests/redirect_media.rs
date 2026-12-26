use ksip_sip::{Message, ParseLimits, StartLine};
use ksip_transaction::{Action, Config, Engine, MediaPhase, MediaWork, RouteDecision};
use std::net::SocketAddr;

fn addr(s: &str) -> SocketAddr {
    s.parse().unwrap()
}
fn caller() -> SocketAddr {
    addr("127.0.0.1:5061")
}
fn primary() -> SocketAddr {
    addr("127.0.0.1:5070")
}
fn alternate() -> SocketAddr {
    addr("127.0.0.1:5071")
}
fn parse(bytes: &[u8]) -> Message {
    Message::parse_datagram(bytes, &ParseLimits::default()).unwrap()
}
fn sdp(ip: &str) -> Vec<u8> {
    format!("v=0\r\no=- 1 1 IN IP4 {ip}\r\ns=KSIP\r\nc=IN IP4 {ip}\r\nt=0 0\r\nm=audio 12000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=sendrecv\r\n").into_bytes()
}
fn invite() -> Message {
    let body = sdp("10.2.0.4");
    let mut wire = format!("INVITE sip:100@sip.lab.invalid SIP/2.0\r\nVia: SIP/2.0/UDP client.invalid:5061;branch=z9hG4bK-redirect-media\r\nFrom: <sip:a@client.invalid>;tag=caller\r\nTo: <sip:100@sip.lab.invalid>\r\nCall-ID: redirect-media\r\nCSeq: 1 INVITE\r\nMax-Forwards: 70\r\nContact: <sip:a@client.invalid>\r\nContent-Type: application/sdp\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes();
    wire.extend_from_slice(&body);
    parse(&wire)
}
fn sends(actions: &[Action], method: &str, peer: SocketAddr) -> Vec<Message> {
    actions.iter().filter_map(|a| match a {
        Action::Send { peer: target, bytes } if *target == peer => {
            let message = parse(bytes);
            matches!(message.start_line(), StartLine::Request { method: actual, .. } if actual == method).then_some(message)
        }
        _ => None,
    }).collect()
}
fn media(actions: &[Action], phase: MediaPhase) -> Vec<MediaWork> {
    actions
        .iter()
        .filter_map(|a| match a {
            Action::Media(work) if work.phase == phase => Some(work.clone()),
            _ => None,
        })
        .collect()
}
fn complete(
    e: &mut Engine,
    work: &MediaWork,
    result: Result<Vec<u8>, ()>,
    now: u64,
) -> Vec<Action> {
    e.complete_media(
        work.id,
        work.revision,
        work.generation,
        work.phase,
        result,
        now,
    )
}
fn finish_cleanups(e: &mut Engine, mut cleanups: Vec<MediaWork>) {
    // The sent primary remains reserved through its non-2xx retransmission window.
    cleanups.extend(media(&e.tick(32_020), MediaPhase::Delete));
    while let Some(work) = cleanups.pop() {
        cleanups.extend(media(
            &complete(e, &work, Ok(Vec::new()), 32_021),
            MediaPhase::Delete,
        ));
    }
    assert_eq!(e.quiescence_snapshot().fork_media_reservations, 0);
}
fn fixture() -> (Engine, Message, Message, MediaWork, Vec<Action>) {
    let mut e = Engine::new(Config {
        advertised: addr("127.0.0.1:5060"),
        trusted_ingress: caller(),
        upstream: primary(),
        alternate: Some(alternate()),
        domain: "sip.lab.invalid".into(),
        target_domain: "asterisk-a.invalid".into(),
        max_transactions: 8,
    });
    assert!(e.enable_fork_media());
    let original = invite();
    let incoming = e.receive(original.clone(), caller(), 0);
    let (id, revision) = incoming
        .actions
        .iter()
        .find_map(|a| match a {
            Action::Route { id, revision, .. } => Some((*id, *revision)),
            _ => None,
        })
        .unwrap();
    let staged = e.complete_route(
        id,
        revision,
        RouteDecision::Redirect {
            uri: "sip:100@asterisk-a.invalid".into(),
        },
        1,
    );
    assert_eq!(e.quiescence_snapshot().fork_media_reservations, 2);
    assert!(sends(&staged, "INVITE", primary()).is_empty());
    assert!(sends(&staged, "INVITE", alternate()).is_empty());
    let offers = media(&staged, MediaPhase::Offer);
    assert_eq!(offers.len(), 1);
    let sent = complete(&mut e, &offers[0], Ok(sdp("10.2.0.12")), 2);
    let first = sends(&sent, "INVITE", primary());
    assert_eq!(first.len(), 1);
    let wire =
        String::from_utf8(first[0].local_response(302, "Moved Temporarily").unwrap()).unwrap();
    let moved = parse(
        wire.replace(
            "Content-Length: 0\r\n\r\n",
            "Contact: <sip:100@127.0.0.1:5071>\r\nContent-Length: 0\r\n\r\n",
        )
        .as_bytes(),
    );
    let result = e.receive(moved.clone(), primary(), 10).actions;
    assert_eq!(sends(&result, "ACK", primary()).len(), 1);
    assert!(sends(&result, "INVITE", alternate()).is_empty());
    let offers = media(&result, MediaPhase::Offer);
    assert_eq!(offers.len(), 1);
    assert_ne!(
        offers[0].relay_branch,
        media(&staged, MediaPhase::Offer)[0].relay_branch
    );
    (e, original, moved, offers[0].clone(), result)
}

#[test]
fn redirect_stages_one_alternate_offer_and_duplicate_does_not_relaunch() {
    let (mut e, _, moved, offer, _) = fixture();
    assert!(e.media_work_current(&offer, 10));
    assert_eq!(offer.sdp, sdp("10.2.0.4"));
    let duplicate = e.receive(moved, primary(), 11);
    assert_eq!(sends(&duplicate.actions, "ACK", primary()).len(), 1);
    assert!(media(&duplicate.actions, MediaPhase::Offer).is_empty());
    assert!(sends(&duplicate.actions, "INVITE", alternate()).is_empty());
    let sent = complete(&mut e, &offer, Ok(sdp("10.2.0.13")), 12);
    let next = sends(&sent, "INVITE", alternate());
    assert_eq!(next.len(), 1);
    assert!(
        matches!(next[0].start_line(), StartLine::Request { uri, .. } if uri == "sip:100@127.0.0.1:5071")
    );
    let wire = next[0].serialize();
    assert!(wire.ends_with(&sdp("10.2.0.13")));
    assert!(!wire.ends_with(&sdp("10.2.0.4")));
    assert!(complete(&mut e, &offer, Ok(sdp("10.2.0.13")), 13).is_empty());
}

#[test]
fn cancel_during_alternate_offer_fences_completion_and_cleans_reservations() {
    let (mut e, original, _, offer, prior) = fixture();
    let cancelled = e.receive(original.derive_cancel().unwrap(), caller(), 11);
    assert!(!e.media_work_current(&offer, 11));
    assert!(sends(&cancelled.actions, "INVITE", alternate()).is_empty());
    assert!(complete(&mut e, &offer, Ok(sdp("10.2.0.13")), 12).is_empty());
    let mut cleanups = media(&prior, MediaPhase::Delete);
    cleanups.extend(media(&cancelled.actions, MediaPhase::Delete));
    assert!(
        cleanups
            .iter()
            .any(|work| work.relay_branch == offer.relay_branch && work.seal_branch)
    );
    finish_cleanups(&mut e, cleanups);
}

#[test]
fn failed_alternate_offer_never_sends_and_is_cleaned() {
    let (mut e, _, _, offer, prior) = fixture();
    let failed = complete(&mut e, &offer, Err(()), 11);
    assert!(sends(&failed, "INVITE", alternate()).is_empty());
    assert!(!e.media_work_current(&offer, 11));
    assert!(complete(&mut e, &offer, Ok(sdp("10.2.0.13")), 12).is_empty());
    let mut cleanups = media(&prior, MediaPhase::Delete);
    cleanups.extend(media(&failed, MediaPhase::Delete));
    assert!(
        cleanups
            .iter()
            .any(|work| work.relay_branch == offer.relay_branch)
    );
    finish_cleanups(&mut e, cleanups);
}
