use ksip_sip::{Message, ParseLimits, StartLine};
use ksip_transaction::dialog_events::{EndReason, Kind};
use ksip_transaction::{Action, Config, Engine, MediaPhase, MediaWork, RouteDecision};
use std::net::SocketAddr;

const CALLER: &str = "127.0.0.1:5061";
const PEER: &str = "127.0.0.1:5070";
const TARGET: &str = "sip:100@asterisk-a.invalid";
const HOUR: u64 = 3_600_000;
const SDP: &[u8] = b"v=0\r\no=- 1 1 IN IP4 192.0.2.1\r\ns=KSIP\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\nm=audio 12000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=sendrecv\r\n";

fn addr(value: &str) -> SocketAddr {
    value.parse().unwrap()
}

fn parse(bytes: &[u8]) -> Message {
    Message::parse_datagram(bytes, &ParseLimits::default()).unwrap()
}

fn body(message: Message) -> Message {
    let text = String::from_utf8(message.serialize()).unwrap().replace(
        "Content-Length: 0\r\n\r\n",
        &format!(
            "Content-Type: application/sdp\r\nContent-Length: {}\r\n\r\n",
            SDP.len()
        ),
    );
    let mut bytes = text.into_bytes();
    bytes.extend_from_slice(SDP);
    parse(&bytes)
}

fn invite(delayed: bool) -> Message {
    let message = parse(b"INVITE sip:100@sip.lab.invalid SIP/2.0\r\nVia: SIP/2.0/UDP client.invalid:5061;branch=z9hG4bK-lifetime\r\nFrom: <sip:a@client.invalid>;tag=caller\r\nTo: <sip:100@sip.lab.invalid>\r\nCall-ID: media-lifetime\r\nCSeq: 1 INVITE\r\nMax-Forwards: 70\r\nContact: <sip:a@client.invalid>\r\nContent-Length: 0\r\n\r\n");
    if delayed { message } else { body(message) }
}

fn ack(tag: &str, delayed: bool, branch: &str) -> Message {
    let message = parse(format!("ACK {TARGET} SIP/2.0\r\nVia: SIP/2.0/UDP client.invalid:5061;branch={branch}\r\nFrom: <sip:a@client.invalid>;tag=caller\r\nTo: <sip:100@sip.lab.invalid>;tag={tag}\r\nCall-ID: media-lifetime\r\nCSeq: 1 ACK\r\nRoute: <sip:127.0.0.1:5060;lr>\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n").as_bytes());
    if delayed { body(message) } else { message }
}

fn ok(request: &Message, tag: Option<&str>) -> Message {
    let text = String::from_utf8(request.local_response(200, "OK").unwrap()).unwrap();
    let generated = parse(text.as_bytes())
        .transaction_fields()
        .unwrap()
        .to_tag
        .unwrap()
        .to_owned();
    let text = text
        .replace(
            &format!(";tag={generated}"),
            &format!(";tag={}", tag.unwrap_or(&generated)),
        )
        .replace(
            "Content-Length:",
            &format!("Contact: <{TARGET}>\r\nContent-Length:"),
        );
    body(parse(text.as_bytes()))
}

fn media(actions: &[Action], phase: MediaPhase) -> Vec<MediaWork> {
    actions
        .iter()
        .filter_map(|action| match action {
            Action::Media(work) if work.phase == phase => Some(work.clone()),
            _ => None,
        })
        .collect()
}

fn one_work(actions: &[Action], phase: MediaPhase) -> MediaWork {
    let work = media(actions, phase);
    assert_eq!(work.len(), 1);
    work.into_iter().next().unwrap()
}

fn complete(
    engine: &mut Engine,
    work: &MediaWork,
    result: Result<Vec<u8>, ()>,
    now: u64,
) -> Vec<Action> {
    engine.complete_media(
        work.id,
        work.revision,
        work.generation,
        work.phase,
        result,
        now,
    )
}

fn sent(actions: &[Action], peer: &str) -> Message {
    let messages: Vec<_> = actions
        .iter()
        .filter_map(|action| match action {
            Action::Send {
                peer: destination,
                bytes,
            } if *destination == addr(peer) => Some(parse(bytes)),
            _ => None,
        })
        .collect();
    assert_eq!(messages.len(), 1);
    messages.into_iter().next().unwrap()
}

fn engine(delayed: bool) -> Engine {
    let mut engine = Engine::new(Config {
        advertised: addr("127.0.0.1:5060"),
        trusted_ingress: addr(CALLER),
        upstream: addr(PEER),
        alternate: None,
        domain: "sip.lab.invalid".into(),
        target_domain: "asterisk-a.invalid".into(),
        max_transactions: 8,
    });
    assert!(engine.enable_dialog_events(8));
    engine.set_active_generation(7);
    assert!(if delayed {
        engine.enable_delayed_media()
    } else {
        engine.enable_media()
    });
    engine
}

fn route(engine: &mut Engine, delayed: bool) -> Vec<Action> {
    let outcome = engine.receive(invite(delayed), addr(CALLER), 0);
    let (id, revision) = outcome
        .actions
        .iter()
        .find_map(|action| match action {
            Action::Route { id, revision, .. } => Some((*id, *revision)),
            _ => None,
        })
        .unwrap();
    engine.complete_route(
        id,
        revision,
        RouteDecision::Relay { uri: TARGET.into() },
        10,
    )
}

struct Session {
    engine: Engine,
    response: Message,
    ack: Message,
    offer: MediaWork,
    answer: MediaWork,
    expires: u64,
    tag: String,
}

fn staged_answer(delayed: bool) -> Session {
    let mut engine = engine(delayed);
    let routed = route(&mut engine, delayed);
    let (offer, forwarded) = if delayed {
        let forwarded = sent(&routed, PEER);
        let response = ok(&forwarded, None);
        let staged = engine.receive(response, addr(PEER), 20);
        (one_work(&staged.actions, MediaPhase::Offer), forwarded)
    } else {
        let offer = one_work(&routed, MediaPhase::Offer);
        let emitted = complete(&mut engine, &offer, Ok(SDP.to_vec()), 11);
        (offer, sent(&emitted, PEER))
    };
    let response = ok(&forwarded, None);
    let tag = response
        .transaction_fields()
        .unwrap()
        .to_tag
        .unwrap()
        .to_owned();
    let acknowledgment = ack(&tag, delayed, "z9hG4bK-lifetime-ack");
    let answer = if delayed {
        let emitted = complete(&mut engine, &offer, Ok(SDP.to_vec()), 21);
        assert!(matches!(
            sent(&emitted, CALLER).start_line(),
            StartLine::Response { status: 200, .. }
        ));
        let staged = engine.receive(acknowledgment.clone(), addr(CALLER), 22);
        one_work(&staged.actions, MediaPhase::Answer)
    } else {
        let staged = engine.receive(response.clone(), addr(PEER), 20);
        one_work(&staged.actions, MediaPhase::Answer)
    };
    assert_eq!(engine.quiescence_snapshot().dialogs, 1);
    assert_eq!(engine.quiescence_snapshot().pending_media, 1);
    Session {
        engine,
        response,
        ack: acknowledgment,
        offer,
        answer,
        expires: HOUR + if delayed { 23 } else { 20 },
        tag,
    }
}

fn confirmed(delayed: bool) -> Session {
    let mut session = staged_answer(delayed);
    let emitted = complete(
        &mut session.engine,
        &session.answer,
        Ok(SDP.to_vec()),
        if delayed { 23 } else { 21 },
    );
    let message = sent(&emitted, if delayed { PEER } else { CALLER });
    if delayed {
        assert!(
            matches!(message.start_line(), StartLine::Request { method, .. } if method == "ACK")
        );
    } else {
        assert!(matches!(
            message.start_line(),
            StartLine::Response { status: 200, .. }
        ));
        let outcome = session
            .engine
            .receive(session.ack.clone(), addr(CALLER), 22);
        assert!(
            matches!(sent(&outcome.actions, PEER).start_line(), StartLine::Request { method, .. } if method == "ACK")
        );
    }
    session
}

fn expiry_without_bye(delayed: bool) {
    for expire_on_ingress in [false, true] {
        let mut session = confirmed(delayed);
        let confirmed = session.engine.drain_dialog_events().unwrap();
        assert_eq!(confirmed.events.len(), 1);
        assert_eq!(confirmed.events[0].kind, Kind::Confirmed);
        let dialog = confirmed.events[0].id;
        session.engine.set_active_generation(8);
        assert!(session.engine.tick(40_000).is_empty());
        assert!(
            session
                .engine
                .transaction_generation(session.offer.id)
                .is_none()
        );
        assert_eq!(session.engine.quiescence_snapshot().transactions, 0);
        assert_eq!(session.engine.quiescence_snapshot().dialogs, 1);
        assert_eq!(session.engine.live_generations(), vec![7]);
        assert_eq!(session.engine.next_deadline(), Some(session.expires));
        assert!(session.engine.tick(session.expires - 1).is_empty());
        assert_eq!(
            session.engine.dialog_event_snapshot().unwrap().active.len(),
            1
        );
        assert!(session.engine.transaction_or_dialog_live(
            session.offer.id,
            7,
            session.expires - 1
        ));
        assert!(
            session
                .engine
                .drain_dialog_events()
                .unwrap()
                .events
                .is_empty()
        );

        let actions = if expire_on_ingress {
            session
                .engine
                .receive(session.response.clone(), addr(PEER), session.expires)
                .actions
        } else {
            session.engine.tick(session.expires)
        };
        assert_eq!(
            actions.len(),
            1,
            "expiry must only clean media, without generating SIP BYE"
        );
        let delete = one_work(&actions, MediaPhase::Delete);
        assert_eq!(delete.id, session.offer.id);
        assert_eq!(delete.generation, 7);
        assert_eq!(delete.call_id, session.offer.call_id);
        assert_eq!(delete.relay_branch, session.offer.relay_branch);
        assert!(delete.sdp.is_empty());
        assert_eq!(
            delete.from_tag,
            if delayed {
                session.tag.as_str()
            } else {
                "caller"
            }
        );
        assert_eq!(
            delete.to_tag.as_deref(),
            Some(if delayed {
                "caller"
            } else {
                session.tag.as_str()
            })
        );
        assert!(session.engine.quiescence_snapshot().is_quiescent());
        assert_eq!(session.engine.next_deadline(), None);
        assert!(session.engine.live_generations().is_empty());
        let ended = session.engine.drain_dialog_events().unwrap();
        assert_eq!(ended.events.len(), 1);
        assert_eq!(ended.events[0].id, dialog);
        assert_eq!(ended.events[0].kind, Kind::Ended(EndReason::Expired));
        assert_eq!(ended.events[0].at_ms, session.expires);
        assert_eq!(ended.events[0].generation, 7);
        assert!(!ended.gap);

        for now in [session.expires, session.expires + 1, session.expires + HOUR] {
            assert!(session.engine.tick(now).is_empty());
            assert!(
                complete(&mut session.engine, &session.offer, Ok(SDP.to_vec()), now).is_empty()
            );
            assert!(complete(&mut session.engine, &session.answer, Err(()), now).is_empty());
            assert!(complete(&mut session.engine, &delete, Ok(Vec::new()), now).is_empty());
            assert!(
                session
                    .engine
                    .receive(session.response.clone(), addr(PEER), now)
                    .actions
                    .is_empty()
            );
            assert!(
                session
                    .engine
                    .receive(session.ack.clone(), addr(CALLER), now)
                    .actions
                    .is_empty()
            );
            assert!(session.engine.quiescence_snapshot().is_quiescent());
            assert!(
                session
                    .engine
                    .drain_dialog_events()
                    .unwrap()
                    .events
                    .is_empty()
            );
        }
    }
}

#[test]
fn confirmed_udp_media_dialog_expires_once_after_one_hour_without_bye() {
    expiry_without_bye(false);
}

#[test]
fn confirmed_delayed_offer_dialog_expires_once_after_one_hour_without_bye() {
    expiry_without_bye(true);
}

#[test]
fn lost_delayed_ack_answer_times_out_once_without_exposing_sdp_or_replaying_effects() {
    let mut session = staged_answer(true);
    assert!(session.engine.media_work_current(&session.answer, 2021));
    assert_eq!(session.engine.next_deadline(), Some(2022));
    assert!(session.engine.tick(2021).is_empty());
    let timeout = session.engine.tick(2022);
    assert_eq!(timeout.len(), 2);
    assert!(timeout.iter().any(|action| matches!(action, Action::MediaFailure { id, phase: MediaPhase::Answer, .. } if *id == session.answer.id)));
    let delete = one_work(&timeout, MediaPhase::Delete);
    assert_eq!(delete.relay_branch, session.offer.relay_branch);
    assert_eq!(delete.from_tag, session.tag);
    assert_eq!(delete.to_tag, None);
    assert_eq!(session.engine.quiescence_snapshot().dialogs, 0);
    assert_eq!(session.engine.quiescence_snapshot().pending_media, 0);
    assert!(
        session
            .engine
            .dialog_event_snapshot()
            .unwrap()
            .active
            .is_empty()
    );
    assert!(
        session
            .engine
            .drain_dialog_events()
            .unwrap()
            .events
            .is_empty()
    );
    assert!(!session.engine.media_work_current(&session.answer, 2022));
    for now in [2022, 2023, 40_000, HOUR + 23] {
        assert!(session.engine.tick(now).is_empty());
        assert!(complete(&mut session.engine, &session.answer, Ok(SDP.to_vec()), now).is_empty());
        assert!(complete(&mut session.engine, &session.offer, Ok(SDP.to_vec()), now).is_empty());
        assert!(
            session
                .engine
                .receive(session.ack.clone(), addr(CALLER), now)
                .actions
                .is_empty()
        );
        assert!(
            session
                .engine
                .receive(session.response.clone(), addr(PEER), now)
                .actions
                .is_empty()
        );
    }
    assert!(session.engine.quiescence_snapshot().is_quiescent());
}

#[test]
fn successful_offer_followed_by_locally_unsent_invite_cleans_once_after_retention() {
    let mut engine = engine(false);
    let staged = route(&mut engine, false);
    let offer = one_work(&staged, MediaPhase::Offer);
    let emitted = complete(&mut engine, &offer, Ok(SDP.to_vec()), 11);
    let forwarded = sent(&emitted, PEER);
    assert!(engine.dispatch_branch_active(offer.id));
    let failed = engine.dispatch_first_send_failed(offer.id, 12);
    assert_eq!(failed.len(), 1);
    let unavailable = sent(&failed, CALLER);
    assert!(matches!(
        unavailable.start_line(),
        StartLine::Response { status: 503, .. }
    ));
    assert!(!engine.dispatch_branch_active(offer.id));
    let tag = unavailable.transaction_fields().unwrap().to_tag.unwrap();
    assert!(
        engine
            .receive(ack(tag, false, "z9hG4bK-lifetime"), addr(CALLER), 13)
            .actions
            .is_empty()
    );
    let retransmission = engine.receive(invite(false), addr(CALLER), 14);
    assert_eq!(retransmission.actions.len(), 1);
    assert_eq!(sent(&retransmission.actions, CALLER), unavailable);
    assert!(engine.dispatch_first_send_failed(offer.id, 15).is_empty());
    assert!(complete(&mut engine, &offer, Ok(SDP.to_vec()), 15).is_empty());
    assert_eq!(engine.next_deadline(), Some(32_012));
    assert!(engine.tick(32_011).is_empty());
    let cleanup = engine.tick(32_012);
    assert_eq!(cleanup.len(), 1);
    let delete = one_work(&cleanup, MediaPhase::Delete);
    assert_eq!(delete.id, offer.id);
    assert_eq!(delete.relay_branch, offer.relay_branch);
    assert_eq!(delete.generation, offer.generation);
    assert!(engine.quiescence_snapshot().is_quiescent());
    for now in [32_012, 32_013, HOUR] {
        assert!(engine.tick(now).is_empty());
        assert!(complete(&mut engine, &offer, Ok(SDP.to_vec()), now).is_empty());
        assert!(complete(&mut engine, &delete, Ok(Vec::new()), now).is_empty());
        assert!(
            engine
                .receive(ok(&forwarded, None), addr(PEER), now)
                .actions
                .is_empty()
        );
    }
    assert!(engine.drain_dialog_events().unwrap().events.is_empty());
}

#[test]
fn forked_confirmed_media_dialogs_expire_independently_and_release_exact_cleanup_tickets() {
    let mut engine = Engine::new(Config {
        advertised: addr("127.0.0.1:5060"),
        trusted_ingress: addr(CALLER),
        upstream: addr(PEER),
        alternate: Some(addr("127.0.0.1:5071")),
        domain: "sip.lab.invalid".into(),
        target_domain: "asterisk-a.invalid".into(),
        max_transactions: 8,
    });
    assert!(engine.enable_fork_media());
    assert!(engine.enable_dialog_events(8));
    engine.set_active_generation(7);
    let initial = engine.receive(invite(false), addr(CALLER), 0);
    let (id, revision) = initial
        .actions
        .iter()
        .find_map(|action| match action {
            Action::Route { id, revision, .. } => Some((*id, *revision)),
            _ => None,
        })
        .unwrap();
    let staged = engine.complete_route(
        id,
        revision,
        RouteDecision::Fork {
            uri: TARGET.into(),
            parallel: true,
        },
        10,
    );
    let offers = media(&staged, MediaPhase::Offer);
    assert_eq!(offers.len(), 2);
    let mut legs = Vec::new();
    for offer in &offers {
        let emitted = complete(&mut engine, offer, Ok(SDP.to_vec()), 11);
        let [Action::Send { peer, bytes }] = emitted.as_slice() else {
            panic!("expected one INVITE")
        };
        legs.push((*peer, parse(bytes)));
    }
    let mut responses = Vec::new();
    let mut answers = Vec::new();
    for (index, (peer, forwarded)) in legs.iter().enumerate() {
        let response = ok(forwarded, Some(if index == 0 { "first" } else { "second" }));
        let staged = engine.receive(response.clone(), *peer, 20 + 10 * index as u64);
        answers.push(one_work(&staged.actions, MediaPhase::Answer));
        responses.push(response);
    }
    for (index, answer) in answers.iter().enumerate() {
        let emitted = complete(&mut engine, answer, Ok(SDP.to_vec()), 31 + index as u64);
        assert!(matches!(
            sent(&emitted, CALLER).start_line(),
            StartLine::Response { status: 200, .. }
        ));
    }
    let events = engine.drain_dialog_events().unwrap();
    assert_eq!(events.events.len(), 2);
    assert!(
        events
            .events
            .iter()
            .all(|event| event.kind == Kind::Confirmed)
    );
    assert!(engine.tick(40_000).is_empty());
    assert_eq!(engine.quiescence_snapshot().transactions, 0);
    assert_eq!(engine.quiescence_snapshot().dialogs, 2);
    assert_eq!(engine.quiescence_snapshot().fork_media_reservations, 2);
    assert_eq!(engine.next_deadline(), Some(HOUR + 20));

    for index in 0..2 {
        let expires = HOUR + 20 + 10 * index as u64;
        assert!(engine.tick(expires - 1).is_empty());
        let expired = engine.tick(expires);
        assert_eq!(expired.len(), 1);
        let tagged = one_work(&expired, MediaPhase::Delete);
        assert_eq!(
            tagged.to_tag.as_deref(),
            Some(if index == 0 { "first" } else { "second" })
        );
        assert_eq!(tagged.relay_branch, offers[index].relay_branch);
        assert!(engine.fork_media_cleanup_current(&tagged));
        assert_eq!(engine.quiescence_snapshot().dialogs, 1 - index);
        assert!(engine.tick(expires).is_empty());
        assert!(
            engine
                .receive(responses[index].clone(), legs[index].0, expires)
                .actions
                .is_empty()
        );
        assert!(complete(&mut engine, &answers[index], Ok(SDP.to_vec()), expires).is_empty());
        let actions = complete(&mut engine, &tagged, Ok(Vec::new()), expires);
        assert!(!engine.fork_media_cleanup_current(&tagged));
        assert_eq!(actions.len(), 1);
        let base = one_work(&actions, MediaPhase::Delete);
        assert_eq!(base.to_tag, None);
        assert_eq!(base.relay_branch, tagged.relay_branch);
        assert!(engine.fork_media_cleanup_current(&base));
        assert!(complete(&mut engine, &base, Ok(Vec::new()), expires).is_empty());
        assert!(!engine.fork_media_cleanup_current(&base));
        assert!(complete(&mut engine, &tagged, Ok(Vec::new()), expires).is_empty());
        assert!(complete(&mut engine, &base, Ok(Vec::new()), expires).is_empty());
        assert_eq!(
            engine.quiescence_snapshot().fork_media_reservations,
            1 - index
        );
        let ended = engine.drain_dialog_events().unwrap();
        assert_eq!(ended.events.len(), 1);
        assert_eq!(ended.events[0].id, events.events[index].id);
        assert_eq!(ended.events[0].kind, Kind::Ended(EndReason::Expired));
        assert_eq!(ended.events[0].at_ms, expires);
        assert!(!ended.gap);
        assert_eq!(
            engine.next_deadline(),
            if index == 0 { Some(HOUR + 30) } else { None }
        );
    }
    assert!(engine.quiescence_snapshot().is_quiescent());
    assert!(engine.tick(HOUR * 2).is_empty());
    assert!(engine.drain_dialog_events().unwrap().events.is_empty());
}
