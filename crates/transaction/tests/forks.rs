use ksip_sip::{Message, ParseLimits, StartLine};
use ksip_transaction::{Action, Config, Engine, RouteDecision};
use std::net::SocketAddr;
fn addr(s: &str) -> SocketAddr {
    s.parse().unwrap()
}
fn ingress() -> SocketAddr {
    addr("127.0.0.1:5061")
}
fn first() -> SocketAddr {
    addr("127.0.0.1:5070")
}
fn second() -> SocketAddr {
    addr("127.0.0.1:5071")
}
fn engine() -> Engine {
    Engine::new(Config {
        advertised: addr("127.0.0.1:5060"),
        trusted_ingress: ingress(),
        upstream: first(),
        alternate: Some(second()),
        domain: "sip.lab.invalid".into(),
        target_domain: "asterisk-a.invalid".into(),
        max_transactions: 8,
    })
}
fn msg(s: &str) -> Message {
    Message::parse_datagram(s.as_bytes(), &ParseLimits::default()).unwrap()
}
fn invite(user: &str) -> Message {
    msg(&format!(
        "INVITE sip:{user}@sip.lab.invalid SIP/2.0\r\nVia: SIP/2.0/UDP client.invalid:5061;branch=z9hG4bK-fork\r\nFrom: <sip:a@client.invalid>;tag=caller\r\nTo: <sip:{user}@sip.lab.invalid>\r\nCall-ID: fork1\r\nCSeq: 1 INVITE\r\nMax-Forwards: 70\r\nContact: <sip:a@client.invalid>\r\nContent-Length: 0\r\n\r\n"
    ))
}
fn sent(action: &Action) -> Option<(SocketAddr, Message)> {
    match action {
        Action::Send { peer, bytes } => Some((
            *peer,
            Message::parse_datagram(bytes, &ParseLimits::default()).unwrap(),
        )),
        _ => None,
    }
}
fn requests(actions: &[Action], method: &str) -> Vec<(SocketAddr, Message)> {
    actions
        .iter()
        .filter_map(sent)
        .filter(
            |(_, m)| matches!(m.start_line(), StartLine::Request { method: m, .. } if m == method),
        )
        .collect()
}
fn statuses(actions: &[Action]) -> Vec<(SocketAddr, u16)> {
    actions
        .iter()
        .filter_map(sent)
        .filter_map(|(peer, m)| match m.start_line() {
            StartLine::Response { status, .. } => Some((peer, *status)),
            _ => None,
        })
        .collect()
}
fn begin(e: &mut Engine, user: &str, parallel: bool) -> Vec<(SocketAddr, Message)> {
    let out = e.receive(invite(user), ingress(), 0);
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
        RouteDecision::Fork {
            uri: format!("sip:{user}@asterisk-a.invalid"),
            parallel,
        },
        1,
    );
    requests(&actions, "INVITE")
}
fn response(req: &Message, status: u16, reason: &str, tag: &str, contact: &str) -> Message {
    let wire = String::from_utf8(req.local_response(status, reason).unwrap()).unwrap();
    let parsed = msg(&wire);
    let current = parsed
        .transaction_fields()
        .unwrap()
        .to_tag
        .map(str::to_owned);
    let wire = if let Some(old) = current {
        wire.replace(&format!(";tag={old}"), &format!(";tag={tag}"))
    } else {
        wire
    };
    msg(&wire.replace(
        "Content-Length:",
        &format!("Contact: <{contact}>\r\nContent-Length:"),
    ))
}

#[test]
fn media_and_fork_are_denied_before_any_branch_or_media_effect() {
    assert!(!engine().enable_media());
    let mut e = Engine::new(Config {
        advertised: addr("127.0.0.1:5060"),
        trusted_ingress: ingress(),
        upstream: first(),
        alternate: None,
        domain: "sip.lab.invalid".into(),
        target_domain: "asterisk-a.invalid".into(),
        max_transactions: 8,
    });
    assert!(e.enable_media());
    let out = e.receive(invite("111"), ingress(), 0);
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
        RouteDecision::Fork {
            uri: "sip:111@asterisk-a.invalid".into(),
            parallel: true,
        },
        1,
    );
    assert_eq!(statuses(&actions), vec![(ingress(), 403)]);
    assert!(requests(&actions, "INVITE").is_empty());
    assert!(
        !actions
            .iter()
            .any(|action| matches!(action, Action::Media(_)))
    );
}

#[test]
fn serial_503_advances_once_with_distinct_branch_and_ack() {
    let mut e = engine();
    let legs = begin(&mut e, "110", false);
    assert_eq!(legs.len(), 1);
    assert_eq!(legs[0].0, first());
    let unavailable = response(
        &legs[0].1,
        503,
        "Service Unavailable",
        "a",
        "sip:110@asterisk-a.invalid",
    );
    let result = e.receive(unavailable.clone(), first(), 10);
    assert!(statuses(&result.actions).is_empty());
    assert_eq!(requests(&result.actions, "ACK").len(), 1);
    let next = requests(&result.actions, "INVITE");
    assert_eq!(next.len(), 1);
    assert_eq!(next[0].0, second());
    assert_ne!(
        legs[0].1.transaction_fields().unwrap().via.branch,
        next[0].1.transaction_fields().unwrap().via.branch
    );
    let duplicate = e.receive(unavailable, first(), 11);
    assert!(requests(&duplicate.actions, "INVITE").is_empty());
}

#[test]
fn serial_403_and_timeout_do_not_retry() {
    let mut e = engine();
    let legs = begin(&mut e, "110", false);
    let denied = e.receive(
        response(
            &legs[0].1,
            403,
            "Forbidden",
            "a",
            "sip:110@asterisk-a.invalid",
        ),
        first(),
        10,
    );
    assert!(requests(&denied.actions, "INVITE").is_empty());
    assert_eq!(statuses(&denied.actions), vec![(ingress(), 403)]);
    let mut e = engine();
    let _ = begin(&mut e, "110", false);
    let timeout = e.tick(32_000);
    assert!(
        requests(&timeout, "INVITE")
            .iter()
            .all(|(peer, _)| *peer != second())
    );
    assert!(statuses(&timeout).iter().any(|(_, code)| *code == 408));
}

#[test]
fn parallel_branches_are_distinct_and_all_negative_aggregates_once() {
    let mut e = engine();
    let legs = begin(&mut e, "111", true);
    assert_eq!(legs.len(), 2);
    assert_ne!(legs[0].0, legs[1].0);
    assert_ne!(
        legs[0].1.transaction_fields().unwrap().via.branch,
        legs[1].1.transaction_fields().unwrap().via.branch
    );
    let a = e.receive(
        response(&legs[0].1, 486, "Busy Here", "a", "sip:111@a.invalid"),
        legs[0].0,
        10,
    );
    assert_eq!(requests(&a.actions, "ACK").len(), 1);
    assert!(statuses(&a.actions).is_empty());
    let b = e.receive(
        response(&legs[1].1, 404, "Not Found", "b", "sip:111@b.invalid"),
        legs[1].0,
        11,
    );
    assert_eq!(requests(&b.actions, "ACK").len(), 1);
    assert_eq!(statuses(&b.actions).len(), 1);
    assert_eq!(statuses(&b.actions)[0].0, ingress());
}

#[test]
fn parallel_two_successes_remain_distinct_and_forwarded() {
    let mut e = engine();
    let legs = begin(&mut e, "111", true);
    assert_eq!(legs.len(), 2);
    for (index, (peer, req)) in legs.iter().enumerate() {
        let tag = if index == 0 { "a" } else { "b" };
        let contact = if index == 0 {
            "sip:111@a.invalid"
        } else {
            "sip:111@b.invalid"
        };
        let out = e.receive(
            response(req, 200, "OK", tag, contact),
            *peer,
            10 + index as u64,
        );
        assert_eq!(statuses(&out.actions), vec![(ingress(), 200)]);
    }
}

fn dialog_ack(tag: &str, target: &str) -> Message {
    msg(&format!(
        "ACK {target} SIP/2.0\r\nVia: SIP/2.0/UDP client.invalid:5061;branch=z9hG4bK-ack-{tag}\r\nFrom: <sip:a@client.invalid>;tag=caller\r\nTo: <sip:111@sip.lab.invalid>;tag={tag}\r\nCall-ID: fork1\r\nCSeq: 1 ACK\r\nRoute: <sip:127.0.0.1:5060;lr>\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n"
    ))
}

#[test]
fn parallel_accepted_dialogs_pin_each_contact_and_leg() {
    let mut e = engine();
    let legs = begin(&mut e, "111", true);
    assert_eq!(legs.len(), 2);
    for (index, (peer, req)) in legs.iter().enumerate() {
        let tag = if index == 0 { "a" } else { "b" };
        let contact = if index == 0 {
            "sip:111@a.invalid"
        } else {
            "sip:111@b.invalid"
        };
        assert_eq!(
            statuses(
                &e.receive(
                    response(req, 200, "OK", tag, contact),
                    *peer,
                    10 + index as u64
                )
                .actions
            ),
            vec![(ingress(), 200)]
        );
    }
    for (index, (peer, _)) in legs.iter().enumerate() {
        let tag = if index == 0 { "a" } else { "b" };
        let contact = if index == 0 {
            "sip:111@a.invalid"
        } else {
            "sip:111@b.invalid"
        };
        let out = e.receive(dialog_ack(tag, contact), ingress(), 20 + index as u64);
        let sends = requests(&out.actions, "ACK");
        assert_eq!(sends.len(), 1);
        assert_eq!(sends[0].0, *peer);
    }
}

#[test]
fn distinct_success_tags_on_one_fork_branch_keep_both_ack_targets() {
    let mut e = engine();
    let legs = begin(&mut e, "111", true);
    let (peer, request) = &legs[0];
    for (index, (tag, target)) in [
        ("first", "sip:111@a.invalid"),
        ("late", "sip:111@b.invalid"),
    ]
    .iter()
    .enumerate()
    {
        let result = e.receive(
            response(request, 200, "OK", tag, target),
            *peer,
            10 + index as u64,
        );
        assert_eq!(statuses(&result.actions), vec![(ingress(), 200)]);
    }
    for (index, (tag, target)) in [
        ("first", "sip:111@a.invalid"),
        ("late", "sip:111@b.invalid"),
    ]
    .iter()
    .enumerate()
    {
        let result = e.receive(dialog_ack(tag, target), ingress(), 20 + index as u64);
        let ack = requests(&result.actions, "ACK");
        assert_eq!(ack.len(), 1);
        assert_eq!(ack[0].0, *peer);
        assert!(
            matches!(ack[0].1.start_line(), StartLine::Request { uri, .. } if uri.as_str() == *target)
        );
    }
}

#[test]
fn late_success_after_cancel_and_negative_final_keeps_ack_route() {
    let mut e = engine();
    let legs = begin(&mut e, "111", true);
    let (peer, request) = &legs[0];
    e.receive(
        response(request, 180, "Ringing", "early", "sip:111@a.invalid"),
        *peer,
        2,
    );
    let cancelled = e.receive(invite("111").derive_cancel().unwrap(), ingress(), 3);
    assert_eq!(requests(&cancelled.actions, "CANCEL").len(), 1);
    let negative = e.receive(
        response(
            request,
            487,
            "Request Terminated",
            "early",
            "sip:111@a.invalid",
        ),
        *peer,
        4,
    );
    assert_eq!(requests(&negative.actions, "ACK").len(), 1);
    let late = e.receive(
        response(request, 200, "OK", "late", "sip:111@late.invalid"),
        *peer,
        5,
    );
    assert_eq!(statuses(&late.actions), vec![(ingress(), 200)]);
    let ack = e.receive(dialog_ack("late", "sip:111@late.invalid"), ingress(), 6);
    let sent = requests(&ack.actions, "ACK");
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].0, *peer);
    assert!(
        matches!(sent[0].1.start_line(), StartLine::Request { uri, .. } if uri == "sip:111@late.invalid")
    );
}

#[test]
fn parallel_cancel_waits_for_each_branch_provisional() {
    let mut e = engine();
    let legs = begin(&mut e, "111", true);
    assert_eq!(legs.len(), 2);
    let cancel = invite("111").derive_cancel().unwrap();
    let out = e.receive(cancel, ingress(), 2);
    assert_eq!(statuses(&out.actions), vec![(ingress(), 200)]);
    assert!(requests(&out.actions, "CANCEL").is_empty());
    for (index, (peer, req)) in legs.iter().enumerate() {
        let out = e.receive(
            response(
                req,
                180,
                "Ringing",
                if index == 0 { "a" } else { "b" },
                "sip:111@a.invalid",
            ),
            *peer,
            10 + index as u64,
        );
        let sends = requests(&out.actions, "CANCEL");
        assert_eq!(sends.len(), 1);
        assert_eq!(sends[0].0, *peer);
    }
}

#[test]
fn parallel_cancel_deadlines_start_independently_when_each_branch_is_cancelled() {
    let mut e = engine();
    let legs = begin(&mut e, "111", true);
    let early = e.receive(invite("111").derive_cancel().unwrap(), ingress(), 2);
    assert_eq!(statuses(&early.actions), vec![(ingress(), 200)]);
    assert!(requests(&early.actions, "CANCEL").is_empty());

    let first_provisional = e.receive(
        response(&legs[0].1, 180, "Ringing", "a", "sip:111@a.invalid"),
        legs[0].0,
        10,
    );
    assert_eq!(statuses(&first_provisional.actions), vec![(ingress(), 180)]);
    let first_cancel = requests(&first_provisional.actions, "CANCEL");
    assert_eq!(first_cancel.len(), 1);
    assert_eq!(first_cancel[0].0, legs[0].0);

    let second_provisional = e.receive(
        response(
            &legs[1].1,
            183,
            "Session Progress",
            "b",
            "sip:111@b.invalid",
        ),
        legs[1].0,
        10_010,
    );
    let second_cancel = requests(&second_provisional.actions, "CANCEL");
    assert_eq!(second_cancel.len(), 1);
    assert_eq!(second_cancel[0].0, legs[1].0);
    e.receive(
        response(&first_cancel[0].1, 200, "OK", "a", "sip:111@a.invalid"),
        legs[0].0,
        10_011,
    );
    e.receive(
        response(&second_cancel[0].1, 200, "OK", "b", "sip:111@b.invalid"),
        legs[1].0,
        10_012,
    );
    e.receive(
        response(
            &legs[0].1,
            183,
            "Session Progress",
            "a",
            "sip:111@a.invalid",
        ),
        legs[0].0,
        30_000,
    );
    e.receive(
        response(&legs[1].1, 180, "Ringing", "b", "sip:111@b.invalid"),
        legs[1].0,
        32_009,
    );
    assert!(statuses(&e.tick(32_009)).is_empty());
    assert!(statuses(&e.tick(32_010)).is_empty());
    assert!(statuses(&e.tick(42_009)).is_empty());
    assert_eq!(statuses(&e.tick(42_010)), vec![(ingress(), 408)]);
}

#[test]
fn parallel_global_6xx_final_cancels_provisional_sibling() {
    let mut e = engine();
    let legs = begin(&mut e, "111", true);
    assert_eq!(legs.len(), 2);
    let provisional = e.receive(
        response(&legs[1].1, 180, "Ringing", "b", "sip:111@b.invalid"),
        legs[1].0,
        5,
    );
    assert_eq!(statuses(&provisional.actions), vec![(ingress(), 180)]);
    let result = e.receive(
        response(&legs[0].1, 603, "Decline", "a", "sip:111@a.invalid"),
        legs[0].0,
        10,
    );
    assert!(statuses(&result.actions).is_empty());
    assert_eq!(requests(&result.actions, "ACK").len(), 1);
    let cancels = requests(&result.actions, "CANCEL");
    assert_eq!(cancels.len(), 1);
    assert_eq!(cancels[0].0, legs[1].0);
    let final_b = e.receive(
        response(
            &legs[1].1,
            487,
            "Request Terminated",
            "b",
            "sip:111@b.invalid",
        ),
        legs[1].0,
        11,
    );
    assert_eq!(requests(&final_b.actions, "ACK").len(), 1);
    assert_eq!(statuses(&final_b.actions), vec![(ingress(), 603)]);
}

#[test]
fn serial_retry_cancels_active_alternate_and_acks_its_final() {
    let mut e = engine();
    let primary = begin(&mut e, "110", false);
    let unavailable = e.receive(
        response(
            &primary[0].1,
            503,
            "Service Unavailable",
            "primary",
            "sip:110@a.invalid",
        ),
        first(),
        10,
    );
    assert_eq!(requests(&unavailable.actions, "ACK").len(), 1);
    let alternate = requests(&unavailable.actions, "INVITE");
    assert_eq!(alternate.len(), 1);
    assert_eq!(alternate[0].0, second());
    let ringing = e.receive(
        response(
            &alternate[0].1,
            180,
            "Ringing",
            "alternate",
            "sip:110@b.invalid",
        ),
        second(),
        11,
    );
    assert_eq!(statuses(&ringing.actions), vec![(ingress(), 180)]);
    let cancelled = e.receive(invite("110").derive_cancel().unwrap(), ingress(), 12);
    assert_eq!(statuses(&cancelled.actions), vec![(ingress(), 200)]);
    let cancel = requests(&cancelled.actions, "CANCEL");
    assert_eq!(cancel.len(), 1);
    assert_eq!(cancel[0].0, second());
    let final_response = e.receive(
        response(
            &alternate[0].1,
            487,
            "Request Terminated",
            "alternate",
            "sip:110@b.invalid",
        ),
        second(),
        13,
    );
    let ack = requests(&final_response.actions, "ACK");
    assert_eq!(ack.len(), 1);
    assert_eq!(ack[0].0, second());
    assert_eq!(statuses(&final_response.actions), vec![(ingress(), 487)]);
}

#[test]
fn parallel_2xx_crossing_global_6xx_cancel_wins() {
    let mut e = engine();
    let legs = begin(&mut e, "111", true);
    e.receive(
        response(&legs[1].1, 180, "Ringing", "b", "sip:111@b.invalid"),
        legs[1].0,
        5,
    );
    let decline = e.receive(
        response(&legs[0].1, 603, "Decline", "a", "sip:111@a.invalid"),
        legs[0].0,
        10,
    );
    assert!(statuses(&decline.actions).is_empty());
    assert_eq!(requests(&decline.actions, "CANCEL").len(), 1);
    let ok = e.receive(
        response(&legs[1].1, 200, "OK", "b", "sip:111@b.invalid"),
        legs[1].0,
        11,
    );
    assert_eq!(statuses(&ok.actions), vec![(ingress(), 200)]);
}

#[test]
fn fork_target_must_match_original_user_and_approved_domain() {
    for uri in ["sip:112@asterisk-a.invalid", "sip:110@other.invalid"] {
        let mut e = engine();
        let out = e.receive(invite("110"), ingress(), 0);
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
            RouteDecision::Fork {
                uri: uri.into(),
                parallel: true,
            },
            1,
        );
        assert!(requests(&actions, "INVITE").is_empty());
        assert_eq!(statuses(&actions), vec![(ingress(), 403)]);
    }
}

#[test]
fn parallel_global_6xx_waits_to_cancel_pending_branch_until_provisional() {
    let mut e = engine();
    let legs = begin(&mut e, "111", true);
    let decline = e.receive(
        response(&legs[0].1, 603, "Decline", "a", "sip:111@a.invalid"),
        legs[0].0,
        10,
    );
    assert!(statuses(&decline.actions).is_empty());
    assert!(requests(&decline.actions, "CANCEL").is_empty());
    let ringing = e.receive(
        response(&legs[1].1, 180, "Ringing", "b", "sip:111@b.invalid"),
        legs[1].0,
        11,
    );
    let cancels = requests(&ringing.actions, "CANCEL");
    assert_eq!(cancels.len(), 1);
    assert_eq!(cancels[0].0, legs[1].0);
    let terminated = e.receive(
        response(
            &legs[1].1,
            487,
            "Request Terminated",
            "b",
            "sip:111@b.invalid",
        ),
        legs[1].0,
        12,
    );
    assert_eq!(statuses(&terminated.actions), vec![(ingress(), 603)]);
}
