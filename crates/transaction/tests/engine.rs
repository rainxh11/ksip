use ksip_sip::{Message, ParseLimits};
use ksip_transaction::{Action, Config, Engine, RouteDecision, TransactionId};
use std::net::SocketAddr;
fn addr(s: &str) -> SocketAddr {
    s.parse().unwrap()
}
fn engine() -> Engine {
    engine_with_limit(8)
}
fn engine_with_limit(limit: usize) -> Engine {
    Engine::new(Config {
        advertised: addr("127.0.0.1:5060"),
        trusted_ingress: addr("127.0.0.1:5061"),
        upstream: addr("127.0.0.1:5070"),
        alternate: None,
        domain: "sip.lab.invalid".into(),
        target_domain: "asterisk-a.invalid".into(),
        max_transactions: limit,
    })
}
fn msg(s: &str) -> Message {
    Message::parse_datagram(s.as_bytes(), &ParseLimits::default()).unwrap()
}
fn invite() -> Message {
    msg(
        "INVITE sip:100@sip.lab.invalid SIP/2.0\r\nVia: SIP/2.0/UDP client.invalid:5061;branch=z9hG4bK-client\r\nFrom: <sip:a@client.invalid>;tag=caller\r\nTo: <sip:100@sip.lab.invalid>\r\nCall-ID: c1\r\nCSeq: 1 INVITE\r\nMax-Forwards: 70\r\nContact: <sip:a@client.invalid>\r\nContent-Length: 0\r\n\r\n",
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
fn route(engine: &mut Engine) -> (TransactionId, u64, Message) {
    let outcome = engine.receive(invite(), addr("127.0.0.1:5061"), 0);
    assert!(outcome.handled);
    let (id, revision) = outcome
        .actions
        .iter()
        .find_map(|a| match a {
            Action::Route { id, revision, .. } => Some((*id, *revision)),
            _ => None,
        })
        .unwrap();
    let out = engine.complete_route(
        id,
        revision,
        RouteDecision::Relay {
            uri: "sip:100@asterisk-a.invalid".into(),
        },
        10,
    );
    assert_eq!(out.len(), 1);
    let (peer, fwd) = sent(&out[0]);
    assert_eq!(peer, addr("127.0.0.1:5070"));
    (id, revision, fwd)
}
fn response(request: &Message, status: u16, reason: &str) -> Message {
    let wire = String::from_utf8(request.local_response(status, reason).unwrap()).unwrap();
    if status == 200
        && matches!(request.start_line(), ksip_sip::StartLine::Request { method, .. } if method == "INVITE")
    {
        msg(&wire.replace(
            "Content-Length:",
            "Contact: <sip:100@asterisk-a.invalid>\r\nContent-Length:",
        ))
    } else {
        msg(&wire)
    }
}

#[test]
fn early_cancel_wait_is_bounded_despite_provisionals_and_cancel_ok() {
    let mut e = engine();
    let (_, _, fwd) = route(&mut e);
    let caller = addr("127.0.0.1:5061");
    let upstream = addr("127.0.0.1:5070");
    let early = e.receive(invite().derive_cancel().unwrap(), caller, 20);
    assert_eq!(early.actions.len(), 1);
    assert!(matches!(
        sent(&early.actions[0]).1.start_line(),
        ksip_sip::StartLine::Response { status: 200, .. }
    ));
    let provisional = e.receive(response(&fwd, 180, "Ringing"), upstream, 30);
    assert_eq!(provisional.actions.len(), 2);
    assert!(matches!(
        sent(&provisional.actions[0]).1.start_line(),
        ksip_sip::StartLine::Response { status: 180, .. }
    ));
    let cancel = sent(&provisional.actions[1]).1;
    assert!(
        matches!(cancel.start_line(), ksip_sip::StartLine::Request { method, .. } if method == "CANCEL")
    );
    e.receive(response(&cancel, 200, "OK"), upstream, 100);
    e.receive(response(&fwd, 183, "Session Progress"), upstream, 20_000);
    e.receive(response(&fwd, 180, "Ringing"), upstream, 32_029);
    assert!(e.tick(32_029).iter().all(|a| !matches!(
        sent(a).1.start_line(),
        ksip_sip::StartLine::Response { status: 408, .. }
    )));
    assert!(e.tick(32_030).iter().any(|a| matches!(
        sent(a).1.start_line(),
        ksip_sip::StartLine::Response { status: 408, .. }
    )));
}

#[test]
fn timer_c_cancel_wait_is_not_extended_by_provisionals_or_cancel_ok() {
    let mut e = engine();
    let (_, _, fwd) = route(&mut e);
    let upstream = addr("127.0.0.1:5070");
    e.receive(response(&fwd, 180, "Ringing"), upstream, 20);
    let actions = e.tick(181_020);
    assert_eq!(actions.len(), 1);
    let cancel = sent(&actions[0]).1;
    assert!(
        matches!(cancel.start_line(), ksip_sip::StartLine::Request { method, .. } if method == "CANCEL")
    );
    e.receive(response(&cancel, 200, "OK"), upstream, 181_021);
    e.receive(response(&fwd, 183, "Session Progress"), upstream, 200_000);
    e.receive(response(&fwd, 180, "Ringing"), upstream, 213_019);
    assert!(e.tick(213_019).iter().all(|a| !matches!(
        sent(a).1.start_line(),
        ksip_sip::StartLine::Response { status: 408, .. }
    )));
    assert!(e.tick(213_020).iter().any(|a| matches!(
        sent(a).1.start_line(),
        ksip_sip::StartLine::Response { status: 408, .. }
    )));
}

#[test]
fn cancel_retransmission_expires_even_after_invite_finishes() {
    let mut e = engine();
    let (_, _, fwd) = route(&mut e);
    let upstream = addr("127.0.0.1:5070");
    e.receive(response(&fwd, 180, "Ringing"), upstream, 20);
    let cancelled = e.receive(
        invite().derive_cancel().unwrap(),
        addr("127.0.0.1:5061"),
        30,
    );
    assert!(cancelled.actions.iter().any(|a| matches!(sent(a).1.start_line(), ksip_sip::StartLine::Request { method, .. } if method == "CANCEL")));
    let final_invite = e.receive(response(&fwd, 487, "Request Terminated"), upstream, 40);
    assert!(final_invite.actions.iter().any(|a| matches!(sent(a).1.start_line(), ksip_sip::StartLine::Request { method, .. } if method == "ACK")));
    assert!(e.tick(530).iter().any(|a| matches!(sent(a).1.start_line(), ksip_sip::StartLine::Request { method, .. } if method == "CANCEL")));
    assert!(e.tick(32_030).iter().all(|a| !matches!(sent(a).1.start_line(), ksip_sip::StartLine::Request { method, .. } if method == "CANCEL")));
    assert!(e.tick(40_000).iter().all(|a| !matches!(sent(a).1.start_line(), ksip_sip::StartLine::Request { method, .. } if method == "CANCEL")));
}
#[test]
fn retransmission_is_suppressed_and_timeout_is_cached() {
    let mut e = engine();
    let (_, _, fwd) = route(&mut e);
    let dup = e.receive(invite(), addr("127.0.0.1:5061"), 100);
    assert_eq!(dup.actions.len(), 1);
    assert_eq!(
        sent(&dup.actions[0]).1.start_line(),
        &ksip_sip::StartLine::Response {
            status: 100,
            reason: "Trying".into()
        }
    );
    assert_eq!(e.tick(509).len(), 0);
    assert_eq!(sent(&e.tick(510)[0]).1, fwd);
    let timeout = e.tick(32000);
    assert_eq!(timeout.len(), 1);
    assert_eq!(
        sent(&timeout[0]).1.start_line(),
        &ksip_sip::StartLine::Response {
            status: 408,
            reason: "Request Timeout".into()
        }
    );
    assert_eq!(
        e.receive(invite(), addr("127.0.0.1:5061"), 32001)
            .actions
            .len(),
        1
    );
    assert_eq!(e.tick(32500).len(), 1);
}

#[test]
fn originating_generation_stays_live_until_its_dialog_expires() {
    let mut e = engine();
    assert!(e.quiescence_snapshot().is_quiescent());
    e.set_active_generation(7);
    let (id, _, forwarded) = route(&mut e);
    assert_eq!(e.quiescence_snapshot().transactions, 1);
    assert!(e.transaction_or_dialog_live(id, 7, 10));
    assert!(!e.transaction_or_dialog_live(id, 8, 10));
    e.receive(response(&forwarded, 200, "OK"), addr("127.0.0.1:5070"), 20);
    e.tick(32_021);
    assert!(e.transaction_generation(id).is_none());
    assert_eq!(e.quiescence_snapshot().dialogs, 1);
    assert!(!e.quiescence_snapshot().is_quiescent());
    assert!(e.transaction_or_dialog_live(id, 7, 32_021));
    assert!(!e.transaction_or_dialog_live(TransactionId(id.0 + 1), 7, 32_021));
    assert!(!e.transaction_or_dialog_live(id, 8, 32_021));
    assert!(!e.transaction_or_dialog_live(id, 7, 3_600_020));
    e.tick(3_600_020);
    assert!(!e.transaction_or_dialog_live(id, 7, 3_600_020));
    assert!(e.quiescence_snapshot().is_quiescent());
}
#[test]
fn cancel_pending_invalidates_revision() {
    let mut e = engine();
    let invite = invite();
    let initial = e.receive(invite.clone(), addr("127.0.0.1:5061"), 0);
    let (id, revision) = initial
        .actions
        .iter()
        .find_map(|a| {
            if let Action::Route { id, revision, .. } = a {
                Some((*id, *revision))
            } else {
                None
            }
        })
        .unwrap();
    let cancel = invite.derive_cancel().unwrap();
    let result = e.receive(cancel.clone(), addr("127.0.0.1:5061"), 1);
    assert_eq!(result.actions.len(), 2);
    assert!(
        e.complete_route(
            id,
            revision,
            RouteDecision::Relay {
                uri: "sip:100@asterisk-a.invalid".into()
            },
            2
        )
        .is_empty()
    );
    assert_eq!(
        e.receive(cancel, addr("127.0.0.1:5061"), 3).actions.len(),
        1
    );
}
#[test]
fn cancel_defers_until_provisional_and_retransmits() {
    let mut e = engine();
    let (_, _, fwd) = route(&mut e);
    let cancel = invite().derive_cancel().unwrap();
    assert_eq!(
        e.receive(cancel, addr("127.0.0.1:5061"), 20).actions.len(),
        1
    );
    let provisional = e.receive(response(&fwd, 180, "Ringing"), addr("127.0.0.1:5070"), 30);
    assert_eq!(provisional.actions.len(), 2);
    assert!(
        matches!(sent(&provisional.actions[1]).1.start_line(),ksip_sip::StartLine::Request{method,..} if method=="CANCEL")
    );
    assert!(e.tick(530).iter().any(|a| matches!(sent(a).1.start_line(),ksip_sip::StartLine::Request{method,..} if method=="CANCEL")));
    let final_200 = e.receive(response(&fwd, 200, "OK"), addr("127.0.0.1:5070"), 600);
    assert_eq!(final_200.actions.len(), 1);
    assert!(
        e.receive(
            response(&fwd, 487, "Request Terminated"),
            addr("127.0.0.1:5070"),
            700
        )
        .actions
        .is_empty()
    );
}
#[test]
fn invalid_ingress_and_spoofed_responses_do_not_relay() {
    let mut e = engine();
    let bad = msg(&String::from_utf8(invite().serialize())
        .unwrap()
        .replace("Max-Forwards: 70", "Max-Forwards: 0"));
    let out = e.receive(bad, addr("127.0.0.1:5061"), 0);
    assert_eq!(out.actions.len(), 1);
    assert!(matches!(
        sent(&out.actions[0]).1.start_line(),
        ksip_sip::StartLine::Response { status: 483, .. }
    ));
    let (_, _, fwd) = route(&mut e);
    assert!(
        !e.receive(response(&fwd, 200, "OK"), addr("127.0.0.1:5071"), 1)
            .handled
    );
    let altered = msg(&String::from_utf8(response(&fwd, 200, "OK").serialize())
        .unwrap()
        .replace("Call-ID: c1", "Call-ID: bad"));
    assert!(
        e.receive(altered, addr("127.0.0.1:5070"), 2)
            .actions
            .is_empty()
    );
}
#[test]
fn non2xx_is_acked_and_retransmits_until_caller_ack() {
    let mut e = engine();
    let (_, _, fwd) = route(&mut e);
    let busy = response(&fwd, 486, "Busy Here");
    let busy_tag = busy
        .transaction_fields()
        .unwrap()
        .to_tag
        .unwrap()
        .to_owned();
    let first = e.receive(busy.clone(), addr("127.0.0.1:5070"), 20);
    assert_eq!(first.actions.len(), 2);
    assert!(
        matches!(sent(&first.actions[1]).1.start_line(),ksip_sip::StartLine::Request{method,..} if method=="ACK")
    );
    assert_eq!(e.receive(busy, addr("127.0.0.1:5070"), 21).actions.len(), 1);
    assert_eq!(e.tick(520).len(), 1);
    let ack = msg(&String::from_utf8(invite().serialize())
        .unwrap()
        .replace("INVITE sip:", "ACK sip:")
        .replace("CSeq: 1 INVITE", "CSeq: 1 ACK")
        .replace(
            "To: <sip:100@sip.lab.invalid>",
            &format!("To: <sip:100@sip.lab.invalid>;tag={busy_tag}"),
        ));
    assert!(
        e.receive(ack, addr("127.0.0.1:5061"), 521)
            .actions
            .is_empty()
    );
    assert!(e.tick(1520).is_empty());
}
#[test]
fn no_forged_final_before_guest_and_no_open_relay() {
    let mut e = engine();
    let initial = e.receive(invite(), addr("127.0.0.1:5061"), 0);
    let (id, rev) = initial
        .actions
        .iter()
        .find_map(|a| {
            if let Action::Route { id, revision, .. } = a {
                Some((*id, *revision))
            } else {
                None
            }
        })
        .unwrap();
    assert_eq!(
        sent(
            &e.complete_route(
                id,
                rev,
                RouteDecision::Relay {
                    uri: "sip:101@asterisk-a.invalid".into()
                },
                1
            )[0]
        )
        .1
        .start_line(),
        &ksip_sip::StartLine::Response {
            status: 403,
            reason: "Forbidden".into()
        }
    );
}

#[test]
fn expired_route_and_late_completion_cannot_relay() {
    let mut e = engine();
    let out = e.receive(invite(), addr("127.0.0.1:5061"), 0);
    let (id, revision) = out
        .actions
        .iter()
        .find_map(|a| {
            if let Action::Route { id, revision, .. } = a {
                Some((*id, *revision))
            } else {
                None
            }
        })
        .unwrap();
    let result = e.complete_route(
        id,
        revision,
        RouteDecision::Relay {
            uri: "sip:100@asterisk-a.invalid".into(),
        },
        32000,
    );
    assert!(matches!(
        sent(&result[0]).1.start_line(),
        ksip_sip::StartLine::Response { status: 408, .. }
    ));
    assert!(
        e.complete_route(id, revision, RouteDecision::Failed, 32001)
            .is_empty()
    );
}
#[test]
fn rejects_preloaded_route_and_bad_initial_tags() {
    let original = String::from_utf8(invite().serialize()).unwrap();
    for changed in [
        original.replace(
            "From: <sip:a@client.invalid>;tag=caller",
            "From: <sip:a@client.invalid>",
        ),
        original.replace(
            "To: <sip:100@sip.lab.invalid>",
            "To: <sip:100@sip.lab.invalid>;tag=existing",
        ),
        original.replace(
            "Max-Forwards: 70",
            "Route: <sip:evil.invalid;lr>\r\nMax-Forwards: 70",
        ),
        original.replace(
            "Via: SIP/2.0/UDP client.invalid:5061",
            "Via: SIP/2.0/UDP 127.0.0.1:5060",
        ),
    ] {
        let result = engine().receive(msg(&changed), addr("127.0.0.1:5061"), 0);
        assert!(
            result
                .actions
                .iter()
                .all(|a| !matches!(a, Action::Route { .. }))
        );
    }
}
#[test]
fn provisional_100_is_not_forwarded_or_cached_over_180() {
    let mut e = engine();
    let (_, _, fwd) = route(&mut e);
    assert!(
        e.receive(response(&fwd, 100, "Trying"), addr("127.0.0.1:5070"), 15)
            .actions
            .is_empty()
    );
    assert_eq!(
        e.receive(response(&fwd, 180, "Ringing"), addr("127.0.0.1:5070"), 20)
            .actions
            .len(),
        1
    );
    assert!(
        e.receive(response(&fwd, 100, "Trying"), addr("127.0.0.1:5070"), 21)
            .actions
            .is_empty()
    );
    assert!(matches!(
        sent(&e.receive(invite(), addr("127.0.0.1:5061"), 22).actions[0])
            .1
            .start_line(),
        ksip_sip::StartLine::Response { status: 180, .. }
    ));
}
#[test]
fn timeout_after_provisional_cancels_downstream_and_acks_late_failure() {
    let mut e = engine();
    let (_, _, fwd) = route(&mut e);
    e.receive(response(&fwd, 180, "Ringing"), addr("127.0.0.1:5070"), 20);
    assert!(e.tick(32000).is_empty());
    let out = e.tick(181020);
    assert_eq!(out.len(), 1);
    assert!(out.iter().any(|a| matches!(sent(a).1.start_line(),ksip_sip::StartLine::Request{method,..} if method=="CANCEL")));
    let timeout = e.tick(213020);
    assert!(timeout.iter().any(|a| matches!(
        sent(a).1.start_line(),
        ksip_sip::StartLine::Response { status: 408, .. }
    )));
    let out = e.receive(
        response(&fwd, 487, "Request Terminated"),
        addr("127.0.0.1:5070"),
        213021,
    );
    assert_eq!(out.actions.len(), 1);
    assert!(
        matches!(sent(&out.actions[0]).1.start_line(),ksip_sip::StartLine::Request{method,..} if method=="ACK")
    );
}

#[test]
fn provisional_resets_timer_c_and_late_2xx_is_forwarded() {
    let mut e = engine();
    let (_, _, fwd) = route(&mut e);
    e.receive(response(&fwd, 180, "Ringing"), addr("127.0.0.1:5070"), 20);
    e.receive(
        response(&fwd, 183, "Session Progress"),
        addr("127.0.0.1:5070"),
        1000,
    );
    assert!(e.tick(181020).is_empty());
    assert!(e.tick(182000).iter().any(|a| matches!(sent(a).1.start_line(),ksip_sip::StartLine::Request{method,..} if method=="CANCEL")));
    e.tick(214000);
    let result = e.receive(response(&fwd, 200, "OK"), addr("127.0.0.1:5070"), 214001);
    assert_eq!(result.actions.len(), 1);
    assert!(matches!(
        sent(&result.actions[0]).1.start_line(),
        ksip_sip::StartLine::Response { status: 200, .. }
    ));
}

#[test]
fn successful_dialog_routes_ack_and_bye_and_removes_dialog() {
    let mut e = engine();
    let (_, _, fwd) = route(&mut e);
    let ok = response(&fwd, 200, "OK");
    let tag = ok.transaction_fields().unwrap().to_tag.unwrap().to_owned();
    assert_eq!(e.receive(ok, addr("127.0.0.1:5070"), 20).actions.len(), 1);
    let make = |method: &str, cseq: u32, branch: &str| {
        msg(&format!(
            "{method} sip:100@asterisk-a.invalid SIP/2.0\r\nVia: SIP/2.0/UDP client.invalid:5061;branch={branch}\r\nFrom: <sip:a@client.invalid>;tag=caller\r\nTo: <sip:100@sip.lab.invalid>;tag={tag}\r\nCall-ID: c1\r\nCSeq: {cseq} {method}\r\nRoute: <sip:127.0.0.1:5060;lr>\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n"
        ))
    };
    let ack = make("ACK", 1, "z9hG4bK-ack");
    assert_eq!(
        e.receive(ack.clone(), addr("127.0.0.1:5061"), 21)
            .actions
            .len(),
        1
    );
    let bye = make("BYE", 2, "z9hG4bK-bye");
    let out = e.receive(bye, addr("127.0.0.1:5061"), 22);
    assert_eq!(out.actions.len(), 1);
    let bye_fwd = sent(&out.actions[0]).1;
    assert_eq!(
        e.receive(response(&bye_fwd, 200, "OK"), addr("127.0.0.1:5070"), 23)
            .actions
            .len(),
        1
    );
    assert!(
        e.receive(ack, addr("127.0.0.1:5061"), 24)
            .actions
            .is_empty()
    );
}

#[test]
fn timer_c_starts_on_first_100_and_does_not_reset_on_repeats() {
    let mut e = engine();
    let (_, _, fwd) = route(&mut e);
    assert!(
        e.receive(response(&fwd, 100, "Trying"), addr("127.0.0.1:5070"), 100)
            .actions
            .is_empty()
    );
    assert!(
        e.receive(response(&fwd, 100, "Trying"), addr("127.0.0.1:5070"), 1000)
            .actions
            .is_empty()
    );
    assert!(e.tick(181099).is_empty());
    assert!(e.tick(181100).iter().any(|a| matches!(sent(a).1.start_line(),ksip_sip::StartLine::Request{method,..} if method=="CANCEL")));
}

fn fork_engine(cap: usize) -> Engine {
    Engine::new(Config {
        advertised: addr("127.0.0.1:5060"),
        trusted_ingress: addr("127.0.0.1:5061"),
        upstream: addr("127.0.0.1:5070"),
        alternate: Some(addr("127.0.0.1:5080")),
        domain: "sip.lab.invalid".into(),
        target_domain: "asterisk-a.invalid".into(),
        max_transactions: cap,
    })
}
fn begin_fork(e: &mut Engine, parallel: bool) -> (TransactionId, Message, Option<Message>) {
    let out = e.receive(invite(), addr("127.0.0.1:5061"), 0);
    let (id, rev) = out
        .actions
        .iter()
        .find_map(|a| {
            if let Action::Route { id, revision, .. } = a {
                Some((*id, *revision))
            } else {
                None
            }
        })
        .unwrap();
    let out = e.complete_route(
        id,
        rev,
        RouteDecision::Fork {
            uri: "sip:100@asterisk-a.invalid".into(),
            parallel,
        },
        10,
    );
    let a = out
        .iter()
        .filter_map(|v| {
            if let Action::Send { peer, .. } = v {
                if *peer == addr("127.0.0.1:5070") {
                    Some(sent(v).1)
                } else {
                    None
                }
            } else {
                None
            }
        })
        .next()
        .unwrap();
    let b = out
        .iter()
        .filter_map(|v| {
            if let Action::Send { peer, .. } = v {
                if *peer == addr("127.0.0.1:5080") {
                    Some(sent(v).1)
                } else {
                    None
                }
            } else {
                None
            }
        })
        .next();
    (id, a, b)
}
#[test]
fn serial_advances_only_on_explicit_503() {
    let mut e = fork_engine(8);
    let (_, a, b) = begin_fork(&mut e, false);
    assert!(b.is_none());
    let out = e.receive(
        response(&a, 503, "Service Unavailable"),
        addr("127.0.0.1:5070"),
        20,
    );
    assert!(
        out.actions
            .iter()
            .all(|x| !matches!(x,Action::Send{peer,..} if *peer==addr("127.0.0.1:5061")))
    );
    let b = out
        .actions
        .iter()
        .find(|x| matches!(x,Action::Send{peer,..} if *peer==addr("127.0.0.1:5080")))
        .map(|x| sent(x).1)
        .unwrap();
    assert_ne!(
        a.transaction_fields().unwrap().via.branch,
        b.transaction_fields().unwrap().via.branch
    );
    assert_eq!(
        e.receive(response(&b, 486, "Busy Here"), addr("127.0.0.1:5080"), 30)
            .actions
            .iter()
            .filter(|x| matches!(x,Action::Send{peer,..} if *peer==addr("127.0.0.1:5061")))
            .count(),
        1
    );
    let mut e = fork_engine(8);
    let (_, _, _) = begin_fork(&mut e, false);
    assert!(
        e.tick(32010)
            .iter()
            .all(|a| !matches!(a,Action::Send{peer,..} if *peer==addr("127.0.0.1:5080")))
    );
}
#[test]
fn parallel_aggregates_negatives_and_stops_late_provisional_after_success() {
    let mut e = fork_engine(8);
    let (_, a, b) = begin_fork(&mut e, true);
    let b = b.unwrap();
    let first = e.receive(response(&a, 486, "Busy Here"), addr("127.0.0.1:5070"), 20);
    assert!(
        first
            .actions
            .iter()
            .all(|x| !matches!(x,Action::Send{peer,..} if *peer==addr("127.0.0.1:5061")))
    );
    let second = e.receive(response(&b, 404, "Not Found"), addr("127.0.0.1:5080"), 30);
    let final_response = second
        .actions
        .iter()
        .find(|x| matches!(x,Action::Send{peer,..} if *peer==addr("127.0.0.1:5061")))
        .unwrap();
    assert!(matches!(
        sent(final_response).1.start_line(),
        ksip_sip::StartLine::Response { status: 404, .. }
    ));
    let mut e = fork_engine(8);
    let (_, a, b) = begin_fork(&mut e, true);
    let b = b.unwrap();
    assert_eq!(
        e.receive(response(&a, 200, "OK"), addr("127.0.0.1:5070"), 20)
            .actions
            .iter()
            .filter(|x| matches!(x,Action::Send{peer,..} if *peer==addr("127.0.0.1:5061")))
            .count(),
        1
    );
    assert!(
        e.receive(response(&b, 180, "Ringing"), addr("127.0.0.1:5080"), 30)
            .actions
            .iter()
            .all(|x| !matches!(x,Action::Send{peer,..} if *peer==addr("127.0.0.1:5061")))
    );
}
#[test]
fn dormant_branch_cannot_complete_guest_and_capacity_is_reclaimed() {
    let mut e = fork_engine(2);
    let (id, a, _) = begin_fork(&mut e, false);
    assert!(
        e.complete_route(
            TransactionId(id.0 + 1),
            1,
            RouteDecision::Relay {
                uri: "sip:100@asterisk-a.invalid".into()
            },
            11
        )
        .is_empty()
    );
    e.receive(response(&a, 200, "OK"), addr("127.0.0.1:5070"), 20);
    e.tick(32020);
    let other = msg(&String::from_utf8(invite().serialize())
        .unwrap()
        .replace("Call-ID: c1", "Call-ID: c2")
        .replace("z9hG4bK-client", "z9hG4bK-new"));
    assert!(
        e.receive(other, addr("127.0.0.1:5061"), 32021)
            .actions
            .iter()
            .any(|a| matches!(a, Action::Route { .. }))
    );
}
#[test]
fn cancel_after_serial_503_targets_live_alternate() {
    let mut e = fork_engine(8);
    let (_, a, _) = begin_fork(&mut e, false);
    let out = e.receive(
        response(&a, 503, "Service Unavailable"),
        addr("127.0.0.1:5070"),
        20,
    );
    let b = out
        .actions
        .iter()
        .find(|x| matches!(x,Action::Send{peer,..} if *peer==addr("127.0.0.1:5080")))
        .map(|x| sent(x).1)
        .unwrap();
    e.receive(response(&b, 180, "Ringing"), addr("127.0.0.1:5080"), 30);
    let out = e.receive(
        invite().derive_cancel().unwrap(),
        addr("127.0.0.1:5061"),
        40,
    );
    assert!(
        out.actions
            .iter()
            .any(|a| matches!(a,Action::Send{peer,..} if *peer==addr("127.0.0.1:5080")))
    );
}

#[test]
fn accepted_branch_keeps_group_until_stuck_sibling_finishes() {
    let mut e = fork_engine(8);
    let (_, a, b) = begin_fork(&mut e, true);
    let b = b.unwrap();
    e.receive(response(&b, 180, "Ringing"), addr("127.0.0.1:5080"), 15);
    assert!(
        e.receive(response(&a, 200, "OK"), addr("127.0.0.1:5070"), 20)
            .actions
            .iter()
            .any(|a| matches!(a,Action::Send{peer,..} if *peer==addr("127.0.0.1:5061")))
    );
    // B's CANCEL leaves at 20 ms. Its timeout completes the group at
    // 32,020 ms, then the accepted response stays cached for another 64*T1.
    for now in [32_019, 32_020, 64_019] {
        assert!(
            e.tick(now)
                .iter()
                .all(|a| !matches!(a,Action::Send{peer,..} if *peer==addr("127.0.0.1:5061")))
        );
        let dup = e.receive(invite(), addr("127.0.0.1:5061"), now);
        assert_eq!(dup.actions.len(), 1);
        assert!(matches!(
            sent(&dup.actions[0]).1.start_line(),
            ksip_sip::StartLine::Response { status: 200, .. }
        ));
    }
    assert!(e.tick(64_020).is_empty());
    let state = e.quiescence_snapshot();
    assert_eq!(state.transactions, 0);
    assert_eq!(state.fork_groups, 0);
    assert_eq!(state.dialogs, 1);
}

#[test]
fn aggregate_response_does_not_corrupt_branch_ack_or_retransmission() {
    let mut e = fork_engine(8);
    let (_, a, b) = begin_fork(&mut e, true);
    let b = b.unwrap();
    let busy = response(&a, 486, "Busy Here");
    e.receive(busy.clone(), addr("127.0.0.1:5070"), 20);
    let not_found = response(&b, 404, "Not Found");
    let tag = not_found
        .transaction_fields()
        .unwrap()
        .to_tag
        .unwrap()
        .to_owned();
    e.receive(not_found, addr("127.0.0.1:5080"), 30);
    let repeat = e.receive(busy, addr("127.0.0.1:5070"), 31);
    assert!(repeat.actions.iter().any(|a| matches!(sent(a).1.start_line(), ksip_sip::StartLine::Request{method,..} if method=="ACK")));
    assert!(e.tick(530).iter().any(|a| matches!(
        sent(a).1.start_line(),
        ksip_sip::StartLine::Response { status: 404, .. }
    )));
    let ack = msg(&String::from_utf8(invite().serialize())
        .unwrap()
        .replace("INVITE sip:", "ACK sip:")
        .replace("CSeq: 1 INVITE", "CSeq: 1 ACK")
        .replace(
            "To: <sip:100@sip.lab.invalid>",
            &format!("To: <sip:100@sip.lab.invalid>;tag={tag}"),
        ));
    e.receive(ack, addr("127.0.0.1:5061"), 531);
    assert!(e.tick(1530).iter().all(|a| !matches!(
        sent(a).1.start_line(),
        ksip_sip::StartLine::Response { status: 404, .. }
    )));
}

fn registered_invite() -> Message {
    msg(
        "INVITE sip:bob@sip.lab.invalid SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:5061;branch=z9hG4bK-reg\r\nFrom: <sip:alice@sip.lab.invalid>;tag=alice-tag\r\nTo: <sip:bob@sip.lab.invalid>\r\nCall-ID: registered-1\r\nCSeq: 1 INVITE\r\nMax-Forwards: 70\r\nContact: <sip:alice@127.0.0.1:5061>\r\nContent-Length: 0\r\n\r\n",
    )
}
fn registered_admission() -> ksip_transaction::RegisteredAdmission {
    ksip_transaction::RegisteredAdmission {
        source_aor: "sip:alice@sip.lab.invalid".into(),
        source_contact: "sip:alice@127.0.0.1:5061".into(),
        recipient_aor: "sip:bob@sip.lab.invalid".into(),
    }
}
fn start_registered(e: &mut Engine) -> (TransactionId, u64) {
    let result = e.receive_registered(
        registered_invite(),
        addr("127.0.0.1:5061"),
        registered_admission(),
        0,
    );
    result
        .actions
        .into_iter()
        .find_map(|a| {
            if let Action::Route {
                id,
                revision,
                admission,
                ..
            } = a
            {
                assert_eq!(admission, Some(registered_admission()));
                Some((id, revision))
            } else {
                None
            }
        })
        .unwrap()
}
#[test]
fn registered_admission_pins_caller_and_completion_pins_recipient() {
    let mut e = Engine::new_registered(addr("127.0.0.1:5060"), "sip.lab.invalid".into(), 8);
    let (id, revision) = start_registered(&mut e);
    let out = e.complete_registered(
        id,
        revision,
        "sip:bob@location.invalid",
        &registered_admission(),
        "sip:bob@127.0.0.1:5062",
        addr("127.0.0.1:5062"),
        10,
    );
    assert_eq!(out.len(), 1);
    let (peer, fwd) = sent(&out[0]);
    assert_eq!(peer, addr("127.0.0.1:5062"));
    assert!(
        matches!(fwd.start_line(),ksip_sip::StartLine::Request {uri,..} if uri=="sip:bob@127.0.0.1:5062")
    );
    assert_eq!(
        e.receive(registered_invite(), addr("127.0.0.1:5061"), 11)
            .actions
            .len(),
        1
    );
    assert!(
        !e.receive(response(&fwd, 180, "Ringing"), addr("127.0.0.1:5077"), 12)
            .handled
    );
    assert_eq!(
        e.receive(response(&fwd, 180, "Ringing"), addr("127.0.0.1:5062"), 13)
            .actions
            .len(),
        1
    );
}
#[test]
fn registered_commit_rejects_unapproved_target_stale_work_and_changed_binding() {
    for guest in ["sip:alice@location.invalid", "sip:bob@evil.invalid"] {
        let mut e = Engine::new_registered(addr("127.0.0.1:5060"), "sip.lab.invalid".into(), 8);
        let (id, rev) = start_registered(&mut e);
        let out = e.complete_registered(
            id,
            rev,
            guest,
            &registered_admission(),
            "sip:bob@127.0.0.1:5062",
            addr("127.0.0.1:5062"),
            1,
        );
        assert!(matches!(
            sent(&out[0]).1.start_line(),
            ksip_sip::StartLine::Response { status: 403, .. }
        ));
    }
    let mut e = Engine::new_registered(addr("127.0.0.1:5060"), "sip.lab.invalid".into(), 8);
    let (id, rev) = start_registered(&mut e);
    let mut changed = registered_admission();
    changed.source_contact = "sip:alice@127.0.0.1:5999".into();
    assert!(
        e.complete_registered(
            id,
            rev,
            "sip:bob@location.invalid",
            &changed,
            "sip:bob@127.0.0.1:5062",
            addr("127.0.0.1:5062"),
            1
        )
        .is_empty()
    );
    assert!(e.tick(32000).is_empty());
    let mut e = Engine::new_registered(addr("127.0.0.1:5060"), "sip.lab.invalid".into(), 8);
    let (id, rev) = start_registered(&mut e);
    e.abandon_pending(id, rev);
    assert!(
        e.complete_registered(
            id,
            rev,
            "sip:bob@location.invalid",
            &registered_admission(),
            "sip:bob@127.0.0.1:5062",
            addr("127.0.0.1:5062"),
            1
        )
        .is_empty()
    );
}
#[test]
fn registered_source_and_contact_mismatch_cannot_dispatch() {
    let mut e = Engine::new_registered(addr("127.0.0.1:5060"), "sip.lab.invalid".into(), 8);
    assert!(
        e.receive_registered(
            registered_invite(),
            addr("127.0.0.1:5999"),
            registered_admission(),
            0
        )
        .actions
        .is_empty()
    );
    let mut fake = registered_admission();
    fake.source_aor = "sip:mallory@sip.lab.invalid".into();
    assert!(
        e.receive_registered(registered_invite(), addr("127.0.0.1:5061"), fake, 0)
            .actions
            .is_empty()
    );
    let (id, rev) = start_registered(&mut e);
    let out = e.complete_registered(
        id,
        rev,
        "sip:bob@location.invalid",
        &registered_admission(),
        "sip:bob@127.0.0.1:5999",
        addr("127.0.0.1:5062"),
        1,
    );
    assert!(matches!(
        sent(&out[0]).1.start_line(),
        ksip_sip::StartLine::Response { status: 403, .. }
    ));
}

#[test]
fn committed_registered_dialog_stays_pinned_after_original_binding_lifetime() {
    let mut e = Engine::new_registered(addr("127.0.0.1:5060"), "sip.lab.invalid".into(), 8);
    let (id, rev) = start_registered(&mut e);
    let sent_invite = e.complete_registered(
        id,
        rev,
        "sip:bob@location.invalid",
        &registered_admission(),
        "sip:bob@127.0.0.1:5062",
        addr("127.0.0.1:5062"),
        10,
    );
    let forwarded = sent(&sent_invite[0]).1;
    let ok_bytes = forwarded.local_response(200, "OK").unwrap();
    let ok = msg(&String::from_utf8(ok_bytes).unwrap().replace(
        "Content-Length:",
        "Contact: <sip:bob@127.0.0.1:5062>\r\nContent-Length:",
    ));
    let tag = ok.transaction_fields().unwrap().to_tag.unwrap().to_owned();
    assert_eq!(e.receive(ok, addr("127.0.0.1:5062"), 20).actions.len(), 1);
    let bye = msg(&format!(
        "BYE sip:bob@127.0.0.1:5062 SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:5061;branch=z9hG4bK-bye-reg\r\nFrom: <sip:alice@sip.lab.invalid>;tag=alice-tag\r\nTo: <sip:bob@sip.lab.invalid>;tag={tag}\r\nCall-ID: registered-1\r\nCSeq: 2 BYE\r\nRoute: <sip:127.0.0.1:5060;lr>\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n"
    ));
    let out = e.receive(bye, addr("127.0.0.1:5061"), 120000);
    assert_eq!(out.actions.len(), 1);
    assert_eq!(sent(&out.actions[0]).0, addr("127.0.0.1:5062"));
}

#[test]
fn late_success_stops_retransmission_of_aggregated_negative() {
    let mut e = fork_engine(8);
    let (_, a, b) = begin_fork(&mut e, true);
    let b = b.unwrap();
    e.receive(response(&a, 486, "Busy Here"), addr("127.0.0.1:5070"), 20);
    let result = e.receive(response(&b, 404, "Not Found"), addr("127.0.0.1:5080"), 30);
    assert!(result.actions.iter().any(|a| matches!(
        sent(a).1.start_line(),
        ksip_sip::StartLine::Response { status: 404, .. }
    )));
    let late = e.receive(response(&a, 200, "OK"), addr("127.0.0.1:5070"), 31);
    assert!(late.actions.iter().any(|a| matches!(
        sent(a).1.start_line(),
        ksip_sip::StartLine::Response { status: 200, .. }
    )));
    assert!(e.tick(530).iter().all(|a| !matches!(
        sent(a).1.start_line(),
        ksip_sip::StartLine::Response { status: 404, .. }
    )));
}

#[test]
fn simultaneous_parallel_timeouts_produce_one_aggregate_response() {
    let mut e = fork_engine(8);
    let (_, _, _) = begin_fork(&mut e, true);
    let out = e.tick(32010);
    let responses: Vec<_> = out
        .iter()
        .filter(|a| matches!(a,Action::Send {peer,..} if *peer==addr("127.0.0.1:5061")))
        .collect();
    assert_eq!(responses.len(), 1);
    assert!(matches!(
        sent(responses[0]).1.start_line(),
        ksip_sip::StartLine::Response { status: 408, .. }
    ));
}

fn refresh_dialog() -> (Engine, String) {
    establish_dialog(engine())
}
fn establish_dialog(mut engine: Engine) -> (Engine, String) {
    let (_, _, forwarded) = route(&mut engine);
    let ok = response(&forwarded, 200, "OK");
    let tag = ok.transaction_fields().unwrap().to_tag.unwrap().to_owned();
    assert_eq!(
        engine.receive(ok, addr("127.0.0.1:5070"), 20).actions.len(),
        1
    );
    (engine, tag)
}
fn in_dialog(
    method: &str,
    uri: &str,
    tag: &str,
    cseq: u32,
    branch: &str,
    contact: Option<&str>,
) -> Message {
    let contact = contact
        .map(|c| format!("Contact: <{c}>\r\n"))
        .unwrap_or_default();
    msg(&format!(
        "{method} {uri} SIP/2.0\r\nVia: SIP/2.0/UDP client.invalid:5061;branch={branch}\r\nFrom: <sip:a@client.invalid>;tag=caller\r\nTo: <sip:100@sip.lab.invalid>;tag={tag}\r\nCall-ID: c1\r\nCSeq: {cseq} {method}\r\nRoute: <sip:127.0.0.1:5060;lr>\r\nMax-Forwards: 70\r\n{contact}Content-Length: 0\r\n\r\n"
    ))
}
fn refresh_response(request: &Message, status: u16, contact: Option<&str>) -> Message {
    let wire = String::from_utf8(
        request
            .local_response(status, if status == 200 { "OK" } else { "Busy Here" })
            .unwrap(),
    )
    .unwrap();
    if let Some(contact) = contact {
        msg(&wire.replace(
            "Content-Length:",
            &format!("Contact: <{contact}>\r\nContent-Length:"),
        ))
    } else {
        msg(&wire)
    }
}
#[test]
fn reinvite_refresh_is_staged_and_uses_pinned_peer_without_guest() {
    let (mut e, tag) = refresh_dialog();
    let refresh = in_dialog(
        "INVITE",
        "sip:100@asterisk-a.invalid",
        &tag,
        2,
        "z9hG4bK-refresh",
        Some("sip:new-a@client.invalid"),
    );
    let out = e.receive(refresh.clone(), addr("127.0.0.1:5061"), 21);
    assert_eq!(out.actions.len(), 2);
    assert_eq!(sent(&out.actions[1]).0, addr("127.0.0.1:5070"));
    assert!(
        out.actions
            .iter()
            .all(|a| !matches!(a, Action::Route { .. }))
    );
    let forwarded = sent(&out.actions[1]).1;
    let retrans = e.receive(refresh, addr("127.0.0.1:5061"), 22);
    assert!(matches!(
        sent(&retrans.actions[0]).1.start_line(),
        ksip_sip::StartLine::Response { status: 100, .. }
    ));
    let invalid = refresh_response(&forwarded, 200, Some("sip:new@attacker.invalid"));
    assert!(
        e.receive(invalid, addr("127.0.0.1:5070"), 23)
            .actions
            .is_empty()
    );
    let ack_old = in_dialog(
        "ACK",
        "sip:100@asterisk-a.invalid",
        &tag,
        2,
        "z9hG4bK-early-ack",
        None,
    );
    assert!(
        e.receive(ack_old, addr("127.0.0.1:5061"), 24)
            .actions
            .is_empty()
    );
    let ok = refresh_response(&forwarded, 200, Some("sip:new-100@asterisk-a.invalid"));
    assert_eq!(e.receive(ok, addr("127.0.0.1:5070"), 25).actions.len(), 1);
    let old = in_dialog(
        "ACK",
        "sip:100@asterisk-a.invalid",
        &tag,
        2,
        "z9hG4bK-old-ack",
        None,
    );
    assert!(
        e.receive(old, addr("127.0.0.1:5061"), 26)
            .actions
            .is_empty()
    );
    let ack = in_dialog(
        "ACK",
        "sip:new-100@asterisk-a.invalid",
        &tag,
        2,
        "z9hG4bK-good-ack",
        None,
    );
    assert_eq!(e.receive(ack, addr("127.0.0.1:5061"), 27).actions.len(), 1);
}
#[test]
fn reinvite_overlap_and_wrong_contact_fail_closed() {
    let (mut e, tag) = refresh_dialog();
    let wrong = in_dialog(
        "INVITE",
        "sip:100@asterisk-a.invalid",
        &tag,
        2,
        "z9hG4bK-wrong",
        Some("sip:a@attacker.invalid"),
    );
    let out = e.receive(wrong, addr("127.0.0.1:5061"), 21);
    assert!(matches!(
        sent(&out.actions[0]).1.start_line(),
        ksip_sip::StartLine::Response { status: 488, .. }
    ));
    let first = in_dialog(
        "INVITE",
        "sip:100@asterisk-a.invalid",
        &tag,
        2,
        "z9hG4bK-first",
        Some("sip:a@client.invalid"),
    );
    let fwd = sent(&e.receive(first, addr("127.0.0.1:5061"), 22).actions[1]).1;
    let overlap = in_dialog(
        "INVITE",
        "sip:100@asterisk-a.invalid",
        &tag,
        3,
        "z9hG4bK-overlap",
        Some("sip:a@client.invalid"),
    );
    let out = e.receive(overlap.clone(), addr("127.0.0.1:5061"), 23);
    assert!(matches!(
        sent(&out.actions[0]).1.start_line(),
        ksip_sip::StartLine::Response { status: 491, .. }
    ));
    e.receive(
        refresh_response(&fwd, 200, Some("sip:100@asterisk-a.invalid")),
        addr("127.0.0.1:5070"),
        24,
    );
    assert!(matches!(
        sent(
            &e.receive(overlap.clone(), addr("127.0.0.1:5061"), 25)
                .actions[0]
        )
        .1
        .start_line(),
        ksip_sip::StartLine::Response { status: 491, .. }
    ));
    let ack = in_dialog(
        "ACK",
        "sip:100@asterisk-a.invalid",
        &tag,
        2,
        "z9hG4bK-2xxack",
        None,
    );
    e.receive(ack, addr("127.0.0.1:5061"), 26);
    assert!(
        matches!(sent(&e.receive(overlap,addr("127.0.0.1:5061"),27).actions[1]).1.start_line(),ksip_sip::StartLine::Request{method,..} if method=="INVITE")
    );
}
#[test]
fn reinvite_cancel_failure_keeps_previous_targets_and_allows_ack() {
    let (mut e, tag) = refresh_dialog();
    let refresh = in_dialog(
        "INVITE",
        "sip:100@asterisk-a.invalid",
        &tag,
        2,
        "z9hG4bK-cancel-refresh",
        Some("sip:new-a@client.invalid"),
    );
    let fwd = sent(
        &e.receive(refresh.clone(), addr("127.0.0.1:5061"), 21)
            .actions[1],
    )
    .1;
    let cancel = refresh.derive_cancel().unwrap();
    assert_eq!(
        e.receive(cancel, addr("127.0.0.1:5061"), 22).actions.len(),
        1
    );
    let provisional = refresh_response(&fwd, 180, None);
    assert_eq!(
        e.receive(provisional, addr("127.0.0.1:5070"), 23)
            .actions
            .len(),
        2
    );
    let failed = refresh_response(&fwd, 487, None);
    assert_eq!(
        e.receive(failed, addr("127.0.0.1:5070"), 24).actions.len(),
        2
    );
    let ack = in_dialog(
        "ACK",
        "sip:100@asterisk-a.invalid",
        &tag,
        2,
        "z9hG4bK-cancel-refresh",
        None,
    );
    assert!(
        e.receive(ack, addr("127.0.0.1:5061"), 25)
            .actions
            .is_empty()
    );
    let bye = in_dialog(
        "BYE",
        "sip:100@asterisk-a.invalid",
        &tag,
        3,
        "z9hG4bK-bye-after",
        None,
    );
    assert_eq!(
        sent(&e.receive(bye, addr("127.0.0.1:5061"), 26).actions[0]).0,
        addr("127.0.0.1:5070")
    );
}

#[test]
fn access_admission_leaves_space_for_pending_and_answered_call_teardown() {
    let caller = addr("127.0.0.1:5061");
    let peer = addr("127.0.0.1:5070");
    let mut e = engine_with_limit(3);
    e.reserve_dialog_teardown();
    let (_, _, first) = route(&mut e);
    let second = msg(&String::from_utf8(invite().serialize())
        .unwrap()
        .replace("z9hG4bK-client", "z9hG4bK-other")
        .replace("Call-ID: c1", "Call-ID: c2"));
    let denied = |e: &mut Engine, now| {
        let out = e.receive(second.clone(), caller, now);
        assert_eq!(out.actions.len(), 1);
        assert!(matches!(
            sent(&out.actions[0]).1.start_line(),
            ksip_sip::StartLine::Response { status: 503, .. }
        ));
    };
    denied(&mut e, 12);
    let ok = response(&first, 200, "OK");
    let tag = ok.transaction_fields().unwrap().to_tag.unwrap().to_owned();
    e.receive(ok, peer, 20);
    denied(&mut e, 21);
    let bye = in_dialog(
        "BYE",
        "sip:100@asterisk-a.invalid",
        &tag,
        2,
        "z9hG4bK-close",
        None,
    );
    let (dest, forwarded) = sent(&e.receive(bye, caller, 22).actions[0]);
    assert_eq!(dest, peer);
    assert_eq!(
        sent(&e.receive(response(&forwarded, 200, "OK"), peer, 23).actions[0]).0,
        caller
    );
}

#[test]
fn crossed_byes_keep_separate_transactions_and_release_only_their_own_side() {
    use ksip_transaction::dialog_events::{EndReason, Kind};
    let caller = addr("127.0.0.1:5061");
    let callee = addr("127.0.0.1:5070");
    for (forward_status, reverse_status) in [(200, 200), (200, 403), (408, 200)] {
        let mut engine = engine();
        assert!(engine.enable_dialog_events(4));
        let (mut engine, tag) = establish_dialog(engine);
        let forward = |seq| {
            in_dialog(
                "BYE",
                "sip:100@asterisk-a.invalid",
                &tag,
                seq,
                &format!("z9hG4bK-forward-{seq}"),
                None,
            )
        };
        let reverse = msg(&format!(
            "BYE sip:a@client.invalid SIP/2.0\r\nVia: SIP/2.0/UDP asterisk-a.invalid:5070;branch=z9hG4bK-cross\r\nFrom: <sip:100@sip.lab.invalid>;tag={tag}\r\nTo: <sip:a@client.invalid>;tag=caller\r\nCall-ID: c1\r\nCSeq: 1 BYE\r\nRoute: <sip:127.0.0.1:5060;lr>\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n"
        ));
        let (dest, left) = sent(&engine.receive(forward(2), caller, 21).actions[0]);
        assert_eq!(dest, callee);
        let (dest, right) = sent(&engine.receive(reverse.clone(), callee, 22).actions[0]);
        assert_eq!(dest, caller);
        let check = |out: Vec<Action>, expected, status| {
            assert_eq!(out.len(), 1);
            let (peer, message) = sent(&out[0]);
            assert_eq!(peer, expected);
            assert!(
                matches!(message.start_line(), ksip_sip::StartLine::Response { status: s, .. } if *s == status)
            );
        };
        check(engine.receive(forward(3), caller, 23).actions, caller, 491);
        let mut now = 24;
        if forward_status == 408 {
            // Only the caller's BYE has reached its deadline. The reverse
            // request still owns its slot and can complete successfully.
            now = 32_021;
            let expired = engine.tick(now);
            assert!(expired.iter().any(|action| {
                matches!(action, Action::Send {peer, bytes} if *peer == caller && bytes.starts_with(b"SIP/2.0 408 "))
            }));
            assert_eq!(engine.dialog_event_snapshot().unwrap().active.len(), 1);
        }
        check(
            engine
                .receive(refresh_response(&right, reverse_status, None), caller, now)
                .actions,
            callee,
            reverse_status,
        );
        if reverse_status == 403 {
            check(
                engine.receive(forward(3), caller, now + 1).actions,
                caller,
                491,
            );
        }
        if forward_status != 408 {
            check(
                engine
                    .receive(refresh_response(&left, 200, None), callee, now + 2)
                    .actions,
                caller,
                200,
            );
        }
        check(
            engine.receive(reverse, callee, now + 3).actions,
            callee,
            reverse_status,
        );
        check(
            engine.receive(forward(2), caller, now + 4).actions,
            caller,
            forward_status,
        );
        assert!(
            engine
                .receive(forward(4), caller, now + 5)
                .actions
                .is_empty()
        );
        let events = engine.drain_dialog_events().unwrap();
        assert!(!events.gap);
        assert_eq!(events.events.len(), 2);
        assert_eq!(events.events[0].kind, Kind::Confirmed);
        assert_eq!(events.events[1].kind, Kind::Ended(EndReason::Bye));
        assert_eq!(events.events[0].id, events.events[1].id);
        assert!(engine.dialog_event_snapshot().unwrap().active.is_empty());
    }
}

#[test]
fn reverse_direction_refresh_keeps_both_peers_pinned() {
    let (mut e, tag) = refresh_dialog();
    let wire = format!(
        "INVITE sip:a@client.invalid SIP/2.0\r\nVia: SIP/2.0/UDP asterisk-a.invalid:5070;branch=z9hG4bK-reverse\r\nFrom: <sip:100@sip.lab.invalid>;tag={tag}\r\nTo: <sip:a@client.invalid>;tag=caller\r\nCall-ID: c1\r\nCSeq: 1 INVITE\r\nRoute: <sip:127.0.0.1:5060;lr>\r\nMax-Forwards: 70\r\nContact: <sip:new-100@asterisk-a.invalid>\r\nContent-Length: 0\r\n\r\n"
    );
    let out = e.receive(msg(&wire), addr("127.0.0.1:5070"), 21);
    assert_eq!(sent(&out.actions[1]).0, addr("127.0.0.1:5061"));
    let fwd = sent(&out.actions[1]).1;
    assert_eq!(
        e.receive(
            refresh_response(&fwd, 200, Some("sip:new-a@client.invalid")),
            addr("127.0.0.1:5061"),
            22
        )
        .actions
        .len(),
        1
    );
    let ack = wire
        .replace(
            "INVITE sip:a@client.invalid",
            "ACK sip:new-a@client.invalid",
        )
        .replace("CSeq: 1 INVITE", "CSeq: 1 ACK")
        .replace("z9hG4bK-reverse", "z9hG4bK-reverse-ack")
        .replace("Contact: <sip:new-100@asterisk-a.invalid>\r\n", "");
    let out = e.receive(msg(&ack), addr("127.0.0.1:5070"), 23);
    assert_eq!(sent(&out.actions[0]).0, addr("127.0.0.1:5061"));
}
#[test]
fn bye_completion_prevents_late_refresh_from_recreating_dialog() {
    let (mut e, tag) = refresh_dialog();
    let refresh = in_dialog(
        "INVITE",
        "sip:100@asterisk-a.invalid",
        &tag,
        2,
        "z9hG4bK-bye-race-refresh",
        Some("sip:new-a@client.invalid"),
    );
    let fwd_refresh = sent(&e.receive(refresh, addr("127.0.0.1:5061"), 21).actions[1]).1;
    let bye = in_dialog(
        "BYE",
        "sip:100@asterisk-a.invalid",
        &tag,
        3,
        "z9hG4bK-bye-race",
        None,
    );
    let fwd_bye = sent(&e.receive(bye, addr("127.0.0.1:5061"), 22).actions[0]).1;
    assert_eq!(
        e.receive(
            refresh_response(&fwd_bye, 200, None),
            addr("127.0.0.1:5070"),
            23
        )
        .actions
        .len(),
        1
    );
    assert!(
        e.receive(
            refresh_response(&fwd_refresh, 200, Some("sip:new@asterisk-a.invalid")),
            addr("127.0.0.1:5070"),
            24
        )
        .actions
        .is_empty()
    );
    let ack = in_dialog(
        "ACK",
        "sip:new@asterisk-a.invalid",
        &tag,
        2,
        "z9hG4bK-late-ack",
        None,
    );
    assert!(
        e.receive(ack, addr("127.0.0.1:5061"), 25)
            .actions
            .is_empty()
    );
}
#[test]
fn refresh_rejects_route_escape_and_wrong_response_tag() {
    let (mut e, tag) = refresh_dialog();
    let bad = in_dialog(
        "INVITE",
        "sip:100@asterisk-a.invalid",
        &tag,
        2,
        "z9hG4bK-bad-param",
        Some("sip:a@client.invalid;maddr=attacker.invalid"),
    );
    assert!(matches!(
        sent(&e.receive(bad, addr("127.0.0.1:5061"), 21).actions[0])
            .1
            .start_line(),
        ksip_sip::StartLine::Response { status: 488, .. }
    ));
    let invite = in_dialog(
        "INVITE",
        "sip:100@asterisk-a.invalid",
        &tag,
        2,
        "z9hG4bK-valid-refresh",
        Some("sip:a@client.invalid"),
    );
    let fwd = sent(&e.receive(invite, addr("127.0.0.1:5061"), 22).actions[1]).1;
    let good = refresh_response(&fwd, 200, Some("sip:new@asterisk-a.invalid"));
    let wrong = msg(&String::from_utf8(good.serialize())
        .unwrap()
        .replace(&format!(";tag={tag}"), ";tag=forged"));
    assert!(
        e.receive(wrong, addr("127.0.0.1:5070"), 23)
            .actions
            .is_empty()
    );
    assert_eq!(e.receive(good, addr("127.0.0.1:5070"), 24).actions.len(), 1);
}

#[test]
fn generation_pins_pending_work_retransmission_and_cancel() {
    let mut e = engine();
    let first = e.receive(invite(), addr("127.0.0.1:5061"), 0);
    let (id, rev) = first
        .actions
        .iter()
        .find_map(|a| {
            if let Action::Route { id, revision, .. } = a {
                Some((*id, *revision))
            } else {
                None
            }
        })
        .unwrap();
    assert_eq!(e.transaction_generation(id), Some(1));
    e.set_active_generation(2);
    assert_eq!(e.transaction_generation(id), Some(1));
    let retry = e.receive(invite(), addr("127.0.0.1:5061"), 1);
    assert!(
        retry
            .actions
            .iter()
            .all(|a| !matches!(a, Action::Route { .. }))
    );
    let next = msg(&String::from_utf8(invite().serialize())
        .unwrap()
        .replace("Call-ID: c1", "Call-ID: c2")
        .replace("z9hG4bK-client", "z9hG4bK-next"));
    let second = e.receive(next, addr("127.0.0.1:5061"), 2);
    let second_id = second
        .actions
        .iter()
        .find_map(|a| {
            if let Action::Route { id, .. } = a {
                Some(*id)
            } else {
                None
            }
        })
        .unwrap();
    assert_eq!(e.transaction_generation(second_id), Some(2));
    assert_eq!(e.live_generations(), vec![1, 2]);
    let cancel = invite().derive_cancel().unwrap();
    e.receive(cancel, addr("127.0.0.1:5061"), 3);
    assert_eq!(e.transaction_generation(id), Some(1));
    assert!(
        e.complete_route(
            id,
            rev,
            RouteDecision::Relay {
                uri: "sip:100@asterisk-a.invalid".into()
            },
            4
        )
        .is_empty()
    );
}
#[test]
fn fork_branches_inherit_original_generation_after_swap() {
    let mut e = fork_engine(8);
    let first = e.receive(invite(), addr("127.0.0.1:5061"), 0);
    let (id, rev) = first
        .actions
        .iter()
        .find_map(|a| {
            if let Action::Route { id, revision, .. } = a {
                Some((*id, *revision))
            } else {
                None
            }
        })
        .unwrap();
    e.set_active_generation(9);
    let out = e.complete_route(
        id,
        rev,
        RouteDecision::Fork {
            uri: "sip:100@asterisk-a.invalid".into(),
            parallel: true,
        },
        1,
    );
    assert_eq!(out.len(), 2);
    assert_eq!(e.transaction_generation(id), Some(1));
    assert_eq!(e.transaction_generation(TransactionId(id.0 + 1)), Some(1));
    assert_eq!(e.live_generations(), vec![1]);
}
#[test]
fn dialog_refresh_and_bye_keep_generation_until_drain() {
    let (mut e, tag) = refresh_dialog();
    e.set_active_generation(7);
    let refresh = in_dialog(
        "INVITE",
        "sip:100@asterisk-a.invalid",
        &tag,
        2,
        "z9hG4bK-gen-refresh",
        Some("sip:a@client.invalid"),
    );
    let fwd = sent(&e.receive(refresh, addr("127.0.0.1:5061"), 21).actions[1]).1;
    assert_eq!(e.transaction_generation(TransactionId(2)), Some(1));
    e.receive(
        refresh_response(&fwd, 200, Some("sip:100@asterisk-a.invalid")),
        addr("127.0.0.1:5070"),
        22,
    );
    let ack = in_dialog(
        "ACK",
        "sip:100@asterisk-a.invalid",
        &tag,
        2,
        "z9hG4bK-gen-ack",
        None,
    );
    e.receive(ack, addr("127.0.0.1:5061"), 23);
    e.tick(32023);
    assert_eq!(e.live_generations(), vec![1]);
    let bye = in_dialog(
        "BYE",
        "sip:100@asterisk-a.invalid",
        &tag,
        3,
        "z9hG4bK-gen-bye",
        None,
    );
    let out = e.receive(bye, addr("127.0.0.1:5061"), 32024);
    let fwd_bye = sent(&out.actions[0]).1;
    assert_eq!(e.transaction_generation(TransactionId(4)), Some(1));
    e.receive(
        refresh_response(&fwd_bye, 200, None),
        addr("127.0.0.1:5070"),
        32025,
    );
    e.tick(64025);
    assert!(e.live_generations().is_empty());
}

fn pending_initial(e: &mut Engine) -> (TransactionId, u64) {
    e.receive(invite(), addr("127.0.0.1:5061"), 0)
        .actions
        .into_iter()
        .find_map(|a| {
            if let Action::Route { id, revision, .. } = a {
                Some((id, revision))
            } else {
                None
            }
        })
        .unwrap()
}
#[test]
fn recovery_is_one_shot_and_invalidates_the_original_revision() {
    let mut e = engine();
    let (id, revision) = pending_initial(&mut e);
    e.set_active_generation(2);
    assert!(e.begin_recovery(id, revision, 2, 1).is_none());
    let action = e.begin_recovery(id, revision, 1, 2).unwrap();
    let new_revision = match action {
        Action::Route {
            id: actual,
            revision,
            admission,
            ..
        } => {
            assert_eq!(actual, id);
            assert!(admission.is_none());
            revision
        }
        _ => panic!("expected route"),
    };
    assert!(new_revision > revision);
    assert_eq!(e.transaction_generation(id), Some(1));
    assert!(
        e.complete_route(
            id,
            revision,
            RouteDecision::Relay {
                uri: "sip:100@asterisk-a.invalid".into()
            },
            3
        )
        .is_empty()
    );
    assert!(e.begin_recovery(id, new_revision, 1, 3).is_none());
    let failed = e.complete_route(id, new_revision, RouteDecision::Failed, 4);
    assert!(matches!(
        sent(&failed[0]).1.start_line(),
        ksip_sip::StartLine::Response { status: 500, .. }
    ));
    assert!(e.begin_recovery(id, new_revision, 1, 5).is_none());
}
#[test]
fn recovery_rejects_timeout_cancel_denial_and_committed_relay() {
    let mut e = engine();
    let (id, revision) = pending_initial(&mut e);
    assert!(e.begin_recovery(id, revision + 1, 1, 1).is_none());
    assert!(e.begin_recovery(id, revision, 1, 32000).is_none());
    e.receive(invite().derive_cancel().unwrap(), addr("127.0.0.1:5061"), 2);
    assert!(e.begin_recovery(id, revision, 1, 3).is_none());
    let mut e = engine();
    let (id, revision) = pending_initial(&mut e);
    e.complete_route(
        id,
        revision,
        RouteDecision::Reply {
            status: 403,
            reason: "Forbidden".into(),
        },
        1,
    );
    assert!(e.begin_recovery(id, revision, 1, 2).is_none());
    let mut e = engine();
    let (id, revision) = pending_initial(&mut e);
    let sends = e.complete_route(
        id,
        revision,
        RouteDecision::Relay {
            uri: "sip:100@asterisk-a.invalid".into(),
        },
        1,
    );
    assert_eq!(sends.len(), 1); // Transport outcome may be unknown after this action.
    assert!(e.begin_recovery(id, revision + 1, 1, 2).is_none());
}
#[test]
fn recovery_never_applies_to_group_or_registered_flow() {
    let mut e = fork_engine(8);
    let (id, revision) = pending_initial(&mut e);
    assert!(e.begin_recovery(id, revision, 1, 1).is_none());
    let mut e = Engine::new_registered(addr("127.0.0.1:5060"), "sip.lab.invalid".into(), 8);
    let (id, revision) = start_registered(&mut e);
    assert!(e.begin_recovery(id, revision, 1, 1).is_none());
}

#[test]
fn reinvite_accepts_asterisk_host_only_contact_on_same_pinned_authority() {
    let mut e = engine();
    let (_, _, initial) = route(&mut e);
    let initial_ok = response(&initial, 200, "OK");
    let wire = String::from_utf8(initial_ok.serialize()).unwrap().replace(
        "Contact: <sip:100@asterisk-a.invalid>",
        "Contact: <sip:127.0.0.1:5070>",
    );
    let initial_ok = msg(&wire);
    let tag = initial_ok
        .transaction_fields()
        .unwrap()
        .to_tag
        .unwrap()
        .to_owned();
    assert_eq!(
        e.receive(initial_ok, addr("127.0.0.1:5070"), 20)
            .actions
            .len(),
        1
    );
    let reinvite = in_dialog(
        "INVITE",
        "sip:127.0.0.1:5070",
        &tag,
        2,
        "z9hG4bK-asterisk-refresh",
        Some("sip:a@client.invalid"),
    );
    let sent_refresh = e.receive(reinvite, addr("127.0.0.1:5061"), 21);
    assert_eq!(sent_refresh.actions.len(), 2);
    let forwarded = sent(&sent_refresh.actions[1]).1;
    let wrong = refresh_response(&forwarded, 200, Some("sip:127.0.0.1:5099"));
    assert!(
        e.receive(wrong, addr("127.0.0.1:5070"), 22)
            .actions
            .is_empty()
    );
    let ok = refresh_response(&forwarded, 200, Some("sip:127.0.0.1:5070"));
    let forwarded_ok = e.receive(ok, addr("127.0.0.1:5070"), 23);
    assert_eq!(forwarded_ok.actions.len(), 1);
    assert_eq!(sent(&forwarded_ok.actions[0]).0, addr("127.0.0.1:5061"));
    let ack = in_dialog(
        "ACK",
        "sip:127.0.0.1:5070",
        &tag,
        2,
        "z9hG4bK-asterisk-refresh-ack",
        None,
    );
    assert_eq!(
        sent(&e.receive(ack, addr("127.0.0.1:5061"), 24).actions[0]).0,
        addr("127.0.0.1:5070")
    );
}

#[test]
fn operation_cas_pins_generation_and_invalidates_original_revision() {
    let mut e = engine();
    let (id, rev) = pending_initial(&mut e);
    assert!(e.begin_operation(id, rev, 9, 1, 100).is_none());
    assert!(e.begin_operation(id, rev, 1, 1, 0).is_none());
    let op = e.begin_operation(id, rev, 1, 1, 5000).unwrap();
    assert!(e.operation_pending(id, op, 1));
    assert!(!e.operation_pending(id, op, 9));
    assert!(
        e.complete_route(id, rev, RouteDecision::Failed, 2)
            .is_empty()
    );
    assert!(
        e.complete_route(
            id,
            op,
            RouteDecision::Relay {
                uri: "sip:100@asterisk-a.invalid".into()
            },
            2
        )
        .is_empty()
    );
    assert!(e.begin_recovery(id, op, 1, 2).is_none());
    e.set_active_generation(99);
    let resumed = e.finish_operation(id, op, 1, 3).unwrap();
    let new_rev = match resumed {
        Action::Route { revision, .. } => revision,
        _ => panic!("expected route"),
    };
    assert!(new_rev > op);
    assert_eq!(e.transaction_generation(id), Some(1));
    assert!(!e.operation_pending(id, op, 1));
    assert!(e.finish_operation(id, op, 1, 4).is_none());
    assert!(e.begin_operation(id, new_rev, 1, 4, 10).is_none());
    assert!(e.begin_recovery(id, new_rev, 1, 4).is_none());
    assert_eq!(
        e.complete_route(
            id,
            new_rev,
            RouteDecision::Relay {
                uri: "sip:100@asterisk-a.invalid".into()
            },
            5
        )
        .len(),
        1
    );
}
#[test]
fn operation_deadline_clamped_timeout_and_cancel_are_fail_closed() {
    let mut e = engine();
    let (id, rev) = pending_initial(&mut e);
    let op = e.begin_operation(id, rev, 1, 100, 5000).unwrap();
    assert_eq!(e.next_deadline(), Some(2100));
    assert!(e.finish_operation(id, op, 1, 2100).is_none());
    let timed = e.tick(2100);
    assert_eq!(timed.len(), 1);
    assert!(matches!(
        sent(&timed[0]).1.start_line(),
        ksip_sip::StartLine::Response { status: 504, .. }
    ));
    assert!(!e.operation_pending(id, op, 1));
    assert!(e.finish_operation(id, op, 1, 2101).is_none());
    let mut e = engine();
    let (id, rev) = pending_initial(&mut e);
    let op = e.begin_operation(id, rev, 1, 1, 500).unwrap();
    let cancelled = e.receive(invite().derive_cancel().unwrap(), addr("127.0.0.1:5061"), 2);
    assert_eq!(cancelled.actions.len(), 2);
    assert!(!e.operation_pending(id, op, 1));
    assert!(e.finish_operation(id, op, 1, 3).is_none());
    assert!(e.tick(501).is_empty());
}
#[test]
fn operation_denies_group_registered_recovery_and_post_send() {
    let mut e = fork_engine(8);
    let (id, rev) = pending_initial(&mut e);
    assert!(e.begin_operation(id, rev, 1, 1, 10).is_none());
    let mut e = Engine::new_registered(addr("127.0.0.1:5060"), "sip.lab.invalid".into(), 8);
    let (id, rev) = start_registered(&mut e);
    assert!(e.begin_operation(id, rev, 1, 1, 10).is_none());
    let mut e = engine();
    let (id, rev) = pending_initial(&mut e);
    let Action::Route {
        revision: new_rev, ..
    } = e.begin_recovery(id, rev, 1, 1).unwrap()
    else {
        panic!("expected route")
    };
    assert!(e.begin_operation(id, new_rev, 1, 2, 10).is_none());
    let mut e = engine();
    let (id, rev) = pending_initial(&mut e);
    e.complete_route(
        id,
        rev,
        RouteDecision::Relay {
            uri: "sip:100@asterisk-a.invalid".into(),
        },
        1,
    );
    assert!(e.begin_operation(id, rev + 1, 1, 2, 10).is_none());
}

#[test]
fn immutable_original_request_uri_survives_a_relay_rewrite() {
    let mut e = engine();
    let (id, revision) = pending_initial(&mut e);
    assert_eq!(
        e.transaction_request_uri(id),
        Some("sip:100@sip.lab.invalid")
    );
    e.complete_route(
        id,
        revision,
        RouteDecision::Relay {
            uri: "sip:100@asterisk-a.invalid".into(),
        },
        1,
    );
    assert_eq!(
        e.transaction_request_uri(id),
        Some("sip:100@sip.lab.invalid")
    );
    assert_eq!(e.transaction_request_uri(TransactionId(u64::MAX)), None);
}

#[test]
fn operation_deadline_never_exceeds_transaction_deadline() {
    let mut e = engine();
    let (id, rev) = pending_initial(&mut e);
    let op = e.begin_operation(id, rev, 1, 31999, 2000).unwrap();
    assert_eq!(e.next_deadline(), Some(32000));
    let out = e.tick(32000);
    assert_eq!(out.len(), 1);
    assert!(matches!(
        sent(&out[0]).1.start_line(),
        ksip_sip::StartLine::Response { status: 504, .. }
    ));
    assert!(e.finish_operation(id, op, 1, 32000).is_none());
}

fn sdp_body(ip: &str, port: u16) -> Vec<u8> {
    format!("v=0\r\no=- 1 1 IN IP4 {ip}\r\ns=KSIP\r\nc=IN IP4 {ip}\r\nt=0 0\r\nm=audio {port} RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=sendrecv\r\n").into_bytes()
}
fn sdp_message(message: Message, body: &[u8]) -> Message {
    let wire = String::from_utf8(message.serialize()).unwrap().replace(
        "Content-Length: 0\r\n\r\n",
        &format!(
            "Content-Type: application/sdp\r\nContent-Length: {}\r\n\r\n",
            body.len()
        ),
    );
    let mut bytes = wire.into_bytes();
    bytes.extend_from_slice(body);
    Message::parse_datagram(&bytes, &ParseLimits::default()).unwrap()
}
fn media_invite() -> Message {
    sdp_message(invite(), &sdp_body("10.2.0.4", 12000))
}
fn begin_media_offer(e: &mut Engine) -> ksip_transaction::MediaWork {
    let out = e.receive(media_invite(), addr("127.0.0.1:5061"), 0);
    let (id, revision) = out
        .actions
        .iter()
        .find_map(|a| {
            if let Action::Route { id, revision, .. } = a {
                Some((*id, *revision))
            } else {
                None
            }
        })
        .unwrap();
    let out = e.complete_route(
        id,
        revision,
        RouteDecision::Relay {
            uri: "sip:100@asterisk-a.invalid".into(),
        },
        1,
    );
    match &out[..] {
        [Action::Media(work)] => work.clone(),
        _ => panic!("expected one staged offer"),
    }
}
#[test]
fn media_offer_and_answer_are_staged_before_sip_and_bye_cleans_up() {
    use ksip_transaction::MediaPhase;
    let mut e = engine();
    assert!(e.enable_media());
    let offer = begin_media_offer(&mut e);
    assert_eq!(offer.phase, MediaPhase::Offer);
    assert!(e.media_pending(offer.id, offer.revision, offer.generation, offer.phase));
    assert!(e.media_work_current(&offer, 1));
    let mut spoofed = offer.clone();
    spoofed.relay_branch.push('x');
    assert!(!e.media_work_current(&spoofed, 1));
    let mut spoofed = offer.clone();
    spoofed.sdp.push(b'x');
    assert!(!e.media_work_current(&spoofed, 1));
    assert!(!e.media_work_current(&offer, 2001));
    assert!(e.tick(500).is_empty());
    let relay = sdp_body("10.2.0.12", 30000);
    let sent_invite = e.complete_media(
        offer.id,
        offer.revision,
        offer.generation,
        offer.phase,
        Ok(relay.clone()),
        501,
    );
    assert_eq!(sent_invite.len(), 1);
    let fwd = sent(&sent_invite[0]).1;
    assert_eq!(fwd.body(), relay);
    assert_eq!(
        fwd.transaction_fields().unwrap().via.branch,
        offer.relay_branch
    );
    assert!(
        e.complete_media(
            offer.id,
            offer.revision,
            offer.generation,
            offer.phase,
            Ok(relay.clone()),
            502
        )
        .is_empty()
    );
    let response = sdp_message(response(&fwd, 200, "OK"), &sdp_body("10.2.0.11", 14000));
    let tag = response
        .transaction_fields()
        .unwrap()
        .to_tag
        .unwrap()
        .to_owned();
    let staged = e.receive(response.clone(), addr("127.0.0.1:5070"), 503);
    let answer = match &staged.actions[..] {
        [Action::Media(work)] => work.clone(),
        _ => panic!("expected staged answer"),
    };
    assert_eq!(answer.phase, MediaPhase::Answer);
    assert_eq!(answer.relay_branch, offer.relay_branch);
    assert!(e.media_work_current(&answer, 503));
    assert!(
        e.receive(response.clone(), addr("127.0.0.1:5070"), 504)
            .actions
            .is_empty()
    );
    let cancel = e.receive(
        media_invite().derive_cancel().unwrap(),
        addr("127.0.0.1:5061"),
        505,
    );
    assert_eq!(cancel.actions.len(), 1);
    assert!(matches!(
        sent(&cancel.actions[0]).1.start_line(),
        ksip_sip::StartLine::Response { status: 200, .. }
    ));
    let answer_sdp = sdp_body("10.2.0.12", 30002);
    let out = e.complete_media(
        answer.id,
        answer.revision,
        answer.generation,
        answer.phase,
        Ok(answer_sdp.clone()),
        506,
    );
    assert!(!e.media_work_current(&answer, 506));
    assert_eq!(sent(&out[0]).1.body(), answer_sdp);
    let duplicate = e.receive(response, addr("127.0.0.1:5070"), 507);
    assert_eq!(sent(&duplicate.actions[0]).1.body(), answer_sdp);
    let ack = in_dialog(
        "ACK",
        "sip:100@asterisk-a.invalid",
        &tag,
        1,
        "z9hG4bK-media-ack",
        None,
    );
    assert_eq!(e.receive(ack, addr("127.0.0.1:5061"), 508).actions.len(), 1);
    let bye = in_dialog(
        "BYE",
        "sip:100@asterisk-a.invalid",
        &tag,
        2,
        "z9hG4bK-media-bye",
        None,
    );
    let fwd_bye = sent(&e.receive(bye, addr("127.0.0.1:5061"), 509).actions[0]).1;
    let done = e.receive(
        refresh_response(&fwd_bye, 200, None),
        addr("127.0.0.1:5070"),
        510,
    );
    assert!(done.actions.iter().any(|a| matches!(a,Action::Media(w)
        if w.phase==MediaPhase::Delete && w.relay_branch == offer.relay_branch)));
}
#[test]
fn media_cancel_before_offer_send_invalidates_and_schedules_one_delete() {
    use ksip_transaction::MediaPhase;
    let mut e = engine();
    e.enable_media();
    let offer = begin_media_offer(&mut e);
    assert_eq!(e.quiescence_snapshot().pending_media, 1);
    let out = e.receive(
        media_invite().derive_cancel().unwrap(),
        addr("127.0.0.1:5061"),
        2,
    );
    assert_eq!(
        out.actions
            .iter()
            .filter(|a| matches!(a,Action::Media(w) if w.phase==MediaPhase::Delete))
            .count(),
        1
    );
    assert!(out.actions.iter().any(|a| matches!(a,Action::Media(w)
        if w.phase==MediaPhase::Delete && w.relay_branch == offer.relay_branch)));
    assert!(out.actions.iter().any(|a| matches!(a,Action::Send{bytes,..} if Message::parse_datagram(bytes,&ParseLimits::default()).unwrap().start_line()==&ksip_sip::StartLine::Response{status:487,reason:"Request Terminated".into()})));
    assert!(!e.media_pending(offer.id, offer.revision, offer.generation, offer.phase));
    assert_eq!(e.quiescence_snapshot().pending_media, 0);
    assert!(!e.quiescence_snapshot().is_quiescent());
    assert!(!e.media_work_current(&offer, 2));
    assert!(
        e.complete_media(
            offer.id,
            offer.revision,
            offer.generation,
            offer.phase,
            Ok(sdp_body("10.2.0.12", 30000)),
            3
        )
        .is_empty()
    );
}
#[test]
fn media_answer_failure_never_forwards_raw_sdp_or_sends_487() {
    use ksip_transaction::MediaPhase;
    let mut e = engine();
    e.enable_media();
    let offer = begin_media_offer(&mut e);
    let fwd = sent(
        &e.complete_media(
            offer.id,
            offer.revision,
            offer.generation,
            offer.phase,
            Ok(sdp_body("10.2.0.12", 30000)),
            2,
        )[0],
    )
    .1;
    let response = sdp_message(response(&fwd, 200, "OK"), &sdp_body("10.2.0.11", 14000));
    let answer = match &e
        .receive(response.clone(), addr("127.0.0.1:5070"), 3)
        .actions[..]
    {
        [Action::Media(work)] => work.clone(),
        _ => panic!("expected answer"),
    };
    let failed = e.complete_media(
        answer.id,
        answer.revision,
        answer.generation,
        answer.phase,
        Err(()),
        4,
    );
    assert!(matches!(
        &failed[..],
        [Action::MediaFailure {
            phase: MediaPhase::Answer,
            ..
        }]
    ));
    assert!(
        e.receive(response, addr("127.0.0.1:5070"), 5)
            .actions
            .is_empty()
    );
    assert!(
        e.tick(3_600_003)
            .iter()
            .any(|a| matches!(a,Action::Media(w) if w.phase==MediaPhase::Delete))
    );
}

#[test]
fn media_offer_timeout_fails_closed_and_late_completion_is_stale() {
    use ksip_transaction::MediaPhase;
    let mut e = engine();
    e.enable_media();
    let offer = begin_media_offer(&mut e);
    let out = e.tick(2001);
    assert!(out.iter().any(|a| matches!(
        a,
        Action::MediaFailure {
            phase: MediaPhase::Offer,
            ..
        }
    )));
    assert_eq!(
        out.iter()
            .filter(|a| matches!(a,Action::Media(w) if w.phase==MediaPhase::Delete))
            .count(),
        1
    );
    assert!(out.iter().any(|a|matches!(a,Action::Send{bytes,..} if matches!(Message::parse_datagram(bytes,&ParseLimits::default()).unwrap().start_line(),ksip_sip::StartLine::Response{status:504,..}))));
    assert!(
        e.complete_media(
            offer.id,
            offer.revision,
            offer.generation,
            offer.phase,
            Ok(sdp_body("10.2.0.12", 30000)),
            2002
        )
        .is_empty()
    );
}
#[test]
fn media_late_success_cancels_negative_cleanup_without_raw_response() {
    use ksip_transaction::MediaPhase;
    let mut e = engine();
    e.enable_media();
    let offer = begin_media_offer(&mut e);
    let fwd = sent(
        &e.complete_media(
            offer.id,
            offer.revision,
            offer.generation,
            offer.phase,
            Ok(sdp_body("10.2.0.12", 30000)),
            2,
        )[0],
    )
    .1;
    let negative = e.receive(response(&fwd, 486, "Busy Here"), addr("127.0.0.1:5070"), 3);
    assert!(
        negative
            .actions
            .iter()
            .all(|a| !matches!(a,Action::Media(w) if w.phase==MediaPhase::Delete))
    );
    let late = sdp_message(response(&fwd, 200, "OK"), &sdp_body("10.2.0.11", 14000));
    let staged = e.receive(late, addr("127.0.0.1:5070"), 32002);
    let work = staged
        .actions
        .iter()
        .find_map(|action| match action {
            Action::Media(work) if work.phase == MediaPhase::Answer => Some(work),
            _ => None,
        })
        .unwrap();
    assert!(e.media_work_current(work, 32002));
    let mut spoofed = work.clone();
    spoofed.to_tag = Some("other".into());
    assert!(!e.media_work_current(&spoofed, 32002));
    assert!(!e.media_work_current(work, 34002));
    assert!(
        staged
            .actions
            .iter()
            .any(|a| matches!(a,Action::Media(w) if w.phase==MediaPhase::Answer))
    );
    assert!(
        staged
            .actions
            .iter()
            .all(|a| !matches!(a,Action::Media(w) if w.phase==MediaPhase::Delete))
    );
}
#[test]
fn media_profile_rejects_early_media_ack_sdp_and_renegotiation() {
    let mut e = engine();
    e.enable_media();
    let offer = begin_media_offer(&mut e);
    let fwd = sent(
        &e.complete_media(
            offer.id,
            offer.revision,
            offer.generation,
            offer.phase,
            Ok(sdp_body("10.2.0.12", 30000)),
            2,
        )[0],
    )
    .1;
    let early = sdp_message(
        response(&fwd, 183, "Session Progress"),
        &sdp_body("10.2.0.11", 14000),
    );
    assert!(
        e.receive(early, addr("127.0.0.1:5070"), 3)
            .actions
            .is_empty()
    );
    let ok = sdp_message(response(&fwd, 200, "OK"), &sdp_body("10.2.0.11", 14000));
    let tag = ok.transaction_fields().unwrap().to_tag.unwrap().to_owned();
    let staged = e.receive(ok, addr("127.0.0.1:5070"), 4);
    let work = match &staged.actions[..] {
        [Action::Media(w)] => w.clone(),
        _ => panic!("expected answer"),
    };
    e.complete_media(
        work.id,
        work.revision,
        work.generation,
        work.phase,
        Ok(sdp_body("10.2.0.12", 30002)),
        5,
    );
    let ack = sdp_message(
        in_dialog(
            "ACK",
            "sip:100@asterisk-a.invalid",
            &tag,
            1,
            "z9hG4bK-sdp-ack",
            None,
        ),
        &sdp_body("10.2.0.4", 12000),
    );
    assert!(e.receive(ack, addr("127.0.0.1:5061"), 6).actions.is_empty());
    let refresh = in_dialog(
        "INVITE",
        "sip:100@asterisk-a.invalid",
        &tag,
        2,
        "z9hG4bK-media-refresh",
        Some("sip:a@client.invalid"),
    );
    assert!(matches!(
        sent(&e.receive(refresh, addr("127.0.0.1:5061"), 7).actions[0])
            .1
            .start_line(),
        ksip_sip::StartLine::Response { status: 488, .. }
    ));
}

#[test]
fn rejected_late_answer_preserves_unavailable_ack_and_cached_failure() {
    let mut e = engine();
    assert!(e.enable_delayed_media());
    let (_, _, fwd) = route(&mut e);
    let upstream = addr("127.0.0.1:5070");
    let unavailable = response(&fwd, 503, "Service Unavailable");
    let initial = e.receive(unavailable.clone(), upstream, 11);
    let failure = sent(&initial.actions[0]);
    let ack = sent(&initial.actions[1]);
    assert!(matches!(
        failure.1.start_line(),
        ksip_sip::StartLine::Response { status: 500, .. }
    ));
    assert!(
        matches!(ack.1.start_line(), ksip_sip::StartLine::Request {method,..} if method=="ACK")
    );
    // A delayed-offer 2xx without SDP cannot establish the dialog.
    assert!(
        e.receive(response(&fwd, 200, "OK"), upstream, 12)
            .actions
            .is_empty()
    );
    let repeated = e.receive(unavailable, upstream, 13);
    assert_eq!(repeated.actions.len(), 1);
    assert_eq!(sent(&repeated.actions[0]), ack);
    let replay = e.receive(invite(), addr("127.0.0.1:5061"), 14);
    assert_eq!(sent(&replay.actions[0]), failure);
    let valid = sdp_message(response(&fwd, 200, "OK"), &sdp_body("10.2.0.11", 14000));
    let accepted = e.receive(valid, upstream, 15);
    assert!(
        matches!(accepted.actions.as_slice(), [Action::Media(work)] if work.phase == ksip_transaction::MediaPhase::Offer)
    );
}

fn delayed_offer(e: &mut Engine) -> (Message, String, ksip_transaction::MediaWork) {
    assert!(e.enable_delayed_media());
    let (_, _, forwarded) = route(e);
    assert!(forwarded.body().is_empty());
    let ok = sdp_message(
        response(&forwarded, 200, "OK"),
        &sdp_body("10.2.0.11", 14000),
    );
    let tag = ok.transaction_fields().unwrap().to_tag.unwrap().to_owned();
    assert!(
        e.receive(ok.clone(), addr("127.0.0.1:5071"), 11)
            .actions
            .is_empty()
    );
    let out = e.receive(ok.clone(), addr("127.0.0.1:5070"), 12);
    let offer = match &out.actions[..] {
        [Action::Media(work)] => work.clone(),
        _ => panic!("expected staged delayed offer"),
    };
    (ok, tag, offer)
}

fn delayed_ack(tag: &str) -> Message {
    sdp_message(
        in_dialog(
            "ACK",
            "sip:100@asterisk-a.invalid",
            tag,
            1,
            "z9hG4bK-delayed-ack",
            None,
        ),
        &sdp_body("10.2.0.4", 12000),
    )
}

#[test]
fn delayed_media_stages_offer_and_ack_answer_and_caches_retransmissions() {
    use ksip_transaction::MediaPhase;
    let mut e = engine();
    e.set_active_generation(7);
    let (ok, tag, offer) = delayed_offer(&mut e);
    assert_eq!(offer.phase, MediaPhase::Offer);
    assert_eq!(offer.from_tag, tag);
    assert_eq!(offer.to_tag, None);
    assert_eq!(offer.generation, 7);
    assert!(e.media_work_current(&offer, 12));
    let mut forged = offer.clone();
    forged.from_tag.push('x');
    assert!(!e.media_work_current(&forged, 12));
    assert!(
        e.receive(ok.clone(), addr("127.0.0.1:5070"), 13)
            .actions
            .is_empty()
    );
    let rewritten_offer = sdp_body("10.2.0.12", 30000);
    assert!(
        e.complete_media(
            offer.id,
            offer.revision + 1,
            offer.generation,
            offer.phase,
            Ok(rewritten_offer.clone()),
            14
        )
        .is_empty()
    );
    assert!(
        e.complete_media(
            offer.id,
            offer.revision,
            offer.generation + 1,
            offer.phase,
            Ok(rewritten_offer.clone()),
            14
        )
        .is_empty()
    );
    let sent_ok = e.complete_media(
        offer.id,
        offer.revision,
        offer.generation,
        offer.phase,
        Ok(rewritten_offer.clone()),
        14,
    );
    assert_eq!(sent_ok.len(), 1);
    assert_eq!(sent(&sent_ok[0]).0, addr("127.0.0.1:5061"));
    assert_eq!(sent(&sent_ok[0]).1.body(), rewritten_offer);
    assert!(
        e.complete_media(
            offer.id,
            offer.revision,
            offer.generation,
            offer.phase,
            Ok(rewritten_offer.clone()),
            15
        )
        .is_empty()
    );
    let duplicate = e.receive(ok, addr("127.0.0.1:5070"), 16);
    assert_eq!(sent(&duplicate.actions[0]).1.body(), rewritten_offer);

    let ack = delayed_ack(&tag);
    assert!(
        e.receive(ack.clone(), addr("127.0.0.1:5062"), 17)
            .actions
            .is_empty()
    );
    let forged_ack = delayed_ack("wrong-tag");
    assert!(
        e.receive(forged_ack, addr("127.0.0.1:5061"), 18)
            .actions
            .is_empty()
    );
    let out = e.receive(ack.clone(), addr("127.0.0.1:5061"), 19);
    let answer = match &out.actions[..] {
        [Action::Media(work)] => work.clone(),
        _ => panic!("expected staged ACK answer"),
    };
    assert_eq!(answer.phase, MediaPhase::Answer);
    assert_eq!(answer.from_tag, tag);
    assert_eq!(answer.to_tag.as_deref(), Some("caller"));
    assert_eq!(answer.relay_branch, offer.relay_branch);
    assert!(
        e.receive(ack.clone(), addr("127.0.0.1:5061"), 20)
            .actions
            .is_empty()
    );
    let rewritten_answer = sdp_body("10.2.0.12", 30002);
    let sent_ack = e.complete_media(
        answer.id,
        answer.revision,
        answer.generation,
        answer.phase,
        Ok(rewritten_answer.clone()),
        21,
    );
    assert_eq!(sent_ack.len(), 1);
    let (peer, forwarded_ack) = sent(&sent_ack[0]);
    assert_eq!(peer, addr("127.0.0.1:5070"));
    assert!(
        matches!(forwarded_ack.start_line(), ksip_sip::StartLine::Request { method, .. } if method == "ACK")
    );
    assert_eq!(forwarded_ack.body(), rewritten_answer);
    assert!(
        e.complete_media(
            answer.id,
            answer.revision,
            answer.generation,
            answer.phase,
            Ok(rewritten_answer),
            22
        )
        .is_empty()
    );
    let duplicate = e.receive(ack, addr("127.0.0.1:5061"), 23);
    assert_eq!(duplicate.actions.len(), 1);
    assert_eq!(sent(&duplicate.actions[0]).1, forwarded_ack);

    let bye = in_dialog(
        "BYE",
        "sip:100@asterisk-a.invalid",
        &tag,
        2,
        "z9hG4bK-delayed-bye",
        None,
    );
    let forwarded_bye = sent(&e.receive(bye, addr("127.0.0.1:5061"), 24).actions[0]).1;
    let done = e.receive(
        refresh_response(&forwarded_bye, 200, None),
        addr("127.0.0.1:5070"),
        25,
    );
    let deletes: Vec<_> = done
        .actions
        .iter()
        .filter_map(|a| match a {
            Action::Media(w) if w.phase == MediaPhase::Delete => Some(w),
            _ => None,
        })
        .collect();
    assert_eq!(deletes.len(), 1);
    assert_eq!(deletes[0].relay_branch, offer.relay_branch);
    assert_eq!(deletes[0].from_tag, tag);
    assert_eq!(deletes[0].to_tag.as_deref(), Some("caller"));
}

#[test]
fn delayed_media_offer_timeout_and_missing_ack_cleanup_are_fenced() {
    use ksip_transaction::MediaPhase;
    let mut e = engine();
    let (_, tag, offer) = delayed_offer(&mut e);
    let timeout = e.tick(2012);
    assert!(timeout.iter().any(|a| matches!(
        a,
        Action::MediaFailure {
            phase: MediaPhase::Offer,
            ..
        }
    )));
    let deletes: Vec<_> = timeout
        .iter()
        .filter_map(|a| match a {
            Action::Media(w) if w.phase == MediaPhase::Delete => Some(w),
            _ => None,
        })
        .collect();
    assert_eq!(deletes.len(), 1);
    assert_eq!(deletes[0].from_tag, tag);
    assert_eq!(deletes[0].to_tag, None);
    assert!(
        e.complete_media(
            offer.id,
            offer.revision,
            offer.generation,
            offer.phase,
            Ok(sdp_body("10.2.0.12", 30000)),
            2013
        )
        .is_empty()
    );

    let mut e = engine();
    let (_, tag, offer) = delayed_offer(&mut e);
    assert_eq!(
        e.complete_media(
            offer.id,
            offer.revision,
            offer.generation,
            offer.phase,
            Ok(sdp_body("10.2.0.12", 30000)),
            14
        )
        .len(),
        1
    );
    let expired = e.tick(32014);
    let deletes: Vec<_> = expired
        .iter()
        .filter_map(|a| match a {
            Action::Media(w) if w.phase == MediaPhase::Delete => Some(w),
            _ => None,
        })
        .collect();
    assert_eq!(deletes.len(), 1);
    assert_eq!(deletes[0].from_tag, tag);
    assert_eq!(deletes[0].to_tag, None);
    assert!(
        e.receive(delayed_ack(&tag), addr("127.0.0.1:5061"), 32015)
            .actions
            .is_empty()
    );
}

fn received_proof(
    source_revision: u64,
    destination_revision: u64,
    generation: u64,
    destination: &str,
) -> ksip_transaction::ReceivedUdpProof {
    let mut admission = registered_admission();
    admission.source_contact = "sip:alice@10.0.0.2:5061".into();
    ksip_transaction::ReceivedUdpProof::from_host_verified(
        admission,
        addr("127.0.0.1:5061"),
        source_revision,
        "sip:bob@10.0.0.3:5062".into(),
        addr(destination),
        destination_revision,
        generation,
    )
}
fn received_invite() -> Message {
    let wire = String::from_utf8(registered_invite().serialize()).unwrap();
    msg(&wire
        .replace("alice@127.0.0.1:5061", "alice@10.0.0.2:5061")
        .replace(";branch=z9hG4bK-reg", ";branch=z9hG4bK-reg;rport"))
}
fn start_received(e: &mut Engine) -> (TransactionId, u64) {
    e.receive_registered_received(
        received_invite(),
        received_proof(1, 2, 1, "127.0.0.1:5062"),
        0,
    )
    .actions
    .into_iter()
    .find_map(|a| match a {
        Action::Route { id, revision, .. } => Some((id, revision)),
        _ => None,
    })
    .unwrap()
}
#[test]
fn received_udp_routing_uses_only_pinned_host_destination() {
    let mut e = Engine::new_registered(addr("127.0.0.1:5060"), "sip.lab.invalid".into(), 8);
    let mut admission = registered_admission();
    admission.source_contact = "sip:alice@10.0.0.2:5061".into();
    assert!(
        e.receive_registered(received_invite(), addr("127.0.0.1:5061"), admission, 0)
            .actions
            .is_empty()
    );
    let (id, revision) = start_received(&mut e);
    let output = e.complete_registered_received(
        id,
        revision,
        "sip:bob@location.invalid",
        &received_proof(1, 2, 1, "127.0.0.1:5062"),
        1,
    );
    let (peer, forwarded) = sent(&output[0]);
    assert_eq!(peer, addr("127.0.0.1:5062"));
    assert!(
        matches!(forwarded.start_line(), ksip_sip::StartLine::Request { uri, .. } if uri == "sip:bob@10.0.0.3:5062")
    );
}
#[test]
fn received_udp_rejects_stale_rebind_aba_or_cross_generation_proof() {
    for stale in [
        received_proof(2, 2, 1, "127.0.0.1:5062"),
        received_proof(1, 3, 1, "127.0.0.1:5062"),
        received_proof(1, 2, 2, "127.0.0.1:5062"),
        received_proof(1, 2, 1, "127.0.0.1:5063"),
    ] {
        let mut e = Engine::new_registered(addr("127.0.0.1:5060"), "sip.lab.invalid".into(), 8);
        let (id, rev) = start_received(&mut e);
        assert!(
            e.complete_registered_received(id, rev, "sip:bob@location.invalid", &stale, 1)
                .is_empty()
        );
        assert!(
            e.complete_registered_received(
                id,
                rev,
                "sip:bob@location.invalid",
                &received_proof(1, 2, 1, "127.0.0.1:5062"),
                2
            )
            .is_empty()
        );
    }
    let mut e = Engine::new_registered(addr("127.0.0.1:5060"), "sip.lab.invalid".into(), 8);
    assert!(
        e.receive_registered_received(
            received_invite(),
            received_proof(1, 2, 2, "127.0.0.1:5062"),
            0
        )
        .actions
        .is_empty()
    );
    let (id, rev) = start_received(&mut e);
    e.set_active_generation(2);
    assert_eq!(
        e.complete_registered_received(
            id,
            rev,
            "sip:bob@location.invalid",
            &received_proof(1, 2, 1, "127.0.0.1:5062"),
            1
        )
        .len(),
        1
    );
}
#[test]
fn received_udp_dialog_pins_endpoints_and_rejects_unverified_refresh_targets() {
    let mut e = Engine::new_registered(addr("127.0.0.1:5060"), "sip.lab.invalid".into(), 8);
    let (id, rev) = start_received(&mut e);
    let output = e.complete_registered_received(
        id,
        rev,
        "sip:bob@location.invalid",
        &received_proof(1, 2, 1, "127.0.0.1:5062"),
        1,
    );
    let forwarded = sent(&output[0]).1;
    let ok = refresh_response(&forwarded, 200, Some("sip:bob@10.0.0.3:5062"));
    let tag = ok.transaction_fields().unwrap().to_tag.unwrap().to_owned();
    assert_eq!(e.receive(ok, addr("127.0.0.1:5062"), 2).actions.len(), 1);
    let in_dialog = |method: &str, branch: &str, cseq: u32, contact: Option<&str>| {
        let contact = contact
            .map(|c| format!("Contact: <{c}>\r\n"))
            .unwrap_or_default();
        msg(&format!(
            "{method} sip:bob@10.0.0.3:5062 SIP/2.0\r\nVia: SIP/2.0/UDP 10.0.0.2:5061;branch={branch};rport\r\nFrom: <sip:alice@sip.lab.invalid>;tag=alice-tag\r\nTo: <sip:bob@sip.lab.invalid>;tag={tag}\r\nCall-ID: registered-1\r\nCSeq: {cseq} {method}\r\nRoute: <sip:127.0.0.1:5060;lr>\r\nMax-Forwards: 70\r\n{contact}Content-Length: 0\r\n\r\n"
        ))
    };
    let ack = in_dialog("ACK", "z9hG4bK-nat-ack", 1, None);
    assert_eq!(
        sent(&e.receive(ack, addr("127.0.0.1:5061"), 3).actions[0]).0,
        addr("127.0.0.1:5062")
    );
    let bad = in_dialog(
        "INVITE",
        "z9hG4bK-nat-bad",
        2,
        Some("sip:attacker@10.0.0.2:5061"),
    );
    let rejected = e.receive(bad, addr("127.0.0.1:5061"), 4);
    assert!(matches!(
        sent(&rejected.actions[0]).1.start_line(),
        ksip_sip::StartLine::Response { status: 488, .. }
    ));
    let good = in_dialog(
        "INVITE",
        "z9hG4bK-nat-good",
        3,
        Some("sip:alice@10.0.0.2:5061"),
    );
    let pending = e.receive(good, addr("127.0.0.1:5061"), 5);
    let forwarded_refresh = sent(&pending.actions[1]).1;
    let bad_ok = refresh_response(&forwarded_refresh, 200, Some("sip:attacker@10.0.0.3:5062"));
    assert!(
        e.receive(bad_ok, addr("127.0.0.1:5062"), 6)
            .actions
            .is_empty()
    );
    let valid_ok = refresh_response(&forwarded_refresh, 200, Some("sip:bob@10.0.0.3:5062"));
    assert_eq!(
        e.receive(valid_ok, addr("127.0.0.1:5062"), 7).actions.len(),
        1
    );
    let bye = in_dialog("BYE", "z9hG4bK-nat-bye", 4, None);
    assert_eq!(
        sent(&e.receive(bye, addr("127.0.0.1:5061"), 8).actions[0]).0,
        addr("127.0.0.1:5062")
    );
}
