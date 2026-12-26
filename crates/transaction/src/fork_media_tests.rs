//! Native completion tests through public fork-media admission.
use super::*;

fn addr(s: &str) -> SocketAddr {
    s.parse().unwrap()
}
fn parse(s: &str) -> Message {
    Message::parse_datagram(s.as_bytes(), &ksip_sip::ParseLimits::default()).unwrap()
}
fn body(ip: &str) -> Vec<u8> {
    format!("v=0\r\no=- 1 1 IN IP4 {ip}\r\ns=KSIP\r\nc=IN IP4 {ip}\r\nt=0 0\r\nm=audio 12000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=sendrecv\r\n").into_bytes()
}
fn with_body(message: Message, body: &[u8]) -> Message {
    let wire = String::from_utf8(message.serialize()).unwrap().replace(
        "Content-Length: 0\r\n\r\n",
        &format!(
            "Content-Type: application/sdp\r\nContent-Length: {}\r\n\r\n",
            body.len()
        ),
    );
    let mut wire = wire.into_bytes();
    wire.extend_from_slice(body);
    Message::parse_datagram(&wire, &ksip_sip::ParseLimits::default()).unwrap()
}

#[test]
fn admitted_parallel_fork_reserves_group_before_staging_offers() {
    let ingress = addr("127.0.0.1:5061");
    let mut engine = Engine::new(Config {
        advertised: addr("127.0.0.1:5060"),
        trusted_ingress: ingress,
        upstream: addr("127.0.0.1:5070"),
        alternate: Some(addr("127.0.0.1:5071")),
        domain: "sip.lab.invalid".into(),
        target_domain: "asterisk-a.invalid".into(),
        max_transactions: 8,
    });
    assert!(engine.enable_fork_media());
    let invite = parse(
        "INVITE sip:111@sip.lab.invalid SIP/2.0\r\nVia: SIP/2.0/UDP client.invalid:5061;branch=z9hG4bK-offer\r\nFrom: <sip:a@client.invalid>;tag=caller\r\nTo: <sip:111@sip.lab.invalid>\r\nCall-ID: media-offer\r\nCSeq: 1 INVITE\r\nMax-Forwards: 70\r\nContact: <sip:a@client.invalid>\r\nContent-Length: 0\r\n\r\n",
    );
    let incoming = engine.receive(with_body(invite, &body("10.2.0.4")), ingress, 0);
    let (id, revision) = incoming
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
            uri: "sip:111@asterisk-a.invalid".into(),
            parallel: true,
        },
        1,
    );
    assert_eq!(engine.forks.len(), 1);
    assert_eq!(engine.quiescence_snapshot().fork_groups, 1);
    assert_eq!(engine.quiescence_snapshot().pending_media, 2);
    assert_eq!(engine.quiescence_snapshot().fork_media_reservations, 2);
    assert!(
        staged
            .iter()
            .all(|action| matches!(action, Action::Media(work) if work.phase == MediaPhase::Offer))
    );
    let offers: Vec<_> = staged
        .iter()
        .filter_map(|action| match action {
            Action::Media(work) => Some(work.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(offers.len(), 2);
    assert_ne!(offers[0].id, offers[1].id);
    assert_ne!(offers[0].relay_branch, offers[1].relay_branch);
    assert!(
        engine
            .fork_media_ownership
            .register_tag(offers[0].id, offers[0].generation, "tag")
    );
    assert!(
        engine
            .fork_media_ownership
            .register_tag(offers[1].id, offers[1].generation, "tag")
    );
    let first_answer = engine
        .fork_media_ownership
        .answer_id(offers[0].id, offers[0].generation, "tag")
        .unwrap();
    let second_answer = engine
        .fork_media_ownership
        .answer_id(offers[1].id, offers[1].generation, "tag")
        .unwrap();
    let first_cleanup = engine
        .fork_media_ownership
        .cleanup_id(offers[0].id, offers[0].generation, None)
        .unwrap();
    let second_cleanup = engine
        .fork_media_ownership
        .cleanup_id(offers[1].id, offers[1].generation, None)
        .unwrap();
    assert_ne!(first_answer, second_answer);
    assert_ne!(first_cleanup, second_cleanup);
    assert!(
        engine.next_id > first_answer.0
            && engine.next_id > second_answer.0
            && engine.next_id > first_cleanup.0
            && engine.next_id > second_cleanup.0
    );
    for offer in offers {
        assert!(engine.media_work_current(&offer, 1));
        let actions = engine.complete_media(
            offer.id,
            offer.revision,
            offer.generation,
            offer.phase,
            Ok(body("10.2.0.12")),
            2,
        );
        assert!(matches!(&actions[..], [Action::Send { .. }]));
        assert!(
            engine
                .complete_media(
                    offer.id,
                    offer.revision,
                    offer.generation,
                    offer.phase,
                    Ok(body("10.2.0.12")),
                    2
                )
                .is_empty()
        );
    }
}

#[test]
fn invalid_offer_rolls_back_unexposed_branch_reservations() {
    let ingress = addr("127.0.0.1:5061");
    let mut engine = Engine::new(Config {
        advertised: addr("127.0.0.1:5060"),
        trusted_ingress: ingress,
        upstream: addr("127.0.0.1:5070"),
        alternate: Some(addr("127.0.0.1:5071")),
        domain: "sip.lab.invalid".into(),
        target_domain: "asterisk-a.invalid".into(),
        max_transactions: 8,
    });
    assert!(engine.enable_fork_media());
    let invite = parse(
        "INVITE sip:111@sip.lab.invalid SIP/2.0\r\nVia: SIP/2.0/UDP client.invalid:5061;branch=z9hG4bK-empty\r\nFrom: <sip:a@client.invalid>;tag=caller\r\nTo: <sip:111@sip.lab.invalid>\r\nCall-ID: media-empty\r\nCSeq: 1 INVITE\r\nMax-Forwards: 70\r\nContact: <sip:a@client.invalid>\r\nContent-Length: 0\r\n\r\n",
    );
    let incoming = engine.receive(invite, ingress, 0);
    let (id, revision) = incoming
        .actions
        .iter()
        .find_map(|action| match action {
            Action::Route { id, revision, .. } => Some((*id, *revision)),
            _ => None,
        })
        .unwrap();
    let actions = engine.complete_route(
        id,
        revision,
        RouteDecision::Fork {
            uri: "sip:111@asterisk-a.invalid".into(),
            parallel: true,
        },
        1,
    );
    assert!(
        !actions
            .iter()
            .any(|action| matches!(action, Action::Media(_)))
    );
    assert!(engine.forks.is_empty());
    assert_eq!(engine.quiescence_snapshot().fork_media_reservations, 0);
}

#[test]
fn serial_failure_discards_dormant_credit_and_releases_cleaned_branch() {
    let ingress = addr("127.0.0.1:5061");
    let mut engine = Engine::new(Config {
        advertised: addr("127.0.0.1:5060"),
        trusted_ingress: ingress,
        upstream: addr("127.0.0.1:5070"),
        alternate: Some(addr("127.0.0.1:5071")),
        domain: "sip.lab.invalid".into(),
        target_domain: "asterisk-a.invalid".into(),
        max_transactions: 8,
    });
    assert!(engine.enable_fork_media());
    let invite = parse(
        "INVITE sip:111@sip.lab.invalid SIP/2.0\r\nVia: SIP/2.0/UDP client.invalid:5061;branch=z9hG4bK-serial\r\nFrom: <sip:a@client.invalid>;tag=caller\r\nTo: <sip:111@sip.lab.invalid>\r\nCall-ID: media-serial\r\nCSeq: 1 INVITE\r\nMax-Forwards: 70\r\nContact: <sip:a@client.invalid>\r\nContent-Length: 0\r\n\r\n",
    );
    let incoming = engine.receive(with_body(invite, &body("10.2.0.4")), ingress, 0);
    let (id, revision) = incoming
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
            uri: "sip:111@asterisk-a.invalid".into(),
            parallel: false,
        },
        1,
    );
    let [Action::Media(offer)] = &staged[..] else {
        panic!("expected one serial offer")
    };
    let actions = engine.complete_media(
        offer.id,
        offer.revision,
        offer.generation,
        offer.phase,
        Err(()),
        2,
    );
    assert_eq!(engine.quiescence_snapshot().fork_media_reservations, 1);
    let cleanup = actions
        .iter()
        .find_map(|action| match action {
            Action::Media(work) if work.phase == MediaPhase::Delete => Some(work.clone()),
            _ => None,
        })
        .expect("expected cleanup");
    assert!(engine.media_unsent_fork_cleanup_current(&cleanup));
    engine.complete_media(
        cleanup.id,
        cleanup.revision,
        cleanup.generation,
        cleanup.phase,
        Ok(Vec::new()),
        3,
    );
    assert_eq!(engine.quiescence_snapshot().fork_media_reservations, 0);
}

#[test]
fn cancel_fences_both_unsent_offers_before_sealed_cleanup() {
    let ingress = addr("127.0.0.1:5061");
    let mut engine = Engine::new(Config {
        advertised: addr("127.0.0.1:5060"),
        trusted_ingress: ingress,
        upstream: addr("127.0.0.1:5070"),
        alternate: Some(addr("127.0.0.1:5071")),
        domain: "sip.lab.invalid".into(),
        target_domain: "asterisk-a.invalid".into(),
        max_transactions: 8,
    });
    assert!(engine.enable_fork_media());
    let invite = parse(
        "INVITE sip:111@sip.lab.invalid SIP/2.0\r\nVia: SIP/2.0/UDP client.invalid:5061;branch=z9hG4bK-cancel\r\nFrom: <sip:a@client.invalid>;tag=caller\r\nTo: <sip:111@sip.lab.invalid>\r\nCall-ID: media-cancel\r\nCSeq: 1 INVITE\r\nMax-Forwards: 70\r\nContact: <sip:a@client.invalid>\r\nContent-Length: 0\r\n\r\n",
    );
    let invite = with_body(invite, &body("10.2.0.4"));
    let incoming = engine.receive(invite.clone(), ingress, 0);
    let (id, revision) = incoming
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
            uri: "sip:111@asterisk-a.invalid".into(),
            parallel: true,
        },
        1,
    );
    let offers: Vec<_> = staged
        .iter()
        .filter_map(|action| match action {
            Action::Media(work) => Some(work.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(offers.len(), 2);
    let outcome = engine.receive(invite.derive_cancel().unwrap(), ingress, 2);
    let cleanups: Vec<_> = outcome
        .actions
        .iter()
        .filter_map(|action| match action {
            Action::Media(work) if work.phase == MediaPhase::Delete => Some(work.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(cleanups.len(), 2);
    assert_ne!(cleanups[0].relay_branch, cleanups[1].relay_branch);
    for cleanup in &cleanups {
        assert!(cleanup.seal_branch);
        assert!(engine.media_unsent_fork_cleanup_current(cleanup));
        let mut forged = cleanup.clone();
        forged.relay_branch.push('x');
        assert!(!engine.media_unsent_fork_cleanup_current(&forged));
    }
    let statuses: Vec<_> = outcome
        .actions
        .iter()
        .filter_map(|action| match action {
            Action::Send { bytes, .. } => {
                Message::parse_datagram(bytes, &ksip_sip::ParseLimits::default())
                    .ok()
                    .and_then(|message| match message.start_line() {
                        StartLine::Response { status, .. } => Some(*status),
                        _ => None,
                    })
            }
            _ => None,
        })
        .collect();
    assert_eq!(statuses, vec![200, 487]);
    for offer in offers {
        assert!(!engine.media_work_current(&offer, 2));
        assert!(
            engine
                .complete_media(
                    offer.id,
                    offer.revision,
                    offer.generation,
                    offer.phase,
                    Ok(body("10.2.0.12")),
                    3
                )
                .is_empty()
        );
    }
    let first = &cleanups[0];
    let second = &cleanups[1];
    assert_ne!(first.id, second.id);
    engine.complete_media(
        first.id,
        first.revision,
        first.generation,
        first.phase,
        Ok(Vec::new()),
        4,
    );
    assert_eq!(engine.quiescence_snapshot().fork_media_reservations, 1);
    engine.complete_media(
        second.id,
        second.revision,
        second.generation,
        second.phase,
        Err(()),
        4,
    );
    assert_eq!(engine.quiescence_snapshot().fork_media_reservations, 1);
    engine.complete_media(
        second.id,
        second.revision,
        second.generation,
        second.phase,
        Ok(Vec::new()),
        5,
    );
    assert_eq!(engine.quiescence_snapshot().fork_media_reservations, 1);
}

#[test]
fn timed_out_and_failed_offers_are_fenced_and_aggregated() {
    for timeout in [false, true] {
        let ingress = addr("127.0.0.1:5061");
        let mut engine = Engine::new(Config {
            advertised: addr("127.0.0.1:5060"),
            trusted_ingress: ingress,
            upstream: addr("127.0.0.1:5070"),
            alternate: Some(addr("127.0.0.1:5071")),
            domain: "sip.lab.invalid".into(),
            target_domain: "asterisk-a.invalid".into(),
            max_transactions: 8,
        });
        assert!(engine.enable_fork_media());
        let invite = parse(
            "INVITE sip:111@sip.lab.invalid SIP/2.0\r\nVia: SIP/2.0/UDP client.invalid:5061;branch=z9hG4bK-timeout\r\nFrom: <sip:a@client.invalid>;tag=caller\r\nTo: <sip:111@sip.lab.invalid>\r\nCall-ID: media-timeout\r\nCSeq: 1 INVITE\r\nMax-Forwards: 70\r\nContact: <sip:a@client.invalid>\r\nContent-Length: 0\r\n\r\n",
        );
        let incoming = engine.receive(with_body(invite, &body("10.2.0.4")), ingress, 0);
        let (id, revision) = incoming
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
                uri: "sip:111@asterisk-a.invalid".into(),
                parallel: true,
            },
            1,
        );
        let offers: Vec<_> = staged
            .iter()
            .filter_map(|action| match action {
                Action::Media(work) => Some(work.clone()),
                _ => None,
            })
            .collect();
        assert_eq!(offers.len(), 2);
        let mut actions = Vec::new();
        if timeout {
            actions.extend(engine.tick(2001));
        } else {
            let first = &offers[0];
            let result = engine.complete_media(
                first.id,
                first.revision,
                first.generation,
                first.phase,
                Err(()),
                2,
            );
            assert!(
                !result
                    .iter()
                    .any(|action| matches!(action, Action::Send { peer, .. } if *peer == ingress))
            );
            actions.extend(result);
            let second = &offers[1];
            actions.extend(engine.complete_media(
                second.id,
                second.revision,
                second.generation,
                second.phase,
                Err(()),
                3,
            ));
        }
        let cleanups: Vec<_> = actions
            .iter()
            .filter_map(|action| match action {
                Action::Media(work) if work.phase == MediaPhase::Delete => Some(work),
                _ => None,
            })
            .collect();
        assert_eq!(cleanups.len(), 2);
        assert!(
            cleanups
                .iter()
                .all(|work| work.seal_branch && engine.media_unsent_fork_cleanup_current(work))
        );
        let statuses: Vec<_> = actions
            .iter()
            .filter_map(|action| match action {
                Action::Send { bytes, .. } => {
                    Message::parse_datagram(bytes, &ksip_sip::ParseLimits::default())
                        .ok()
                        .and_then(|message| match message.start_line() {
                            StartLine::Response { status, .. } => Some(*status),
                            _ => None,
                        })
                }
                _ => None,
            })
            .collect();
        assert_eq!(statuses, vec![if timeout { 504 } else { 500 }]);
        for offer in offers {
            assert!(!engine.media_work_current(&offer, 2001));
            assert!(
                engine
                    .complete_media(
                        offer.id,
                        offer.revision,
                        offer.generation,
                        offer.phase,
                        Ok(body("10.2.0.12")),
                        2002
                    )
                    .is_empty()
            );
        }
    }
}

#[test]
fn accepted_branch_fences_a_sibling_whose_offer_has_not_completed() {
    let ingress = addr("127.0.0.1:5061");
    let mut engine = Engine::new(Config {
        advertised: addr("127.0.0.1:5060"),
        trusted_ingress: ingress,
        upstream: addr("127.0.0.1:5070"),
        alternate: Some(addr("127.0.0.1:5071")),
        domain: "sip.lab.invalid".into(),
        target_domain: "asterisk-a.invalid".into(),
        max_transactions: 8,
    });
    assert!(engine.enable_fork_media());
    let invite = parse(
        "INVITE sip:111@sip.lab.invalid SIP/2.0\r\nVia: SIP/2.0/UDP client.invalid:5061;branch=z9hG4bK-winner\r\nFrom: <sip:a@client.invalid>;tag=caller\r\nTo: <sip:111@sip.lab.invalid>\r\nCall-ID: media-winner\r\nCSeq: 1 INVITE\r\nMax-Forwards: 70\r\nContact: <sip:a@client.invalid>\r\nContent-Length: 0\r\n\r\n",
    );
    let incoming = engine.receive(with_body(invite, &body("10.2.0.4")), ingress, 0);
    let (id, revision) = incoming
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
            uri: "sip:111@asterisk-a.invalid".into(),
            parallel: true,
        },
        1,
    );
    let offers: Vec<_> = staged
        .iter()
        .filter_map(|action| match action {
            Action::Media(work) => Some(work.clone()),
            _ => None,
        })
        .collect();
    let winner = &offers[0];
    let loser = &offers[1];
    let sent = engine.complete_media(
        winner.id,
        winner.revision,
        winner.generation,
        winner.phase,
        Ok(body("10.2.0.12")),
        2,
    );
    let [Action::Send { peer, bytes }] = &sent[..] else {
        panic!("expected winner INVITE")
    };
    let destination = *peer;
    let request = Message::parse_datagram(bytes, &ksip_sip::ParseLimits::default()).unwrap();
    let wire = String::from_utf8(request.local_response(200, "OK").unwrap())
        .unwrap()
        .replace(
            "Content-Length:",
            "Contact: <sip:111@winner.invalid>\r\nContent-Length:",
        );
    let outcome = engine.receive(with_body(parse(&wire), &body("10.2.0.11")), destination, 3);
    let [Action::Media(answer)] = &outcome.actions[..] else {
        panic!("expected answer")
    };
    let result = engine.complete_media(
        answer.id,
        answer.revision,
        answer.generation,
        answer.phase,
        Ok(body("10.2.0.12")),
        4,
    );
    assert!(
        result
            .iter()
            .any(|action| matches!(action, Action::Send { peer, .. } if *peer == ingress))
    );
    let cleanup = result
        .iter()
        .find_map(|action| match action {
            Action::Media(work) if work.phase == MediaPhase::Delete => Some(work.clone()),
            _ => None,
        })
        .unwrap();
    assert_eq!(cleanup.relay_branch, loser.relay_branch);
    assert!(cleanup.seal_branch && engine.media_unsent_fork_cleanup_current(&cleanup));
    assert!(!engine.media_work_current(loser, 4));
    assert!(
        engine
            .complete_media(
                loser.id,
                loser.revision,
                loser.generation,
                loser.phase,
                Ok(body("10.2.0.12")),
                5
            )
            .is_empty()
    );
    engine.complete_media(
        cleanup.id,
        cleanup.revision,
        cleanup.generation,
        cleanup.phase,
        Ok(Vec::new()),
        5,
    );
    assert_eq!(engine.quiescence_snapshot().fork_media_reservations, 1);
    let tag = answer.to_tag.as_ref().unwrap();
    let bye = parse(&format!(
        "BYE sip:111@winner.invalid SIP/2.0\r\nVia: SIP/2.0/UDP client.invalid:5061;branch=z9hG4bK-winner-bye\r\nFrom: <sip:a@client.invalid>;tag=caller\r\nTo: <sip:111@sip.lab.invalid>;tag={tag}\r\nCall-ID: media-winner\r\nCSeq: 2 BYE\r\nRoute: <sip:127.0.0.1:5060;lr>\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n"
    ));
    let forwarded = engine.receive(bye, ingress, 6);
    let [Action::Send { bytes, .. }] = &forwarded.actions[..] else {
        panic!("expected BYE")
    };
    let bye = Message::parse_datagram(bytes, &ksip_sip::ParseLimits::default()).unwrap();
    let response = Message::parse_datagram(
        &bye.local_response(200, "OK").unwrap(),
        &ksip_sip::ParseLimits::default(),
    )
    .unwrap();
    let outcome = engine.receive(response, destination, 7);
    let tagged = outcome
        .actions
        .iter()
        .find_map(|action| match action {
            Action::Media(work) if work.phase == MediaPhase::Delete => Some(work.clone()),
            _ => None,
        })
        .expect("expected tagged cleanup");
    assert_eq!(tagged.to_tag.as_ref(), Some(tag));
    assert!(!tagged.seal_branch);
    assert_ne!(tagged.id, winner.id);
    assert_eq!(engine.fork_media_cleanup_parent(&tagged), Some(winner.id));
    assert!(engine.fork_media_cleanup_current(&tagged));
    engine.complete_media(
        tagged.id,
        tagged.revision,
        tagged.generation,
        tagged.phase,
        Ok(Vec::new()),
        8,
    );
    assert!(!engine.fork_media_cleanup_current(&tagged));
    assert_eq!(engine.quiescence_snapshot().fork_media_reservations, 1);
    let expiry = engine.tick(32_004);
    let base = expiry
        .iter()
        .find_map(|action| match action {
            Action::Media(work) if work.phase == MediaPhase::Delete && work.to_tag.is_none() => {
                Some(work.clone())
            }
            _ => None,
        })
        .expect("expected sealed base cleanup");
    assert!(base.seal_branch && engine.media_unsent_fork_cleanup_current(&base));
    assert_eq!(engine.fork_media_cleanup_parent(&base), Some(winner.id));
    engine.complete_media(
        base.id,
        base.revision,
        base.generation,
        base.phase,
        Ok(Vec::new()),
        32_005,
    );
    assert_eq!(engine.quiescence_snapshot().fork_media_reservations, 0);
    for stale in [&tagged, &base, answer] {
        assert!(engine.fork_media_work(stale));
        assert!(engine.fork_media_parent(stale).is_none());
        assert!(!engine.fork_media_cleanup_current(stale));
    }
}

#[test]
fn distinct_branches_complete_answers_without_staling_each_other() {
    let ingress = addr("127.0.0.1:5061");
    let mut engine = Engine::new(Config {
        advertised: addr("127.0.0.1:5060"),
        trusted_ingress: ingress,
        upstream: addr("127.0.0.1:5070"),
        alternate: Some(addr("127.0.0.1:5071")),
        domain: "sip.lab.invalid".into(),
        target_domain: "asterisk-a.invalid".into(),
        max_transactions: 8,
    });
    assert!(engine.enable_fork_media());
    let invite = parse(
        "INVITE sip:111@sip.lab.invalid SIP/2.0\r\nVia: SIP/2.0/UDP client.invalid:5061;branch=z9hG4bK-media-fork\r\nFrom: <sip:a@client.invalid>;tag=caller\r\nTo: <sip:111@sip.lab.invalid>\r\nCall-ID: media-fork\r\nCSeq: 1 INVITE\r\nMax-Forwards: 70\r\nContact: <sip:a@client.invalid>\r\nContent-Length: 0\r\n\r\n",
    );
    let outcome = engine.receive(with_body(invite, &body("10.2.0.4")), ingress, 0);
    let (id, revision) = outcome
        .actions
        .iter()
        .find_map(|action| match action {
            Action::Route { id, revision, .. } => Some((*id, *revision)),
            _ => None,
        })
        .unwrap();
    let sent = engine.complete_route(
        id,
        revision,
        RouteDecision::Fork {
            uri: "sip:111@asterisk-a.invalid".into(),
            parallel: true,
        },
        1,
    );
    let offers: Vec<_> = sent
        .iter()
        .filter_map(|action| match action {
            Action::Media(work) if work.phase == MediaPhase::Offer => Some(work.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(offers.len(), 2);
    let mut legs = Vec::new();
    for offer in offers {
        let sent = engine.complete_media(
            offer.id,
            offer.revision,
            offer.generation,
            offer.phase,
            Ok(body("10.2.0.12")),
            2,
        );
        let [Action::Send { peer, bytes }] = &sent[..] else {
            panic!("expected INVITE")
        };
        legs.push((
            *peer,
            Message::parse_datagram(bytes, &ksip_sip::ParseLimits::default()).unwrap(),
        ));
    }
    let mut answers = Vec::new();
    for (i, (peer, request)) in legs.iter().enumerate() {
        let wire = String::from_utf8(request.local_response(200, "OK").unwrap()).unwrap();
        let parsed = parse(&wire);
        let old_tag = parsed.transaction_fields().unwrap().to_tag.unwrap();
        let wire = wire
            .replace(&format!(";tag={old_tag}"), &format!(";tag=branch{i}"))
            .replace(
                "Content-Length:",
                &format!("Contact: <sip:111@host{i}.invalid>\r\nContent-Length:"),
            );
        let outcome = engine.receive(
            with_body(parse(&wire), &body("10.2.0.11")),
            *peer,
            10 + i as u64,
        );
        let [Action::Media(work)] = &outcome.actions[..] else {
            panic!("expected answer")
        };
        answers.push(work.clone());
    }
    assert_ne!(answers[0].relay_branch, answers[1].relay_branch);
    assert_ne!(answers[0].id, answers[1].id);
    for (i, answer) in answers.iter().enumerate() {
        assert!(engine.media_work_current(answer, 12 + i as u64));
        let sent = engine.complete_media(
            answer.id,
            answer.revision,
            answer.generation,
            answer.phase,
            Ok(body("10.2.0.12")),
            12 + i as u64,
        );
        assert!(
            sent.iter()
                .any(|action| matches!(action, Action::Send { peer, .. } if *peer == ingress))
        );
        assert!(
            engine
                .complete_media(
                    answer.id,
                    answer.revision,
                    answer.generation,
                    answer.phase,
                    Ok(body("10.2.0.12")),
                    12 + i as u64
                )
                .is_empty()
        );
    }
    assert_eq!(engine.forks[0].candidates.len(), 2);
    assert!(engine.forks[0].accepted);
    assert_eq!(
        engine
            .dialogs
            .iter()
            .filter(|dialog| dialog.media_ready)
            .count(),
        2
    );
    for (i, (peer, _)) in legs.iter().enumerate() {
        let ack = parse(&format!(
            "ACK sip:111@host{i}.invalid SIP/2.0\r\nVia: SIP/2.0/UDP client.invalid:5061;branch=z9hG4bK-ack{i}\r\nFrom: <sip:a@client.invalid>;tag=caller\r\nTo: <sip:111@sip.lab.invalid>;tag=branch{i}\r\nCall-ID: media-fork\r\nCSeq: 1 ACK\r\nRoute: <sip:127.0.0.1:5060;lr>\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n"
        ));
        let outcome = engine.receive(ack, ingress, 20 + i as u64);
        assert!(
            outcome.actions.iter().any(
                |action| matches!(action, Action::Send { peer: target, .. } if target == peer)
            )
        );
    }
}

// Each response below carries the same native Via branch, as when one
// downstream proxy forks to multiple UASs.
fn same_branch_fixture() -> (Engine, Message, SocketAddr, SocketAddr, Message) {
    let ingress = addr("127.0.0.1:5061");
    let mut engine = Engine::new(Config {
        advertised: addr("127.0.0.1:5060"),
        trusted_ingress: ingress,
        upstream: addr("127.0.0.1:5070"),
        alternate: Some(addr("127.0.0.1:5071")),
        domain: "sip.lab.invalid".into(),
        target_domain: "asterisk-a.invalid".into(),
        max_transactions: 32,
    });
    assert!(engine.enable_fork_media());
    let invite = with_body(
        parse(
            "INVITE sip:111@sip.lab.invalid SIP/2.0\r\nVia: SIP/2.0/UDP client.invalid:5061;branch=z9hG4bK-multi\r\nFrom: <sip:a@client.invalid>;tag=caller\r\nTo: <sip:111@sip.lab.invalid>\r\nCall-ID: media-multi\r\nCSeq: 1 INVITE\r\nMax-Forwards: 70\r\nContact: <sip:a@client.invalid>\r\nContent-Length: 0\r\n\r\n",
        ),
        &body("10.2.0.4"),
    );
    let incoming = engine.receive(invite.clone(), ingress, 0);
    let (id, revision) = incoming
        .actions
        .iter()
        .find_map(|action| match action {
            Action::Route { id, revision, .. } => Some((*id, *revision)),
            _ => None,
        })
        .unwrap();
    let offers = engine.complete_route(
        id,
        revision,
        RouteDecision::Fork {
            uri: "sip:111@asterisk-a.invalid".into(),
            parallel: true,
        },
        1,
    );
    let offer = offers
        .iter()
        .find_map(|action| match action {
            Action::Media(work) if work.phase == MediaPhase::Offer => Some(work.clone()),
            _ => None,
        })
        .unwrap();
    let sent = engine.complete_media(
        offer.id,
        offer.revision,
        offer.generation,
        offer.phase,
        Ok(body("10.2.0.12")),
        2,
    );
    let [Action::Send { peer, bytes }] = &sent[..] else {
        panic!("expected INVITE")
    };
    let request = Message::parse_datagram(bytes, &ksip_sip::ParseLimits::default()).unwrap();
    (engine, invite, ingress, *peer, request)
}

#[test]
fn delayed_wake_expires_dialog_and_branch_without_replaying_uncertain_cleanup() {
    for delete_succeeds in [true, false] {
        let (mut engine, _, _, peer, request) = same_branch_fixture();
        let primary = engine.forks[0].primary;
        let before = engine.quiescence_snapshot();
        assert!(engine.dispatch_first_send_failed(primary, 2).is_empty());
        assert_eq!(engine.quiescence_snapshot(), before);
        assert!(
            engine
                .transactions
                .iter()
                .find(|tx| tx.id == primary)
                .unwrap()
                .last_status
                .is_none()
        );
        let staged = engine.receive(tagged_answer(&request, "expiry", 200), peer, 3);
        let answer = staged
            .actions
            .iter()
            .find_map(|action| match action {
                Action::Media(work) if work.phase == MediaPhase::Answer => Some(work.clone()),
                _ => None,
            })
            .expect("staged answer");
        let completed = engine.complete_media(
            answer.id,
            answer.revision,
            answer.generation,
            answer.phase,
            Ok(body("10.2.0.12")),
            4,
        );
        // The accepted branch fences the sibling's still-pending offer.
        for work in completed.iter().filter_map(|action| match action {
            Action::Media(work) if work.phase == MediaPhase::Delete => Some(work),
            _ => None,
        }) {
            assert!(engine.fork_media_cleanup_current(work));
            assert!(
                engine
                    .complete_media(
                        work.id,
                        work.revision,
                        work.generation,
                        work.phase,
                        Ok(Vec::new()),
                        5,
                    )
                    .is_empty()
            );
        }
        assert_eq!(engine.dialogs.len(), 1);
        let expires = engine.dialogs[0].expires;
        assert!(
            expires
                > engine
                    .transactions
                    .iter()
                    .map(|tx| tx.deadline)
                    .max()
                    .unwrap()
        );
        let due = engine.tick(expires);
        assert!(engine.dialogs.is_empty());
        assert!(engine.transactions.is_empty());
        let deletes: Vec<_> = due
            .into_iter()
            .filter_map(|action| match action {
                Action::Media(work) if work.phase == MediaPhase::Delete => Some(work),
                _ => None,
            })
            .collect();
        assert_eq!(deletes.len(), 1);
        let tagged = &deletes[0];
        assert_eq!(tagged.to_tag.as_deref(), Some("expiry"));
        assert_eq!(tagged.relay_branch, answer.relay_branch);
        assert!(engine.fork_media_cleanup_current(tagged));
        assert!(engine.tick(expires + 1).is_empty());
        assert!(
            engine
                .complete_media(
                    answer.id,
                    answer.revision,
                    answer.generation,
                    answer.phase,
                    Ok(body("10.2.0.12")),
                    expires + 1,
                )
                .is_empty()
        );
        let followup = engine.complete_media(
            tagged.id,
            tagged.revision,
            tagged.generation,
            tagged.phase,
            if delete_succeeds {
                Ok(Vec::new())
            } else {
                Err(())
            },
            expires + 2,
        );
        assert!(!engine.fork_media_cleanup_current(tagged));
        if delete_succeeds {
            let [Action::Media(base)] = followup.as_slice() else {
                panic!("confirmed tagged deletion must release sealed base cleanup")
            };
            assert_eq!(base.phase, MediaPhase::Delete);
            assert!(base.to_tag.is_none());
            assert_eq!(base.relay_branch, tagged.relay_branch);
            assert!(engine.fork_media_cleanup_current(base));
            assert!(
                engine
                    .complete_media(
                        base.id,
                        base.revision,
                        base.generation,
                        base.phase,
                        Ok(Vec::new()),
                        expires + 3,
                    )
                    .is_empty()
            );
            assert!(engine.quiescence_snapshot().is_quiescent());
        } else {
            assert!(followup.is_empty());
            assert_eq!(engine.quiescence_snapshot().fork_media_reservations, 1);
            assert!(
                engine
                    .complete_media(
                        tagged.id,
                        tagged.revision,
                        tagged.generation,
                        tagged.phase,
                        Ok(Vec::new()),
                        expires + 3,
                    )
                    .is_empty()
            );
            assert_eq!(engine.quiescence_snapshot().fork_media_reservations, 1);
        }
        assert!(engine.tick(expires + LIFETIME).is_empty());
    }
}

fn tagged_answer(request: &Message, tag: &str, status: u16) -> Message {
    let wire = String::from_utf8(request.local_response(status, "OK").unwrap()).unwrap();
    let old = parse(&wire)
        .transaction_fields()
        .unwrap()
        .to_tag
        .unwrap()
        .to_owned();
    let wire = wire
        .replace(&format!(";tag={old}"), &format!(";tag={tag}"))
        .replace(
            "Content-Length:",
            &format!("Contact: <sip:111@{tag}.invalid>\r\nContent-Length:"),
        );
    with_body(parse(&wire), &body("10.2.0.11"))
}

fn dialog_request(method: &str, tag: &str, cseq: u32) -> Message {
    parse(&format!(
        "{method} sip:111@{tag}.invalid SIP/2.0\r\nVia: SIP/2.0/UDP client.invalid:5061;branch=z9hG4bK-{method}-{tag}\r\nFrom: <sip:a@client.invalid>;tag=caller\r\nTo: <sip:111@sip.lab.invalid>;tag={tag}\r\nCall-ID: media-multi\r\nCSeq: {cseq} {method}\r\nRoute: <sip:127.0.0.1:5060;lr>\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n"
    ))
}

#[test]
fn same_branch_tags_have_independent_pending_answers_caches_and_dialog_cleanup() {
    let (mut engine, _, ingress, peer, request) = same_branch_fixture();
    let responses = [
        tagged_answer(&request, "one", 200),
        tagged_answer(&request, "two", 202),
    ];
    let mut answers = Vec::new();
    for (i, response) in responses.iter().enumerate() {
        let outcome = engine.receive(response.clone(), peer, 3 + i as u64);
        let [Action::Media(work)] = &outcome.actions[..] else {
            panic!("expected only staged answer")
        };
        assert_eq!(work.phase, MediaPhase::Answer);
        answers.push(work.clone());
    }
    assert_eq!(answers[0].relay_branch, answers[1].relay_branch);
    assert_ne!(answers[0].id, answers[1].id);
    assert_eq!(answers[0].to_tag.as_deref(), Some("one"));
    assert_eq!(answers[1].to_tag.as_deref(), Some("two"));
    assert!(
        engine
            .receive(responses[0].clone(), peer, 5)
            .actions
            .is_empty()
    );
    assert!(
        engine
            .complete_media(
                answers[0].id,
                answers[0].revision,
                answers[0].generation + 1,
                MediaPhase::Answer,
                Ok(body("10.2.0.20")),
                5
            )
            .is_empty()
    );
    let mut cached = Vec::new();
    for (i, answer) in answers.iter().enumerate() {
        assert!(engine.media_work_current(answer, 6));
        let sent = engine.complete_media(
            answer.id,
            answer.revision,
            answer.generation,
            answer.phase,
            Ok(body(if i == 0 { "10.2.0.20" } else { "10.2.0.21" })),
            6 + i as u64,
        );
        let bytes = sent
            .iter()
            .find_map(|action| match action {
                Action::Send { peer, bytes } if *peer == ingress => Some(bytes.clone()),
                _ => None,
            })
            .expect("expected rewritten response");
        let response = Message::parse_datagram(&bytes, &ksip_sip::ParseLimits::default()).unwrap();
        assert!(
            matches!(response.start_line(), StartLine::Response { status, .. } if *status == if i == 0 { 200 } else { 202 })
        );
        assert_eq!(
            response.transaction_fields().unwrap().to_tag,
            Some(if i == 0 { "one" } else { "two" })
        );
        assert!(
            !bytes
                .windows(body("10.2.0.11").len())
                .any(|w| w == body("10.2.0.11"))
        );
        assert!(
            engine
                .complete_media(
                    answer.id,
                    answer.revision,
                    answer.generation,
                    answer.phase,
                    Ok(body("10.2.0.99")),
                    8
                )
                .is_empty()
        );
        cached.push(bytes);
    }
    for (i, response) in responses.iter().enumerate() {
        let retransmission = engine.receive(response.clone(), peer, 9 + i as u64);
        assert!(retransmission.actions.iter().any(
            |a| matches!(a, Action::Send { peer, bytes } if *peer == ingress && *bytes == cached[i])
        ));
        let ack = engine.receive(
            dialog_request("ACK", if i == 0 { "one" } else { "two" }, 1),
            ingress,
            11 + i as u64,
        );
        assert!(
            ack.actions
                .iter()
                .any(|a| matches!(a, Action::Send { peer: target, .. } if *target == peer))
        );
    }
    let mut deletes = Vec::new();
    for (i, tag) in ["one", "two"].iter().enumerate() {
        let sent = engine.receive(dialog_request("BYE", tag, 2), ingress, 13 + i as u64);
        let bytes = sent
            .actions
            .iter()
            .find_map(|a| match a {
                Action::Send {
                    peer: target,
                    bytes,
                } if *target == peer => Some(bytes),
                _ => None,
            })
            .expect("forwarded BYE");
        let bye = Message::parse_datagram(bytes, &ksip_sip::ParseLimits::default()).unwrap();
        let response = Message::parse_datagram(
            &bye.local_response(200, "OK").unwrap(),
            &ksip_sip::ParseLimits::default(),
        )
        .unwrap();
        let done = engine.receive(response, peer, 15 + i as u64);
        let delete = done
            .actions
            .iter()
            .find_map(|a| match a {
                Action::Media(work) if work.phase == MediaPhase::Delete => Some(work.clone()),
                _ => None,
            })
            .expect("tagged cleanup");
        assert_eq!(delete.to_tag.as_deref(), Some(*tag));
        assert!(!delete.seal_branch);
        deletes.push(delete);
    }
    assert_ne!(deletes[0].id, deletes[1].id);
    for delete in deletes {
        assert!(engine.fork_media_cleanup_current(&delete));
        engine.complete_media(
            delete.id,
            delete.revision,
            delete.generation,
            delete.phase,
            Ok(Vec::new()),
            18,
        );
        assert!(!engine.fork_media_cleanup_current(&delete));
    }
}

#[test]
fn failed_or_expired_tag_cannot_retire_a_live_sibling_or_replay_its_effect() {
    for timeout in [false, true] {
        let (mut engine, _, ingress, peer, request) = same_branch_fixture();
        let first = tagged_answer(&request, "slow", 200);
        let other = tagged_answer(&request, "ok", 200);
        let stage = |engine: &mut Engine, message, now| {
            let outcome = engine.receive(message, peer, now);
            let [Action::Media(work)] = &outcome.actions[..] else {
                panic!("expected staged answer")
            };
            assert!(engine.fork_media_parent(work).is_some());
            work.clone()
        };
        let slow = stage(&mut engine, first.clone(), 3);
        let good = stage(&mut engine, other.clone(), 15);
        let now = if timeout { 2003 } else { 16 };
        let actions = if timeout {
            engine.tick(now)
        } else {
            engine.complete_media(
                slow.id,
                slow.revision,
                slow.generation,
                slow.phase,
                Err(()),
                now,
            )
        };
        assert!(actions.iter().any(|a| matches!(a, Action::MediaFailure {id, phase: MediaPhase::Answer, ..} if *id == slow.id)));
        assert!(actions.iter().any(|a| matches!(a, Action::Media(work) if work.phase == MediaPhase::Delete && work.to_tag.as_deref() == Some("slow") && engine.fork_media_cleanup_current(work))));
        assert!(
            !actions
                .iter()
                .any(|a| matches!(a, Action::Send {peer, ..} if *peer == ingress))
        );
        assert!(!engine.media_work_current(&slow, now));
        assert!(engine.media_work_current(&good, now));
        assert!(engine.receive(first, peer, now).actions.is_empty());
        assert!(
            engine
                .complete_media(
                    slow.id,
                    slow.revision,
                    slow.generation,
                    slow.phase,
                    Ok(body("10.2.0.15")),
                    now
                )
                .is_empty()
        );
        let done = engine.complete_media(
            good.id,
            good.revision,
            good.generation,
            good.phase,
            Ok(body("10.2.0.16")),
            now + 1,
        );
        assert!(done.iter().any(|a| matches!(a, Action::Send {peer, bytes} if *peer == ingress && bytes.starts_with(b"SIP/2.0 200 "))));
        assert_eq!(engine.dialogs.len(), 1);
        assert!(engine.dialogs[0].media_ready);
        assert_eq!(engine.dialogs[0].callee_tag, "ok");
    }
}

#[test]
fn same_branch_denies_ninth_tag_without_exposing_its_sdp() {
    let (mut engine, _, ingress, peer, request) = same_branch_fixture();
    let mut ids = Vec::new();
    for i in 0..8 {
        let outcome = engine.receive(
            tagged_answer(&request, &format!("quota{i}"), 200),
            peer,
            3 + i,
        );
        let [Action::Media(work)] = &outcome.actions[..] else {
            panic!("expected admitted answer {i}")
        };
        assert!(!ids.contains(&work.id));
        ids.push(work.id);
    }
    let denied = engine.receive(tagged_answer(&request, "quota8", 200), peer, 12);
    assert!(denied.actions.iter().any(|a| matches!(
        a,
        Action::MediaFailure {
            phase: MediaPhase::Answer,
            ..
        }
    )));
    assert!(!denied.actions.iter().any(
        |a| matches!(a, Action::Media(work) if work.phase == MediaPhase::Answer)
            || matches!(a, Action::Send { peer, .. } if *peer == ingress)
    ));
}

#[test]
fn late_success_after_cancel_waits_for_relay_answer() {
    let (mut engine, invite, ingress, peer, request) = same_branch_fixture();
    engine.receive(invite.derive_cancel().unwrap(), ingress, 3);
    let outcome = engine.receive(tagged_answer(&request, "late", 200), peer, 4);
    let [Action::Media(answer)] = &outcome.actions[..] else {
        panic!("late 2xx must await relay")
    };
    assert_eq!(answer.phase, MediaPhase::Answer);
    let completed = engine.complete_media(
        answer.id,
        answer.revision,
        answer.generation,
        answer.phase,
        Ok(body("10.2.0.20")),
        5,
    );
    assert!(
        completed
            .iter()
            .any(|a| matches!(a, Action::Send { peer, .. } if *peer == ingress))
    );
}

fn early_final(request: &Message, tag: &str, with_sdp: bool) -> Message {
    if with_sdp {
        return tagged_answer(request, tag, 200);
    }
    let wire = String::from_utf8(request.local_response(200, "OK").unwrap()).unwrap();
    let old = parse(&wire)
        .transaction_fields()
        .unwrap()
        .to_tag
        .unwrap()
        .to_owned();
    parse(
        &wire
            .replace(&format!(";tag={old}"), &format!(";tag={tag}"))
            .replace(
                "Content-Length:",
                &format!("Contact: <sip:111@{tag}.invalid>\r\nContent-Length:"),
            ),
    )
}

#[test]
fn early_answer_is_reused_by_matching_and_empty_final_without_duplicate_effects() {
    for final_has_sdp in [false, true] {
        let (mut engine, _, ingress, peer, request) = same_branch_fixture();
        let early = tagged_answer(&request, "early", 183);
        let staged = engine.receive(early.clone(), peer, 3);
        let [Action::Media(answer)] = &staged.actions[..] else {
            panic!("183 with SDP must stage exactly one relay answer")
        };
        assert_eq!(answer.phase, MediaPhase::Answer);
        assert_eq!(answer.to_tag.as_deref(), Some("early"));
        let answer = answer.clone();
        assert!(
            engine
                .dialogs
                .iter()
                .all(|d| !d.media_ready && d.event.is_none()),
            "183 must not confirm a dialog"
        );
        assert!(engine.receive(early.clone(), peer, 4).actions.is_empty());
        let sent = engine.complete_media(
            answer.id,
            answer.revision,
            answer.generation,
            answer.phase,
            Ok(body("10.2.0.20")),
            5,
        );
        assert!(sent.iter().any(|a| matches!(a, Action::Send { peer, bytes } if *peer == ingress && bytes.starts_with(b"SIP/2.0 183 ") && bytes.windows(body("10.2.0.20").len()).any(|w| w == body("10.2.0.20")))));
        assert!(
            engine
                .dialogs
                .iter()
                .all(|d| !d.media_ready && d.event.is_none()),
            "relayed 183 must not confirm a dialog"
        );
        assert!(
            engine
                .complete_media(
                    answer.id,
                    answer.revision,
                    answer.generation,
                    answer.phase,
                    Ok(body("10.2.0.21")),
                    6
                )
                .is_empty()
        );
        let final_response = early_final(&request, "early", final_has_sdp);
        let final_actions = engine.receive(final_response.clone(), peer, 7).actions;
        assert!(
            !final_actions
                .iter()
                .any(|a| matches!(a, Action::Media(work) if work.phase == MediaPhase::Answer))
        );
        let bytes = final_actions
            .iter()
            .find_map(|a| match a {
                Action::Send { peer, bytes }
                    if *peer == ingress && bytes.starts_with(b"SIP/2.0 200 ") =>
                {
                    Some(bytes.clone())
                }
                _ => None,
            })
            .expect("final response forwarded");
        assert_eq!(
            bytes
                .windows(body("10.2.0.20").len())
                .any(|w| w == body("10.2.0.20")),
            final_has_sdp
        );
        assert!(
            !bytes
                .windows(body("10.2.0.11").len())
                .any(|w| w == body("10.2.0.11"))
        );
        assert_eq!(
            engine
                .dialogs
                .iter()
                .filter(|d| d.callee_tag == "early" && d.media_ready)
                .count(),
            1
        );
        let duplicate = engine.receive(final_response, peer, 8);
        assert!(
            !duplicate
                .actions
                .iter()
                .any(|a| matches!(a, Action::Media(work) if work.phase == MediaPhase::Answer))
        );
        assert!(duplicate.actions.iter().any(|a| matches!(a, Action::Send { peer, bytes: cached } if *peer == ingress && *cached == bytes)));
    }
}

#[test]
fn final_crossing_inflight_early_answer_waits_and_preserves_response_order() {
    for final_has_sdp in [false, true] {
        let (mut engine, _, ingress, peer, request) = same_branch_fixture();
        let early = tagged_answer(&request, "cross", 183);
        let staged = engine.receive(early, peer, 3);
        let [Action::Media(answer)] = &staged.actions[..] else {
            panic!("early answer")
        };
        let answer = answer.clone();
        let final_response = early_final(&request, "cross", final_has_sdp);
        assert!(
            engine
                .receive(final_response.clone(), peer, 4)
                .actions
                .is_empty()
        );
        assert!(engine.receive(final_response, peer, 5).actions.is_empty());
        assert!(
            engine
                .dialogs
                .iter()
                .all(|d| !d.media_ready && d.event.is_none())
        );
        let completed = engine.complete_media(
            answer.id,
            answer.revision,
            answer.generation,
            answer.phase,
            Ok(body("10.2.0.20")),
            6,
        );
        let responses: Vec<_> = completed
            .iter()
            .filter_map(|a| match a {
                Action::Send { peer, bytes } if *peer == ingress => Some(bytes),
                _ => None,
            })
            .collect();
        assert_eq!(responses.len(), 2);
        assert!(responses[0].starts_with(b"SIP/2.0 183 "));
        assert!(responses[1].starts_with(b"SIP/2.0 200 "));
        assert_eq!(
            responses[1]
                .windows(body("10.2.0.20").len())
                .any(|w| w == body("10.2.0.20")),
            final_has_sdp
        );
        assert!(
            !completed
                .iter()
                .any(|a| matches!(a, Action::Media(work) if work.phase == MediaPhase::Answer))
        );
        assert_eq!(
            engine
                .dialogs
                .iter()
                .filter(|d| d.callee_tag == "cross" && d.media_ready)
                .count(),
            1
        );
    }
}

#[test]
fn failed_early_answer_does_not_expose_unrewritten_sdp_or_confirm_dialog() {
    let (mut engine, _, ingress, peer, request) = same_branch_fixture();
    let staged = engine.receive(tagged_answer(&request, "failed", 183), peer, 3);
    let [Action::Media(answer)] = &staged.actions[..] else {
        panic!("early answer")
    };
    let answer = answer.clone();
    assert!(
        engine
            .receive(early_final(&request, "failed", true), peer, 4)
            .actions
            .is_empty()
    );
    let failed = engine.complete_media(
        answer.id,
        answer.revision,
        answer.generation,
        answer.phase,
        Err(()),
        5,
    );
    assert!(failed.iter().any(|a| matches!(
        a,
        Action::MediaFailure {
            phase: MediaPhase::Answer,
            ..
        }
    )));
    assert!(
        !failed
            .iter()
            .any(|a| matches!(a, Action::Send { peer, .. } if *peer == ingress))
    );
    assert!(engine.dialogs.is_empty());
    assert!(
        engine
            .complete_media(
                answer.id,
                answer.revision,
                answer.generation,
                answer.phase,
                Ok(body("10.2.0.20")),
                6
            )
            .is_empty()
    );
}

#[test]
fn changed_final_sdp_fails_closed_and_cleans_early_tag() {
    let (mut engine, _, ingress, peer, request) = same_branch_fixture();
    let staged = engine.receive(tagged_answer(&request, "changed", 183), peer, 3);
    let [Action::Media(answer)] = &staged.actions[..] else {
        panic!("early answer")
    };
    let answer = answer.clone();
    engine.complete_media(
        answer.id,
        answer.revision,
        answer.generation,
        answer.phase,
        Ok(body("10.2.0.20")),
        4,
    );
    let different = with_body(early_final(&request, "changed", false), &body("10.2.0.99"));
    let failed = engine.receive(different, peer, 5);
    assert!(!failed.actions.iter().any(|a| matches!(a, Action::Send { peer, bytes } if *peer == ingress && bytes.starts_with(b"SIP/2.0 200 "))));
    assert!(
        !failed
            .actions
            .iter()
            .any(|a| matches!(a, Action::Media(work) if work.phase == MediaPhase::Answer))
    );
    assert!(failed.actions.iter().any(|a| matches!(
        a,
        Action::MediaFailure {
            phase: MediaPhase::Answer,
            ..
        }
    )));
    assert!(failed.actions.iter().any(|a| matches!(a, Action::Media(work) if work.phase == MediaPhase::Delete && work.to_tag.as_deref() == Some("changed"))));
    assert!(engine.dialogs.is_empty());
}

#[test]
fn negative_final_cleans_early_tag_without_confirming_dialog() {
    let (mut engine, invite, ingress, peer, request) = same_branch_fixture();
    let staged = engine.receive(tagged_answer(&request, "loser", 183), peer, 3);
    let [Action::Media(answer)] = &staged.actions[..] else {
        panic!("early answer")
    };
    let answer = answer.clone();
    engine.complete_media(
        answer.id,
        answer.revision,
        answer.generation,
        answer.phase,
        Ok(body("10.2.0.20")),
        4,
    );
    let negative = request.local_response(486, "Busy Here").unwrap();
    assert!(
        engine
            .receive(invite.clone(), ingress, 4)
            .actions
            .iter()
            .any(|a| matches!(a, Action::Send { bytes, .. } if bytes.starts_with(b"SIP/2.0 183 ")))
    );
    let result = engine.receive(
        Message::parse_datagram(&negative, &ksip_sip::ParseLimits::default()).unwrap(),
        peer,
        5,
    );
    assert!(result.actions.iter().any(|a| matches!(a, Action::Media(work) if work.phase == MediaPhase::Delete && work.to_tag.as_deref() == Some("loser"))));
    assert!(
        !engine
            .receive(invite, ingress, 6)
            .actions
            .iter()
            .any(|a| matches!(a, Action::Send { bytes, .. } if bytes.starts_with(b"SIP/2.0 183 ")))
    );
    assert!(engine.dialogs.is_empty());
}

#[test]
fn cancel_then_terminated_early_branch_deletes_tagged_media() {
    let (mut engine, invite, ingress, peer, request) = same_branch_fixture();
    let staged = engine.receive(tagged_answer(&request, "cancelled", 183), peer, 3);
    let [Action::Media(answer)] = &staged.actions[..] else {
        panic!("early answer")
    };
    let answer = answer.clone();
    engine.complete_media(
        answer.id,
        answer.revision,
        answer.generation,
        answer.phase,
        Ok(body("10.2.0.20")),
        4,
    );
    let cancel = engine.receive(invite.derive_cancel().unwrap(), ingress, 5);
    assert!(cancel.actions.iter().any(|a| matches!(a, Action::Send { peer: target, bytes } if *target == peer && bytes.starts_with(b"CANCEL "))));
    let terminated = request.local_response(487, "Request Terminated").unwrap();
    let result = engine.receive(
        Message::parse_datagram(&terminated, &ksip_sip::ParseLimits::default()).unwrap(),
        peer,
        6,
    );
    assert!(result.actions.iter().any(|a| matches!(a, Action::Media(work) if work.phase == MediaPhase::Delete && work.to_tag.as_deref() == Some("cancelled"))));
    assert!(engine.dialogs.is_empty());
}
