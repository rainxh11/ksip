use ksip_media::{Action as MediaAction, Request};
use ksip_sip::{Message, ParseLimits, StartLine};
use ksip_transaction::{Action, Config, Engine, MediaPhase, MediaWork, RouteDecision};
use std::{
    net::{IpAddr, SocketAddr, UdpSocket},
    thread,
    time::{Duration, Instant},
};

fn message(wire: &str) -> Message {
    Message::parse_datagram(wire.as_bytes(), &ParseLimits::default()).unwrap()
}

fn sdp(ip: IpAddr, port: u16) -> Vec<u8> {
    format!("v=0\r\no=- 1 1 IN IP4 {ip}\r\ns=KSIP\r\nc=IN IP4 {ip}\r\nt=0 0\r\nm=audio {port} RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=sendrecv\r\n").into_bytes()
}

fn with_sdp(msg: Message, body: &[u8]) -> Message {
    let wire = String::from_utf8(msg.serialize()).unwrap().replace(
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

fn request(work: &MediaWork) -> Request {
    Request {
        id: work.id.0,
        revision: work.revision,
        generation: work.generation,
        call_id: work.call_id.clone(),
        from_tag: work.from_tag.clone(),
        to_tag: work.to_tag.clone(),
        action: match work.phase {
            MediaPhase::Offer => MediaAction::Offer,
            MediaPhase::Answer => MediaAction::Answer,
            MediaPhase::Delete => MediaAction::Delete,
        },
        sdp: work.sdp.clone(),
        source_ip: work.source_ip,
    }
}

fn wait_result(owner: &mut ksip::media::Coordinator) -> ksip_media::Completion {
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let mut results = owner.poll().unwrap();
        if !results.is_empty() {
            assert_eq!(results.len(), 1);
            return results.remove(0);
        }
        assert!(Instant::now() < deadline, "media worker timed out");
        thread::yield_now();
    }
}

#[test]
fn late_answer_crosses_fence_only_with_current_native_work() {
    exercise_late_answer(true);
}

#[test]
fn ordinary_relay_in_a_fork_profile_keeps_its_plain_session() {
    exercise_late_answer(false);
}

fn exercise_late_answer(fork: bool) {
    let probe = UdpSocket::bind("0.0.0.0:0").unwrap();
    probe.connect("10.255.255.1:9").unwrap();
    let ip = probe.local_addr().unwrap().ip();
    let daemon = UdpSocket::bind(SocketAddr::new(ip, 0)).unwrap();
    daemon
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let relay = daemon.local_addr().unwrap();
    let mock = thread::spawn(move || {
        let mut buf = [0u8; 16384];
        for expected in ["offer", "answer"] {
            let (size, peer) = daemon.recv_from(&mut buf).unwrap();
            let (cookie, body) = std::str::from_utf8(&buf[..size])
                .unwrap()
                .split_once(' ')
                .unwrap();
            let packet: serde_json::Value = serde_json::from_str(body).unwrap();
            assert_eq!(packet["command"], expected);
            if fork {
                let branch = packet["via-branch"].as_str().unwrap();
                assert!(branch.starts_with("z9hG4bK-ksip-"));
                assert_eq!(packet["call-id"], format!("ksip-fork-{branch}"));
            } else {
                assert!(packet.get("via-branch").is_none());
                assert_eq!(packet["call-id"], "late-proof");
            }
            let reply = serde_json::json!({"result":"ok", "sdp":String::from_utf8(sdp(ip, 30000)).unwrap()});
            daemon
                .send_to(format!("{cookie} {reply}").as_bytes(), peer)
                .unwrap();
        }
    });
    let ingress = SocketAddr::new(ip, 5061);
    let upstream = SocketAddr::new(ip, 5070);
    let mut engine = Engine::new(Config {
        advertised: SocketAddr::new(ip, 5060),
        trusted_ingress: ingress,
        upstream,
        alternate: Some(SocketAddr::new(ip, 5071)),
        domain: "sip.lab.invalid".into(),
        target_domain: "asterisk-a.invalid".into(),
        max_transactions: 8,
    });
    assert!(engine.enable_fork_media());
    let invite = message(
        "INVITE sip:111@sip.lab.invalid SIP/2.0\r\nVia: SIP/2.0/UDP client.invalid:5061;branch=z9hG4bK-late\r\nFrom: <sip:a@client.invalid>;tag=caller\r\nTo: <sip:111@sip.lab.invalid>\r\nCall-ID: late-proof\r\nCSeq: 1 INVITE\r\nMax-Forwards: 70\r\nContact: <sip:a@client.invalid>\r\nContent-Length: 0\r\n\r\n",
    );
    let invite = with_sdp(invite, &sdp(ip, 12000));
    let outcome = engine.receive(invite, ingress, 0);
    let (id, revision) = outcome
        .actions
        .iter()
        .find_map(|a| match a {
            Action::Route { id, revision, .. } => Some((*id, *revision)),
            _ => None,
        })
        .unwrap();
    let uri = "sip:111@asterisk-a.invalid".into();
    let route = if fork {
        RouteDecision::Fork {
            uri,
            parallel: false,
        }
    } else {
        RouteDecision::Relay { uri }
    };
    let offer = match &engine.complete_route(id, revision, route, 1)[..] {
        [Action::Media(work)] => work.clone(),
        _ => panic!("expected offer"),
    };
    let mut owner = ksip::media::Coordinator::new_fork(ksip_config::MediaConfig {
        endpoint: relay,
        relay_ip: ip,
        port_min: 30000,
        port_max: 30100,
        delayed_offer: false,
    })
    .unwrap();
    assert!(
        owner
            .begin_native(&mut engine, &offer, 1)
            .unwrap()
            .is_empty()
    );
    let offer_result = wait_result(&mut owner).result.unwrap().unwrap();
    let forwarded = engine.complete_media(
        offer.id,
        offer.revision,
        offer.generation,
        offer.phase,
        Ok(offer_result),
        2,
    );
    let invite = match &forwarded[..] {
        [Action::Send { bytes, .. }] => {
            Message::parse_datagram(bytes, &ParseLimits::default()).unwrap()
        }
        _ => panic!("expected INVITE"),
    };
    let busy = Message::parse_datagram(
        &invite.local_response(486, "Busy Here").unwrap(),
        &ParseLimits::default(),
    )
    .unwrap();
    engine.receive(busy, upstream, 3);
    let wire = String::from_utf8(invite.local_response(200, "OK").unwrap())
        .unwrap()
        .replace(
            "Content-Length:",
            "Contact: <sip:111@asterisk-a.invalid>\r\nContent-Length:",
        );
    let ok = with_sdp(message(&wire), &sdp(ip, 14000));
    let outcome = engine.receive(ok, upstream, 4);
    let answer = match &outcome.actions[..] {
        [Action::Media(work)] => work.clone(),
        _ => panic!("expected late answer"),
    };
    assert_eq!(
        owner.fence_branch(&answer.call_id, &answer.from_tag, &answer.relay_branch),
        fork
    );
    assert!(
        owner
            .begin_branch(&answer.relay_branch, request(&answer))
            .is_err()
    );
    let mut spoofed = answer.clone();
    spoofed.relay_branch.push('x');
    assert!(owner.begin_native(&mut engine, &spoofed, 4).is_err());
    assert!(
        owner
            .begin_native(&mut engine, &answer, 4)
            .unwrap()
            .is_empty()
    );
    let result = wait_result(&mut owner).result.unwrap().unwrap();
    let response = engine.complete_media(
        answer.id,
        answer.revision,
        answer.generation,
        answer.phase,
        Ok(result),
        5,
    );
    let [Action::Send { bytes, .. }] = &response[..] else {
        panic!("expected 200")
    };
    assert!(matches!(
        Message::parse_datagram(bytes, &ParseLimits::default())
            .unwrap()
            .start_line(),
        StartLine::Response { status: 200, .. }
    ));
    assert!(owner.begin_native(&mut engine, &answer, 5).is_err());
    mock.join().unwrap();
}
