//! Real-relay MED-06: run ignored in the isolated lab/media Compose network.
//! Requires KSIP_MEDIA_EXPIRY_RELAY and the runner's KSIP_MEDIA_EXPIRY_IP.
use ksip::media::Coordinator;
use ksip_media::Action as MediaAction;
use ksip_sip::{Message, ParseLimits, StartLine};
use ksip_transaction::dialog_events::{EndReason, Kind};
use ksip_transaction::{Action, Config, Engine, MediaPhase, MediaWork, RouteDecision};
use serde_json::{Value, json};
use std::{
    io,
    net::{IpAddr, SocketAddr, UdpSocket},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

fn parse(bytes: &[u8]) -> Message {
    Message::parse_datagram(bytes, &ParseLimits::default()).unwrap()
}

fn sdp(socket: &UdpSocket) -> Vec<u8> {
    let source = socket.local_addr().unwrap();
    format!("v=0\r\no=- 1 1 IN IP4 {}\r\ns=KSIP expiry\r\nc=IN IP4 {}\r\nt=0 0\r\nm=audio {} RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=sendrecv\r\n", source.ip(), source.ip(), source.port()).into_bytes()
}

fn with_sdp(message: Message, body: &[u8]) -> Message {
    let text = String::from_utf8(message.serialize()).unwrap().replace(
        "Content-Length: 0\r\n\r\n",
        &format!(
            "Content-Type: application/sdp\r\nContent-Length: {}\r\n\r\n",
            body.len()
        ),
    );
    let mut bytes = text.into_bytes();
    bytes.extend_from_slice(body);
    parse(&bytes)
}

fn one_media(actions: &[Action], phase: MediaPhase) -> MediaWork {
    let [Action::Media(work)] = actions else {
        panic!("expected exactly one media action")
    };
    assert_eq!(work.phase, phase);
    work.clone()
}

fn sent(actions: &[Action], expected_peer: SocketAddr) -> Message {
    let [Action::Send { peer, bytes }] = actions else {
        panic!("expected exactly one SIP send")
    };
    assert_eq!(*peer, expected_peer);
    parse(bytes)
}

fn execute(
    owner: &mut Coordinator,
    engine: &mut Engine,
    work: &MediaWork,
    now: u64,
) -> Vec<Action> {
    assert!(owner.begin_native(engine, work, now).unwrap().is_empty());
    let deadline = Instant::now() + Duration::from_secs(3);
    let completion = loop {
        let mut results = owner.poll().unwrap();
        if !results.is_empty() {
            assert_eq!(results.len(), 1);
            break results.remove(0);
        }
        assert!(
            Instant::now() < deadline,
            "real RTPengine completion timed out"
        );
        thread::sleep(Duration::from_millis(2));
    };
    assert_eq!(
        (completion.id, completion.revision, completion.generation),
        (work.id.0, work.revision, work.generation)
    );
    assert_eq!(
        completion.action,
        match work.phase {
            MediaPhase::Offer => MediaAction::Offer,
            MediaPhase::Answer => MediaAction::Answer,
            MediaPhase::Delete => MediaAction::Delete,
        }
    );
    assert!(
        !completion.is_unsent(),
        "acceptance requires a real relay effect"
    );
    let rewritten = completion.result.expect("real RTPengine command failed");
    let result = if work.phase == MediaPhase::Delete {
        assert_eq!(rewritten, None);
        Vec::new()
    } else {
        rewritten.expect("relay did not return SDP")
    };
    engine.complete_media(
        work.id,
        work.revision,
        work.generation,
        work.phase,
        Ok(result),
        now + 1,
    )
}

struct Probe {
    socket: UdpSocket,
    serial: u64,
}

impl Probe {
    fn new(ip: IpAddr, relay: SocketAddr) -> Self {
        let socket = UdpSocket::bind(SocketAddr::new(ip, 0)).unwrap();
        socket.connect(relay).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        Self { socket, serial: 0 }
    }

    fn command(&mut self, command: Value) -> Value {
        self.serial += 1;
        let cookie = format!("ksip-expiry-query-{}-{}", std::process::id(), self.serial);
        self.socket
            .send(format!("{cookie} {command}").as_bytes())
            .unwrap();
        let mut response = [0u8; 16384];
        let size = self
            .socket
            .recv(&mut response)
            .expect("independent NG probe timed out");
        let prefix = format!("{cookie} ");
        serde_json::from_slice(
            response[..size]
                .strip_prefix(prefix.as_bytes())
                .expect("NG cookie mismatch"),
        )
        .unwrap()
    }

    fn query(&mut self, call: &str) -> Value {
        self.command(json!({"command":"query", "call-id":call}))
    }
}

fn absent(query: &Value) -> bool {
    query["result"] == "error"
        && query["error-reason"]
            .as_str()
            .is_some_and(|reason| reason.to_ascii_lowercase().contains("unknown call-id"))
}

fn relay_endpoint(body: &[u8], relay: IpAddr) -> SocketAddr {
    let text = std::str::from_utf8(body).unwrap();
    let ip: IpAddr = text
        .lines()
        .find_map(|line| line.strip_prefix("c=IN IP4 "))
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let port: u16 = text
        .lines()
        .find_map(|line| line.strip_prefix("m=audio "))
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(ip, relay);
    assert!((30000..=30100).contains(&port));
    SocketAddr::new(ip, port)
}

fn packet(sequence: u16, fill: u8) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(172);
    bytes.extend_from_slice(&[0x80, 0]);
    bytes.extend_from_slice(&sequence.to_be_bytes());
    bytes.extend_from_slice(&(u32::from(sequence) * 160).to_be_bytes());
    bytes.extend_from_slice(
        &(if fill == 0x35 {
            0x11112222u32
        } else {
            0x33334444u32
        })
        .to_be_bytes(),
    );
    bytes.extend_from_slice(&[fill; 160]);
    bytes
}

fn received(socket: &UdpSocket, fill: Option<u8>, relay: IpAddr) -> usize {
    let mut bytes = [0u8; 2048];
    let mut count = 0;
    loop {
        match socket.recv_from(&mut bytes) {
            Ok((size, peer)) => {
                if let Some(fill) = fill
                    && size == 172
                    && bytes[0] == 0x80
                    && bytes[1] & 0x7f == 0
                    && bytes[12..size].iter().all(|byte| *byte == fill)
                {
                    assert_eq!(peer.ip(), relay);
                    assert!((30000..=30100).contains(&peer.port()));
                    count += 1;
                }
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => return count,
            Err(error) => panic!("RTP receive failed: {error}"),
        }
    }
}

fn prove_rtp(
    a: &UdpSocket,
    b: &UdpSocket,
    to_a: SocketAddr,
    to_b: SocketAddr,
    first: u16,
) -> (usize, usize) {
    received(a, None, to_a.ip());
    received(b, None, to_b.ip());
    let deadline = Instant::now() + Duration::from_secs(4);
    let (mut a_count, mut b_count) = (0, 0);
    let mut sequence = first;
    while Instant::now() < deadline && (a_count < 10 || b_count < 10) {
        a.send_to(&packet(sequence, 0x35), to_a).unwrap();
        b.send_to(&packet(sequence, 0x76), to_b).unwrap();
        thread::sleep(Duration::from_millis(20));
        a_count += received(a, Some(0x76), to_a.ip());
        b_count += received(b, Some(0x35), to_b.ip());
        sequence += 1;
    }
    assert!(
        a_count >= 10 && b_count >= 10,
        "bidirectional RTP missing: caller={a_count}, callee={b_count}"
    );
    (a_count, b_count)
}

#[test]
#[ignore = "requires isolated real RTPengine; set KSIP_MEDIA_EXPIRY_RELAY and KSIP_MEDIA_EXPIRY_IP"]
fn real_relay_is_deleted_on_native_dialog_expiry_without_bye() {
    let relay: SocketAddr = std::env::var("KSIP_MEDIA_EXPIRY_RELAY")
        .expect("set KSIP_MEDIA_EXPIRY_RELAY to the isolated RTPengine NG endpoint")
        .parse()
        .unwrap();
    let ip: IpAddr = std::env::var("KSIP_MEDIA_EXPIRY_IP")
        .expect("set KSIP_MEDIA_EXPIRY_IP to this container's isolated lab IPv4")
        .parse()
        .unwrap();
    assert!(ip.is_ipv4() && relay.is_ipv4());
    assert!(!ip.is_loopback() && !ip.is_unspecified());
    assert_ne!(ip, relay.ip());
    let mut probe = Probe::new(ip, relay);
    assert_eq!(probe.command(json!({"command":"ping"}))["result"], "pong");
    let serial = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let call = format!("ksip-med06-expiry-{}-{serial}", std::process::id());
    assert!(absent(&probe.query(&call)), "test call must start absent");
    let a = UdpSocket::bind(SocketAddr::new(ip, 0)).unwrap();
    let b = UdpSocket::bind(SocketAddr::new(ip, 0)).unwrap();
    a.set_nonblocking(true).unwrap();
    b.set_nonblocking(true).unwrap();
    let caller = SocketAddr::new(ip, 5061);
    let callee = SocketAddr::new(ip, 5070);
    let mut engine = Engine::new(Config {
        advertised: SocketAddr::new(ip, 5060),
        trusted_ingress: caller,
        upstream: callee,
        alternate: None,
        domain: "sip.lab.invalid".into(),
        target_domain: "asterisk-a.invalid".into(),
        max_transactions: 8,
    });
    engine.set_active_generation(7);
    assert!(engine.enable_media());
    assert!(engine.enable_dialog_events(8));
    let mut owner = Coordinator::new(ksip_config::MediaConfig {
        endpoint: relay,
        relay_ip: relay.ip(),
        port_min: 30000,
        port_max: 30100,
        delayed_offer: false,
    })
    .unwrap();
    let invite = with_sdp(parse(format!("INVITE sip:100@sip.lab.invalid SIP/2.0\r\nVia: SIP/2.0/UDP client.invalid:5061;branch=z9hG4bK-expiry\r\nFrom: <sip:a@client.invalid>;tag=caller\r\nTo: <sip:100@sip.lab.invalid>\r\nCall-ID: {call}\r\nCSeq: 1 INVITE\r\nMax-Forwards: 70\r\nContact: <sip:a@client.invalid>\r\nContent-Length: 0\r\n\r\n").as_bytes()), &sdp(&a));
    let incoming = engine.receive(invite, caller, 0);
    let (id, revision) = incoming
        .actions
        .iter()
        .find_map(|action| match action {
            Action::Route { id, revision, .. } => Some((*id, *revision)),
            _ => None,
        })
        .unwrap();
    let offer = one_media(
        &engine.complete_route(
            id,
            revision,
            RouteDecision::Relay {
                uri: "sip:100@asterisk-a.invalid".into(),
            },
            10,
        ),
        MediaPhase::Offer,
    );
    let emitted = execute(&mut owner, &mut engine, &offer, 10);
    let forwarded = sent(&emitted, callee);
    let to_b = relay_endpoint(forwarded.body(), relay.ip());
    let text = String::from_utf8(forwarded.local_response(200, "OK").unwrap())
        .unwrap()
        .replace(
            "Content-Length:",
            "Contact: <sip:100@asterisk-a.invalid>\r\nContent-Length:",
        );
    let ok = with_sdp(parse(text.as_bytes()), &sdp(&b));
    let tag = ok.transaction_fields().unwrap().to_tag.unwrap().to_owned();
    let staged = engine.receive(ok.clone(), callee, 20);
    let answer = one_media(&staged.actions, MediaPhase::Answer);
    let emitted = execute(&mut owner, &mut engine, &answer, 20);
    let accepted = sent(&emitted, caller);
    let to_a = relay_endpoint(accepted.body(), relay.ip());
    assert_ne!(to_a, to_b);
    let ack = parse(format!("ACK sip:100@asterisk-a.invalid SIP/2.0\r\nVia: SIP/2.0/UDP client.invalid:5061;branch=z9hG4bK-expiry-ack\r\nFrom: <sip:a@client.invalid>;tag=caller\r\nTo: <sip:100@sip.lab.invalid>;tag={tag}\r\nCall-ID: {call}\r\nCSeq: 1 ACK\r\nRoute: <sip:{ip}:5060;lr>\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n").as_bytes());
    assert!(
        matches!(sent(&engine.receive(ack.clone(), caller, 22).actions, callee).start_line(), StartLine::Request { method, .. } if method == "ACK")
    );
    let live = probe.query(&call);
    assert_eq!(live["result"], "ok");
    assert!(live["tags"].get("caller").is_some() && live["tags"].get(tag.as_str()).is_some());
    let before = prove_rtp(&a, &b, to_a, to_b, 0);
    let confirmed = engine.drain_dialog_events().unwrap();
    assert_eq!(confirmed.events.len(), 1);
    assert_eq!(confirmed.events[0].kind, Kind::Confirmed);

    // Intentionally omit BYE. Native transaction retention ends before the dialog.
    assert!(engine.tick(40_000).is_empty());
    assert_eq!(engine.quiescence_snapshot().transactions, 0);
    let expires = 3_600_020;
    assert_eq!(engine.next_deadline(), Some(expires));
    assert!(engine.tick(expires - 1).is_empty());
    assert_eq!(engine.quiescence_snapshot().dialogs, 1);
    assert_eq!(probe.query(&call)["result"], "ok");
    let preserved = prove_rtp(&a, &b, to_a, to_b, 1000);
    let cleanup = engine.tick(expires);
    let delete = one_media(&cleanup, MediaPhase::Delete);
    assert_eq!(delete.call_id, call);
    assert_eq!(delete.relay_branch, offer.relay_branch);
    assert!(execute(&mut owner, &mut engine, &delete, expires).is_empty());
    assert!(engine.quiescence_snapshot().is_quiescent());
    let deadline = Instant::now() + Duration::from_secs(3);
    while !absent(&probe.query(&call)) {
        assert!(
            Instant::now() < deadline,
            "independent query still finds expired relay session"
        );
        thread::sleep(Duration::from_millis(20));
    }
    let ended = engine.drain_dialog_events().unwrap();
    assert_eq!(ended.events.len(), 1);
    assert_eq!(ended.events[0].id, confirmed.events[0].id);
    assert_eq!(ended.events[0].kind, Kind::Ended(EndReason::Expired));

    for now in [expires + 2, expires + 3, expires * 2] {
        assert!(engine.tick(now).is_empty());
        assert!(owner.begin_native(&mut engine, &offer, now).is_err());
        assert!(owner.begin_native(&mut engine, &answer, now).is_err());
        assert!(
            engine
                .complete_media(
                    offer.id,
                    offer.revision,
                    offer.generation,
                    offer.phase,
                    Ok(forwarded.body().to_vec()),
                    now
                )
                .is_empty()
        );
        assert!(
            engine
                .complete_media(
                    answer.id,
                    answer.revision,
                    answer.generation,
                    answer.phase,
                    Ok(accepted.body().to_vec()),
                    now
                )
                .is_empty()
        );
        assert!(engine.receive(ok.clone(), callee, now).actions.is_empty());
        assert!(engine.receive(ack.clone(), caller, now).actions.is_empty());
        assert!(
            absent(&probe.query(&call)),
            "stale event resurrected relay session"
        );
    }
    received(&a, None, relay.ip());
    received(&b, None, relay.ip());
    for sequence in 2000..2020 {
        a.send_to(&packet(sequence, 0x35), to_a).unwrap();
        b.send_to(&packet(sequence, 0x76), to_b).unwrap();
        thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(
        (
            received(&a, Some(0x76), relay.ip()),
            received(&b, Some(0x35), relay.ip())
        ),
        (0, 0),
        "RTP survived native dialog cleanup"
    );
    assert!(absent(&probe.query(&call)));
    assert!(owner.poll().unwrap().is_empty());
    eprintln!(
        "PASS MED-06 native one-hour expiry without BYE: RTP before={before:?}, preserved={preserved:?}; independent NG query absent, stale work fenced, no RTP after deletion"
    );
}
