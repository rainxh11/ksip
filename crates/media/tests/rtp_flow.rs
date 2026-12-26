//! Isolated real-relay acceptance. Run only with lab/media/rtp-flow.sh.
use ksip_media::{
    Action, Begin, BranchSessions, Client, Config, Request,
    negotiation::{Codec, Policy, Transport},
};
use serde_json::{Value, json};
use std::{
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket},
    sync::atomic::{AtomicU64, Ordering},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const RELAY: &str = "172.30.94.12:2223";
static QUERY_ID: AtomicU64 = AtomicU64::new(1);

fn endpoint() -> (UdpSocket, IpAddr) {
    let socket = UdpSocket::bind("0.0.0.0:0").unwrap();
    let probe = UdpSocket::bind("0.0.0.0:0").unwrap();
    probe.connect(RELAY).unwrap();
    let ip = probe.local_addr().unwrap().ip();
    socket.set_nonblocking(true).unwrap();
    (socket, ip)
}
fn sdp(ip: IpAddr, port: u16, payload: u8, codec: &str) -> Vec<u8> {
    format!("v=0\r\no=- 1 1 IN IP4 {ip}\r\ns=ksip-synthetic\r\nc=IN IP4 {ip}\r\nt=0 0\r\nm=audio {port} RTP/AVP {payload}\r\na=rtpmap:{payload} {codec}/8000\r\na=sendrecv\r\n").into_bytes()
}
fn relay_endpoint(bytes: &[u8]) -> SocketAddr {
    let text = std::str::from_utf8(bytes).unwrap();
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
    assert_eq!(ip, IpAddr::V4(Ipv4Addr::new(172, 30, 94, 12)));
    assert!((30000..=30100).contains(&port));
    SocketAddr::new(ip, port)
}
fn wait_relay() {
    let socket = UdpSocket::bind("0.0.0.0:0").unwrap();
    socket.connect(RELAY).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_millis(200)))
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        socket.send(b"ksip-ready {\"command\":\"ping\"}").unwrap();
        let mut reply = [0; 512];
        if let Ok(n) = socket.recv(&mut reply)
            && let Some(body) = reply[..n].strip_prefix(b"ksip-ready ")
            && serde_json::from_slice::<Value>(body).is_ok_and(|v| v["result"] == "pong")
        {
            return;
        }
        assert!(Instant::now() < deadline, "RTPengine readiness deadline");
    }
}
fn ng_query(call_id: &str) -> Value {
    let socket = UdpSocket::bind("0.0.0.0:0").unwrap();
    socket.connect(RELAY).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let body = json!({"command":"query", "call-id":call_id});
    let cookie = format!(
        "ksip-query-{}-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos(),
        QUERY_ID.fetch_add(1, Ordering::Relaxed)
    );
    let packet = format!("{cookie} {body}");
    socket.send(packet.as_bytes()).unwrap();
    let mut response = [0; 16384];
    let n = socket.recv(&mut response).unwrap();
    let prefix = format!("{cookie} ");
    let bytes = response[..n].strip_prefix(prefix.as_bytes()).unwrap();
    serde_json::from_slice(bytes).unwrap()
}
fn packet(payload: u8, seq: u16, ssrc: u32, fill: u8) -> Vec<u8> {
    let mut result = Vec::with_capacity(172);
    result.extend_from_slice(&[0x80, payload]);
    result.extend_from_slice(&seq.to_be_bytes());
    result.extend_from_slice(&(u32::from(seq) * 160).to_be_bytes());
    result.extend_from_slice(&ssrc.to_be_bytes());
    result.extend_from_slice(&[fill; 160]);
    result
}
fn drain(socket: &UdpSocket) {
    let mut data = [0; 2048];
    loop {
        match socket.recv_from(&mut data) {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
            Err(e) => panic!("UDP receive failed: {e}"),
        }
    }
}
fn verify_packet(socket: &UdpSocket, expected_payload: u8, fill: u8, received: &mut usize) {
    let mut data = [0; 2048];
    loop {
        match socket.recv_from(&mut data) {
            Ok((size, peer)) => {
                if size == 172
                    && data[0] == 0x80
                    && data[1] & 0x7f == expected_payload
                    && data[12..172].iter().all(|b| *b == fill)
                {
                    assert_eq!(peer.ip(), "172.30.94.12".parse::<IpAddr>().unwrap());
                    assert!((30000..=30100).contains(&peer.port()));
                    *received += 1;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
            Err(e) => panic!("UDP receive failed: {e}"),
        }
    }
}
fn run(codec: Codec, payload: u8, name: &str, late_offer: bool) {
    let (a, a_ip) = endpoint();
    let (b, b_ip) = endpoint();
    let relay: SocketAddr = RELAY.parse().unwrap();
    let config = Config {
        endpoint: relay,
        relay_ip: relay.ip(),
        port_min: 30000,
        port_max: 30100,
        timeout_ms: 1000,
        max_sessions: 4,
    };
    let client = Client::new(config).unwrap();
    let mut sessions = BranchSessions::new(config).unwrap();
    let serial = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let call_id = format!("ksip-rtp-{name}-{}-{serial}", std::process::id());
    let offerer = if late_offer { "callee" } else { "caller" };
    let answerer = if late_offer { "caller" } else { "callee" };
    let make = |id, action, source, port| Request {
        id,
        revision: 1,
        generation: 1,
        call_id: call_id.clone(),
        from_tag: offerer.into(),
        to_tag: (action == Action::Answer).then(|| answerer.into()),
        action,
        sdp: if action == Action::Delete {
            Vec::new()
        } else {
            sdp(source, port, payload, name)
        },
        source_ip: source,
    };
    let policy = |ip| Policy {
        input: Transport::PlainRtp,
        output: Transport::PlainRtp,
        codecs: vec![codec],
        trusted_input_addresses: vec![ip],
    };
    let Begin::Dispatch(offer) = sessions
        .begin_negotiation(
            "branch-a",
            make(1, Action::Offer, a_ip, a.local_addr().unwrap().port()),
            policy(a_ip),
        )
        .unwrap()
    else {
        panic!("offer not dispatched")
    };
    let offered = sessions
        .finish(client.execute(offer))
        .unwrap()
        .completion
        .result
        .unwrap()
        .unwrap();
    let destination_b = relay_endpoint(&offered);
    let Begin::Dispatch(answer) = sessions
        .begin_negotiation(
            "branch-a",
            make(2, Action::Answer, b_ip, b.local_addr().unwrap().port()),
            policy(b_ip),
        )
        .unwrap()
    else {
        panic!("answer not dispatched")
    };
    let answered = sessions
        .finish(client.execute(answer))
        .unwrap()
        .completion
        .result
        .unwrap()
        .unwrap();
    let destination_a = relay_endpoint(&answered);
    assert_ne!(destination_a, destination_b);
    assert_eq!(ng_query(&call_id)["result"], "ok");
    let deadline = Instant::now() + Duration::from_secs(4);
    let mut received_a = 0;
    let mut received_b = 0;
    let mut seq = 0u16;
    while Instant::now() < deadline && (received_a < 10 || received_b < 10) {
        a.send_to(&packet(payload, seq, 0x11112222, 0x35), destination_a)
            .unwrap();
        b.send_to(&packet(payload, seq, 0x33334444, 0x76), destination_b)
            .unwrap();
        thread::sleep(Duration::from_millis(20));
        verify_packet(&a, payload, 0x76, &mut received_a);
        verify_packet(&b, payload, 0x35, &mut received_b);
        seq += 1;
    }
    assert!(
        received_a >= 10 && received_b >= 10,
        "bidirectional RTP not observed: A={received_a}, B={received_b}"
    );
    let Begin::Dispatch(delete) = sessions
        .begin("branch-a", make(3, Action::Delete, a_ip, 0))
        .unwrap()
    else {
        panic!("delete not dispatched")
    };
    assert!(
        sessions
            .finish(client.execute(delete))
            .unwrap()
            .completion
            .result
            .is_ok()
    );
    assert!(sessions.forget(&call_id, offerer, "branch-a"));
    assert!(sessions.is_empty());
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let query = ng_query(&call_id);
        if query["result"] == "error"
            && query["error-reason"]
                .as_str()
                .is_some_and(|s| s.to_ascii_lowercase().contains("unknown call-id"))
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "relay retained session after delete"
        );
        thread::sleep(Duration::from_millis(50));
    }
    drain(&a);
    drain(&b);
    for i in 0..10 {
        a.send_to(&packet(payload, i, 0x11112222, 0x35), destination_a)
            .unwrap();
        b.send_to(&packet(payload, i, 0x33334444, 0x76), destination_b)
            .unwrap();
        thread::sleep(Duration::from_millis(20));
    }
    let mut after_a = 0;
    let mut after_b = 0;
    verify_packet(&a, payload, 0x76, &mut after_a);
    verify_packet(&b, payload, 0x35, &mut after_b);
    assert_eq!((after_a, after_b), (0, 0), "media forwarded after deletion");
    eprintln!(
        "PASS {name} late={late_offer}: A received {received_a}, B received {received_b}; relay query absent and no media after delete"
    );
}
fn fork_request(
    call_id: &str,
    id: u64,
    action: Action,
    tag: Option<&str>,
    socket: &UdpSocket,
    ip: IpAddr,
) -> Request {
    Request {
        id,
        revision: 1,
        generation: 1,
        call_id: call_id.into(),
        from_tag: "caller".into(),
        to_tag: tag.map(str::to_owned),
        action,
        sdp: if action == Action::Delete {
            Vec::new()
        } else {
            sdp(ip, socket.local_addr().unwrap().port(), 0, "PCMU")
        },
        source_ip: ip,
    }
}
fn fork_policy(ip: IpAddr) -> Policy {
    Policy {
        input: Transport::PlainRtp,
        output: Transport::PlainRtp,
        codecs: vec![Codec::Pcmu],
        trusted_input_addresses: vec![ip],
    }
}
fn fork_negotiate(
    sessions: &mut BranchSessions,
    client: Client,
    branch: &str,
    request: Request,
    ip: IpAddr,
) -> SocketAddr {
    let Begin::Dispatch(job) = sessions
        .begin_negotiation(branch, request, fork_policy(ip))
        .unwrap()
    else {
        panic!("media not dispatched")
    };
    relay_endpoint(
        &sessions
            .finish(client.execute(job))
            .unwrap()
            .completion
            .result
            .unwrap()
            .unwrap(),
    )
}
fn count_pair(socket: &UdpSocket, one: u8, two: u8) -> (usize, usize) {
    let mut data = [0; 2048];
    let mut count = (0, 0);
    loop {
        match socket.recv_from(&mut data) {
            Ok((size, peer)) if size == 172 && data[0] == 0x80 && data[1] & 0x7f == 0 => {
                assert_eq!(peer.ip(), "172.30.94.12".parse::<IpAddr>().unwrap());
                if data[12..172].iter().all(|b| *b == one) {
                    count.0 += 1;
                }
                if data[12..172].iter().all(|b| *b == two) {
                    count.1 += 1;
                }
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
            Err(e) => panic!("UDP receive failed: {e}"),
        }
    }
    count
}
fn live_winner(
    caller: &UdpSocket,
    winner: &UdpSocket,
    to_caller: SocketAddr,
    to_winner: SocketAddr,
) -> (usize, usize) {
    drain(caller);
    drain(winner);
    let mut caller_count = 0;
    let mut winner_count = 0;
    for seq in 30..55 {
        caller
            .send_to(&packet(0, seq, 0x11112222, 0x32), to_caller)
            .unwrap();
        winner
            .send_to(&packet(0, seq, 0x55556666, 0x72), to_winner)
            .unwrap();
        thread::sleep(Duration::from_millis(20));
        verify_packet(caller, 0, 0x72, &mut caller_count);
        verify_packet(winner, 0, 0x32, &mut winner_count);
    }
    assert!(
        caller_count >= 10 && winner_count >= 10,
        "winner media absent before cleanup"
    );
    (caller_count, winner_count)
}
fn fork_flow(reason: &str) {
    let (caller, ip) = endpoint();
    let (loser, loser_ip) = endpoint();
    let (winner, winner_ip) = endpoint();
    let relay: SocketAddr = RELAY.parse().unwrap();
    let config = Config {
        endpoint: relay,
        relay_ip: relay.ip(),
        port_min: 30000,
        port_max: 30100,
        timeout_ms: 1000,
        max_sessions: 4,
    };
    let client = Client::new(config).unwrap();
    let mut sessions = BranchSessions::new(config).unwrap();
    let id = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let call = format!("ksip-fork-{reason}-{}-{id}", std::process::id());
    let to_loser = fork_negotiate(
        &mut sessions,
        client,
        "loser",
        fork_request(&call, 1, Action::Offer, None, &caller, ip),
        ip,
    );
    let to_winner = fork_negotiate(
        &mut sessions,
        client,
        "winner",
        fork_request(&call, 2, Action::Offer, None, &caller, ip),
        ip,
    );
    let to_caller_loser = fork_negotiate(
        &mut sessions,
        client,
        "loser",
        fork_request(
            &call,
            3,
            Action::Answer,
            Some("loser-tag"),
            &loser,
            loser_ip,
        ),
        loser_ip,
    );
    let mut a_count = 0;
    let mut l_count = 0;
    for seq in 0..25 {
        caller
            .send_to(&packet(0, seq, 0x11112222, 0x31), to_caller_loser)
            .unwrap();
        loser
            .send_to(&packet(0, seq, 0x33334444, 0x71), to_loser)
            .unwrap();
        thread::sleep(Duration::from_millis(20));
        verify_packet(&caller, 0, 0x71, &mut a_count);
        verify_packet(&loser, 0, 0x31, &mut l_count);
    }
    assert!(
        a_count >= 10 && l_count >= 10,
        "loser early media unavailable"
    );
    let to_caller_winner = fork_negotiate(
        &mut sessions,
        client,
        "winner",
        fork_request(
            &call,
            4,
            Action::Answer,
            Some("winner-tag"),
            &winner,
            winner_ip,
        ),
        winner_ip,
    );
    let (winner_before_a, winner_before_b) =
        live_winner(&caller, &winner, to_caller_winner, to_winner);
    let before = ng_query(&call);
    assert_eq!(before["result"], "ok");
    assert!(
        before["tags"].get("winner-tag").is_some() && before["tags"].get("loser-tag").is_some()
    );
    let Begin::Dispatch(delete) = sessions
        .begin(
            "loser",
            fork_request(&call, 5, Action::Delete, Some("loser-tag"), &caller, ip),
        )
        .unwrap()
    else {
        panic!("loser delete")
    };
    assert!(
        sessions
            .finish(client.execute(delete))
            .unwrap()
            .completion
            .result
            .is_ok()
    );
    assert!(sessions.forget(&call, "caller", "loser"));
    let after = ng_query(&call);
    assert_eq!(after["result"], "ok");
    assert!(after["tags"].get("winner-tag").is_some());
    // RTPengine retains losing-tag accounting until the whole call ends, but
    // removes its subscriptions immediately; do not confuse retained stats with
    // a live forwarding branch.
    let losing = &after["tags"]["loser-tag"];
    assert_eq!(losing["subscriptions"], json!([]));
    assert_eq!(losing["subscribers"], json!([]));
    let packets_before = losing["medias"][0]["streams"][0]["stats"]["packets"]
        .as_u64()
        .unwrap();
    drain(&caller);
    drain(&loser);
    drain(&winner);
    let mut caller_winner = 0;
    let mut caller_loser = 0;
    let mut winner_received = 0;
    let mut loser_received = 0;
    for seq in 60..110 {
        caller
            .send_to(&packet(0, seq, 0x11112222, 0x32), to_caller_winner)
            .unwrap();
        caller
            .send_to(&packet(0, seq, 0x11112222, 0x31), to_caller_loser)
            .unwrap();
        winner
            .send_to(&packet(0, seq, 0x55556666, 0x72), to_winner)
            .unwrap();
        loser
            .send_to(&packet(0, seq, 0x33334444, 0x71), to_loser)
            .unwrap();
        thread::sleep(Duration::from_millis(20));
        let (w, l) = count_pair(&caller, 0x72, 0x71);
        caller_winner += w;
        caller_loser += l;
        verify_packet(&winner, 0, 0x32, &mut winner_received);
        verify_packet(&loser, 0, 0x31, &mut loser_received);
    }
    assert!(
        caller_winner >= 10 && winner_received >= 10,
        "winner media interrupted: caller={caller_winner} winner={winner_received}"
    );
    assert_eq!(
        (caller_loser, loser_received),
        (0, 0),
        "losing branch still forwards RTP"
    );
    let after_packets = ng_query(&call);
    assert_eq!(
        after_packets["tags"]["loser-tag"]["medias"][0]["streams"][0]["stats"]["packets"].as_u64(),
        Some(packets_before),
        "losing branch received new RTP after deletion"
    );
    let Begin::Dispatch(delete) = sessions
        .begin(
            "winner",
            fork_request(&call, 6, Action::Delete, Some("winner-tag"), &caller, ip),
        )
        .unwrap()
    else {
        panic!("winner delete")
    };
    assert!(
        sessions
            .finish(client.execute(delete))
            .unwrap()
            .completion
            .result
            .is_ok()
    );
    assert!(sessions.forget(&call, "caller", "winner"));
    assert!(sessions.is_empty());
    let final_query = ng_query(&call);
    assert_eq!(
        final_query["result"], "error",
        "relay retained call after winner cleanup"
    );
    eprintln!(
        "PASS simulated {reason}: losing early media {a_count}/{l_count}, winner before delete {winner_before_a}/{winner_before_b}, winner after delete {caller_winner}/{winner_received}, loser after delete {caller_loser}/{loser_received}, relay absent"
    );
}

#[test]
#[ignore = "requires isolated RTPengine Docker lab"]
fn cancelled_late_offer_completion_deletes_only_losing_branch() {
    wait_relay();
    let (caller, ip) = endpoint();
    let (winner, winner_ip) = endpoint();
    let (loser, _loser_ip) = endpoint();
    let relay: SocketAddr = RELAY.parse().unwrap();
    let config = Config {
        endpoint: relay,
        relay_ip: relay.ip(),
        port_min: 30000,
        port_max: 30100,
        timeout_ms: 1000,
        max_sessions: 4,
    };
    let client = Client::new(config).unwrap();
    let mut sessions = BranchSessions::new(config).unwrap();
    let id = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let call = format!("ksip-deferred-cancel-{}-{id}", std::process::id());
    let to_winner = fork_negotiate(
        &mut sessions,
        client,
        "winner",
        fork_request(&call, 1, Action::Offer, None, &caller, ip),
        ip,
    );
    let to_caller = fork_negotiate(
        &mut sessions,
        client,
        "winner",
        fork_request(
            &call,
            2,
            Action::Answer,
            Some("winner-tag"),
            &winner,
            winner_ip,
        ),
        winner_ip,
    );
    let (before_a, before_b) = live_winner(&caller, &winner, to_caller, to_winner);
    let Begin::Dispatch(offer) = sessions
        .begin_negotiation(
            "late-loser",
            fork_request(&call, 3, Action::Offer, None, &caller, ip),
            fork_policy(ip),
        )
        .unwrap()
    else {
        panic!("late offer")
    };
    // The external operation has completed, but its completion has not yet
    // been delivered to the serialized owner when cancellation is recorded.
    let completion = client.execute(offer);
    let losing_endpoint = relay_endpoint(completion.result.as_ref().unwrap().as_ref().unwrap());
    assert!(matches!(
        sessions.begin(
            "late-loser",
            fork_request(&call, 4, Action::Delete, None, &caller, ip)
        ),
        Ok(Begin::Deferred)
    ));
    let cleanup = sessions
        .finish(completion)
        .unwrap()
        .next
        .expect("deferred cleanup missing");
    assert!(
        sessions
            .finish(client.execute(cleanup))
            .unwrap()
            .completion
            .result
            .is_ok()
    );
    assert!(sessions.forget(&call, "caller", "late-loser"));
    let query = ng_query(&call);
    assert_eq!(query["result"], "ok");
    assert!(query["tags"].get("winner-tag").is_some());
    drain(&caller);
    drain(&winner);
    drain(&loser);
    let mut caller_count = 0;
    let mut winner_count = 0;
    let mut late_count = 0;
    for seq in 60..100 {
        caller
            .send_to(&packet(0, seq, 0x11112222, 0x32), to_caller)
            .unwrap();
        winner
            .send_to(&packet(0, seq, 0x55556666, 0x72), to_winner)
            .unwrap();
        loser
            .send_to(&packet(0, seq, 0x33334444, 0x71), losing_endpoint)
            .unwrap();
        thread::sleep(Duration::from_millis(20));
        let (w, l) = count_pair(&caller, 0x72, 0x71);
        caller_count += w;
        late_count += l;
        verify_packet(&winner, 0, 0x32, &mut winner_count);
    }
    assert!(
        caller_count >= 10 && winner_count >= 10,
        "winner interrupted after deferred cleanup"
    );
    assert_eq!(late_count, 0, "abandoned branch forwarded RTP");
    let Begin::Dispatch(delete) = sessions
        .begin(
            "winner",
            fork_request(&call, 5, Action::Delete, Some("winner-tag"), &caller, ip),
        )
        .unwrap()
    else {
        panic!("winner delete")
    };
    assert!(
        sessions
            .finish(client.execute(delete))
            .unwrap()
            .completion
            .result
            .is_ok()
    );
    assert!(sessions.forget(&call, "caller", "winner"));
    assert!(sessions.is_empty());
    assert_eq!(ng_query(&call)["result"], "error");
    eprintln!(
        "PASS deferred loser completion: winner before {before_a}/{before_b}, winner after {caller_count}/{winner_count}, late branch {late_count}, relay absent"
    );
}

#[test]
#[ignore = "requires isolated RTPengine Docker lab"]
fn forked_losing_branch_preserves_winner_media() {
    wait_relay();
    fork_flow("failure");
    fork_flow("cancel");
}

#[test]
#[ignore = "requires isolated RTPengine Docker lab"]
fn pcmu_and_pcma_bidirectional_rtp_and_teardown() {
    wait_relay();
    run(Codec::Pcmu, 0, "PCMU", false);
    run(Codec::Pcma, 8, "PCMA", false);
    run(Codec::Pcmu, 0, "PCMU", true);
}
