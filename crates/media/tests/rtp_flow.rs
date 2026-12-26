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
fn run(codec: Codec, payload: u8, name: &str) {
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
    let make = |id, action, source, port| Request {
        id,
        revision: 1,
        generation: 1,
        call_id: call_id.clone(),
        from_tag: "caller".into(),
        to_tag: (action == Action::Answer).then(|| "callee".into()),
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
    assert!(sessions.forget(&call_id, "caller", "branch-a"));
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
        "PASS {name}: A received {received_a}, B received {received_b}; relay query absent and no media after delete"
    );
}
#[test]
#[ignore = "requires isolated RTPengine Docker lab"]
fn pcmu_and_pcma_bidirectional_rtp_and_teardown() {
    wait_relay();
    run(Codec::Pcmu, 0, "PCMU");
    run(Codec::Pcma, 8, "PCMA");
}
