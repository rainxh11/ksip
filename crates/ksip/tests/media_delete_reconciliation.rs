//! MED-07: production Coordinator against a private, test-owned UDP relay.
use ksip::media::Coordinator;
use ksip_media::{Action, Completion, Error, Request};
use serde_json::{Value, json};
use std::{
    io,
    net::{IpAddr, SocketAddr, UdpSocket},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

#[derive(Clone, Copy)]
enum QueryResult {
    Absent,
    Live,
    Timeout,
    Ambiguous,
}

fn sdp(ip: IpAddr, port: u16) -> Vec<u8> {
    format!("v=0\r\no=- 1 1 IN IP4 {ip}\r\ns=KSIP\r\nc=IN IP4 {ip}\r\nt=0 0\r\nm=audio {port} RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=sendrecv\r\n").into_bytes()
}

fn request(ip: IpAddr, action: Action, owner: u64) -> Request {
    Request {
        id: owner,
        revision: match action {
            Action::Offer => 1,
            Action::Answer => 2,
            Action::Delete => 3,
        },
        generation: owner + 7,
        call_id: "delete-reconciliation".into(),
        from_tag: "caller".into(),
        to_tag: (action != Action::Offer).then(|| "callee".into()),
        action,
        sdp: if action == Action::Delete {
            Vec::new()
        } else {
            sdp(
                ip,
                if action == Action::Offer {
                    12000
                } else {
                    14000
                },
            )
        },
        source_ip: ip,
    }
}

fn wait_result(owner: &mut Coordinator, expected: &Request) -> Completion {
    let deadline = Instant::now() + Duration::from_secs(4);
    loop {
        let mut completed = owner.poll().unwrap();
        if !completed.is_empty() {
            assert_eq!(completed.len(), 1);
            let completion = completed.remove(0);
            assert_eq!(
                (
                    completion.id,
                    completion.revision,
                    completion.generation,
                    completion.action
                ),
                (
                    expected.id,
                    expected.revision,
                    expected.generation,
                    expected.action
                )
            );
            assert!(
                !completion.is_unsent(),
                "the fake relay must receive each effect"
            );
            return completion;
        }
        assert!(Instant::now() < deadline, "Coordinator completion deadline");
        thread::sleep(Duration::from_millis(2));
    }
}

fn receive(socket: &UdpSocket, command: &str) -> (String, Value, SocketAddr) {
    let mut bytes = [0u8; 16384];
    let (size, peer) = socket
        .recv_from(&mut bytes)
        .expect("expected relay command");
    let (cookie, body) = std::str::from_utf8(&bytes[..size])
        .unwrap()
        .split_once(' ')
        .unwrap();
    let packet: Value = serde_json::from_str(body).unwrap();
    assert_eq!(packet["command"], command);
    assert_eq!(packet["call-id"], "delete-reconciliation");
    (cookie.to_owned(), packet, peer)
}

fn reply(socket: &UdpSocket, peer: SocketAddr, cookie: &str, body: Value) {
    socket
        .send_to(format!("{cookie} {body}").as_bytes(), peer)
        .unwrap();
}

fn exercise(result: QueryResult) {
    // Connecting this probe only selects a local private interface; it sends no packet.
    let probe = UdpSocket::bind("0.0.0.0:0").unwrap();
    probe.connect("10.255.255.1:9").unwrap();
    let ip = probe.local_addr().unwrap().ip();
    let daemon = UdpSocket::bind(SocketAddr::new(ip, 0)).unwrap();
    daemon
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let endpoint = daemon.local_addr().unwrap();
    let (query_seen, observed_query) = mpsc::sync_channel(1);
    let (release_query, query_release) = mpsc::sync_channel(1);
    let (checks_done, wait_checks) = mpsc::sync_channel(1);
    let mock = thread::spawn(move || {
        let mut cookies = Vec::new();
        for command in ["offer", "answer"] {
            let (cookie, packet, peer) = receive(&daemon, command);
            assert_eq!(packet["from-tag"], "caller");
            assert!(packet.get("via-branch").is_none());
            reply(
                &daemon,
                peer,
                &cookie,
                json!({"result":"ok", "sdp":String::from_utf8(sdp(ip, 30000)).unwrap()}),
            );
            cookies.push(cookie);
        }
        let (cookie, packet, _) = receive(&daemon, "delete");
        assert_eq!(packet["from-tag"], "caller");
        assert_eq!(packet["to-tag"], "callee");
        cookies.push(cookie);
        // The delete was received; intentionally lose its reply after its effect.
        let (cookie, packet, peer) = receive(&daemon, "query");
        assert!(!cookies.contains(&cookie), "query must use a fresh cookie");
        assert_eq!(
            packet,
            json!({"command":"query", "call-id":"delete-reconciliation"}),
            "reconciliation must be read-only and scoped to the same wire call"
        );
        query_seen.send(()).unwrap();
        query_release.recv_timeout(Duration::from_secs(2)).unwrap();
        match result {
            QueryResult::Absent => reply(
                &daemon,
                peer,
                &cookie,
                json!({"result":"error", "error-reason":"Unknown call-id"}),
            ),
            QueryResult::Live => reply(
                &daemon,
                peer,
                &cookie,
                json!({"result":"ok", "tags":{"caller":{}, "callee":{}}}),
            ),
            QueryResult::Ambiguous => reply(
                &daemon,
                peer,
                &cookie,
                json!({"result":"error", "error-reason":"Unknown call-id; retry later"}),
            ),
            QueryResult::Timeout => {}
        }
        if matches!(result, QueryResult::Absent) {
            let (cookie, packet, peer) = receive(&daemon, "offer");
            assert_eq!(packet["from-tag"], "caller");
            reply(
                &daemon,
                peer,
                &cookie,
                json!({"result":"ok", "sdp":String::from_utf8(sdp(ip, 30000)).unwrap()}),
            );
        }
        daemon
            .set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        let mut extra = [0u8; 16384];
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            match daemon.recv_from(&mut extra) {
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) => {}
                other => panic!("unexpected duplicate effect or reconciliation query: {other:?}"),
            }
            match wait_checks.try_recv() {
                Ok(()) => break,
                Err(mpsc::TryRecvError::Empty) => {
                    assert!(Instant::now() < deadline, "Coordinator checks deadline")
                }
                Err(mpsc::TryRecvError::Disconnected) => panic!("Coordinator checks aborted"),
            }
        }
        daemon
            .set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();
        match daemon.recv_from(&mut extra) {
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) => {}
            other => panic!("unexpected duplicate effect or reconciliation query: {other:?}"),
        }
    });
    let mut owner = Coordinator::new(ksip_config::MediaConfig {
        endpoint,
        relay_ip: ip,
        port_min: 30000,
        port_max: 30100,
        delayed_offer: false,
    })
    .unwrap();
    for action in [Action::Offer, Action::Answer] {
        let request = request(ip, action, 1);
        assert!(owner.begin(request.clone()).unwrap().is_empty());
        assert!(wait_result(&mut owner, &request).result.unwrap().is_some());
    }
    let delete = request(ip, Action::Delete, 1);
    assert!(owner.begin(delete.clone()).unwrap().is_empty());
    observed_query
        .recv_timeout(Duration::from_secs(3))
        .expect("lost delete must trigger one fresh query");
    let replacement = request(ip, Action::Offer, 2);
    assert!(
        matches!(owner.begin(replacement.clone()), Err(Error::Conflict)),
        "same-key slot must stay pinned until query proves absence"
    );
    assert!(owner.plain_generations().eq([delete.generation; 3]));
    release_query.send(()).unwrap();
    let completion = wait_result(&mut owner, &delete);
    if matches!(result, QueryResult::Absent) {
        assert_eq!(completion.result, Ok(None));
        assert!(owner.plain_generations().next().is_none());
        assert!(owner.begin(replacement.clone()).unwrap().is_empty());
        assert!(owner.plain_generations().eq([replacement.generation]));
        assert!(
            wait_result(&mut owner, &replacement)
                .result
                .unwrap()
                .is_some()
        );
        assert!(
            matches!(owner.begin(delete), Err(Error::Conflict)),
            "stale cleanup cannot affect the new owner"
        );
    } else {
        assert_eq!(completion.result, Err(Error::Indeterminate));
        assert!(owner.plain_generations().eq([delete.generation; 3]));
        for _ in 0..3 {
            assert!(
                matches!(owner.begin(replacement.clone()), Err(Error::Conflict)),
                "uncertain deletion must prevent same-key reallocation"
            );
            let cached = owner.begin(delete.clone()).unwrap();
            assert_eq!(cached.len(), 1);
            assert_eq!(cached[0].result, Err(Error::Indeterminate));
        }
    }
    assert!(owner.poll().unwrap().is_empty());
    checks_done.send(()).unwrap();
    mock.join().unwrap();
}

#[test]
fn confirmed_absence_after_lost_delete_releases_same_key_for_a_new_owner() {
    exercise(QueryResult::Absent);
}

#[test]
fn live_timed_out_or_ambiguous_reconciliation_keeps_same_key_reserved() {
    for result in [
        QueryResult::Live,
        QueryResult::Timeout,
        QueryResult::Ambiguous,
    ] {
        exercise(result);
    }
}
