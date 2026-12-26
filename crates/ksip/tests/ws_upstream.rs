#![cfg(feature = "browser-edge")]
use ksip::{
    access::{device, registration::PushBinding, secrets::Snapshot},
    introspection::{self, ClaimsSource},
    ws_upstream::{Account, Begin, Coordinator, Event, Ingress, Settings},
};
use ksip_config::{AccessAccount, AccessConfig, IntrospectionConfig};
use ksip_registrar::{Limits, Registrar};
use ksip_sip::{Message, ParseLimits};
use std::{
    fs,
    io::{Read, Write},
    net::{TcpListener, UdpSocket},
    num::NonZeroU64,
    os::unix::fs::PermissionsExt,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
struct Secret;
impl introspection::Secrets for Secret {
    fn resolve(&self, _: &str) -> Option<String> {
        Some("dGVzdDpwdw==".into())
    }
}
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}
fn request() -> Message {
    Message::parse_datagram(b"REGISTER sip:lab.invalid SIP/2.0\r\nVia: SIP/2.0/WS client.invalid;branch=z9hG4bK-client\r\nFrom: <sip:m-alice@lab.invalid>;tag=client\r\nTo: <sip:m-alice@lab.invalid>\r\nCall-ID: synthetic\r\nCSeq: 3 REGISTER\r\nContact: <sip:alice@client.invalid;transport=ws>;expires=60\r\nX-authorization-jwt: synthetic-token\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n", &ParseLimits::default()).unwrap()
}
fn response(msg: &Message, status: u16, headers: &str) -> Vec<u8> {
    let raw = String::from_utf8(msg.local_response(status, "Test").unwrap()).unwrap();
    raw.replacen("Content-Length:", &format!("{headers}Content-Length:"), 1)
        .into_bytes()
}
#[test]
fn real_http_and_udp_auth_retry_timer_dedup_and_disconnect() {
    let wall = now();
    let http = TcpListener::bind("127.0.0.1:0").unwrap();
    let http_addr = http.local_addr().unwrap();
    let web = thread::spawn(move || {
        for _ in 0..3 {
            let (mut peer, _) = http.accept().unwrap();
            peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let mut request = Vec::new();
            let mut buf = [0; 512];
            loop {
                let n = peer.read(&mut buf).unwrap();
                assert_ne!(n, 0);
                request.extend_from_slice(&buf[..n]);
                if request.ends_with(b"token=synthetic-token") {
                    break;
                }
            }
            let body = format!(
                r#"{{"active":true,"sub":"alice","name":"alice","tenant_code":"blue","exp":{},"iss":"https://issuer.invalid","aud":"ksip"}}"#,
                wall + 300
            );
            write!(
                peer,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            )
            .unwrap();
        }
    });
    let pbx = UdpSocket::bind("127.0.0.1:0").unwrap();
    pbx.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let advertised = socket.local_addr().unwrap();
    let upstream = pbx.local_addr().unwrap();
    let config = AccessConfig {
        advertised,
        upstream,
        allowed_sip_domain: "lab.invalid".into(),
        upstream_realm: "pbx.invalid".into(),
        credential_snapshot: "secrets.json".into(),
        credential_max_age_seconds: 300,
        pending_capacity: 8,
        registration_timeout_ms: 32000,
        accounts: vec![AccessAccount {
            sip_user: "m-alice".into(),
            identity_name: "alice".into(),
            tenant_code: "blue".into(),
            upstream_username: "m-alice.blue".into(),
        }],
        introspection: IntrospectionConfig {
            endpoint: http_addr,
            path: "/introspect".into(),
            tenant_header: "X-Tenant-Id".into(),
            basic_secret_ref: "env:LAB_BASIC".into(),
            issuer: "https://issuer.invalid".into(),
            audience: "ksip".into(),
            timeout_ms: 2000,
            trusted_isolated_network: true,
        },
        push: None,
    };
    let temp = std::env::temp_dir().join(format!("ksip-ws-upstream-{}", std::process::id()));
    fs::create_dir(&temp).unwrap();
    let snapshot_path = temp.join("secrets.json");
    fs::write(&snapshot_path, format!(r#"{{"version":1,"created_at_unix":{},"accounts":[{{"username":"m-alice.blue","password":"test-password"}}]}}"#, wall)).unwrap();
    fs::set_permissions(&snapshot_path, fs::Permissions::from_mode(0o600)).unwrap();
    let snapshot = Snapshot::load(&temp.join("server.toml"), &config, wall).unwrap();
    let adapter = introspection::Adapter::new(
        introspection::Config {
            endpoint: http_addr,
            allowed_endpoints: vec![http_addr],
            path: "/introspect".into(),
            tenant_header: "X-Tenant-Id".into(),
            basic_secret_ref: "lab".into(),
            issuer: "https://issuer.invalid".into(),
            audience: "ksip".into(),
            timeout: Duration::from_secs(2),
            claims_source: ClaimsSource::Response,
        },
        &Secret,
    )
    .unwrap();
    let settings = Settings {
        domain: "lab.invalid".into(),
        advertised,
        upstream,
        upstream_realm: "pbx.invalid".into(),
        accounts: vec![Account {
            sip_user: "m-alice".into(),
            identity_user: "alice".into(),
            tenant: "blue".into(),
        }],
        capacity: 8,
        registration_timeout_ms: 32000,
    };
    let mut coordinator = Coordinator::new(settings, socket, adapter, snapshot).unwrap();
    let mut registrar =
        Registrar::new(Limits::default(), &["sip:m-alice.blue@lab.invalid"]).unwrap();
    let mut devices = device::Store::new(8).unwrap();
    let live = Arc::new(AtomicBool::new(true));
    let flow = NonZeroU64::new(17).unwrap();
    let ingress = || Ingress {
        flow,
        peer: "127.0.0.1:4000".parse().unwrap(),
        secure: false,
        alive: live.clone(),
        message: request(),
        push: Some(PushBinding {
            device: "synthetic-device".into(),
            provider: "test".into(),
            token: "synthetic-push-token".into(),
            parameter: "test-param".into(),
            session_expiry: None,
        }),
    };
    let id = match coordinator.begin(ingress(), 1000).unwrap() {
        Begin::Pending(id) => id,
        _ => panic!("expected new"),
    };
    assert!(matches!(
        coordinator.begin(ingress(), 1000).unwrap(),
        Begin::Duplicate
    ));
    let deadline = Instant::now() + Duration::from_secs(3);
    let revision = loop {
        let events = coordinator.poll_auth(1000, wall).unwrap();
        if let Some(Event::Authorize {
            id: got,
            revision,
            request,
            ..
        }) = events.into_iter().next()
        {
            assert_eq!(got, id);
            assert!(
                request
                    .header_values("x-authorization-jwt")
                    .next()
                    .is_none()
            );
            assert!(
                request
                    .serialize()
                    .windows(b"m-alice.blue".len())
                    .any(|w| w == b"m-alice.blue")
            );
            break revision;
        }
        assert!(Instant::now() < deadline);
        thread::sleep(Duration::from_millis(2));
    };
    pbx.set_read_timeout(Some(Duration::from_millis(40)))
        .unwrap();
    let mut before = [0; 8];
    assert!(
        pbx.recv_from(&mut before).is_err(),
        "upstream send preceded guest approval"
    );
    pbx.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    coordinator.approve(id, revision, 1000, wall).unwrap();
    let mut buf = [0; 16384];
    let (n, from) = pbx.recv_from(&mut buf).unwrap();
    let first = Message::parse_datagram(&buf[..n], &ParseLimits::default()).unwrap();
    assert_eq!(from, advertised);
    assert!(!String::from_utf8_lossy(&buf[..n]).contains("synthetic-token"));
    coordinator
        .poll_network(1500, wall, &mut registrar, &mut devices)
        .unwrap();
    let (repeat, _) = pbx.recv_from(&mut buf).unwrap();
    assert_eq!(&buf[..repeat], first.serialize());
    let challenge = response(
        &first,
        401,
        "WWW-Authenticate: Digest realm=\"pbx.invalid\", nonce=\"nonce-1\", algorithm=SHA-256, qop=\"auth\"\r\n",
    );
    let fake = UdpSocket::bind("127.0.0.1:0").unwrap();
    fake.send_to(&challenge, advertised).unwrap();
    assert!(
        coordinator
            .poll_network(1501, wall, &mut registrar, &mut devices)
            .unwrap()
            .is_empty()
    );
    pbx.send_to(&challenge, advertised).unwrap();
    assert!(
        coordinator
            .poll_network(1502, wall, &mut registrar, &mut devices)
            .unwrap()
            .is_empty()
    );
    let (n, _) = pbx.recv_from(&mut buf).unwrap();
    let retry = Message::parse_datagram(&buf[..n], &ParseLimits::default()).unwrap();
    let original = first.transaction_fields().unwrap();
    let second = retry.transaction_fields().unwrap();
    assert_ne!(original.via.branch, second.via.branch);
    assert_eq!(second.cseq_number, original.cseq_number + 1);
    assert!(retry.header_values("authorization").next().is_some());
    pbx.send_to(&challenge, advertised).unwrap();
    assert!(
        coordinator
            .poll_network(1503, wall, &mut registrar, &mut devices)
            .unwrap()
            .is_empty()
    );
    let ok = response(
        &retry,
        200,
        &format!(
            "Contact: <sip:m-alice@{}>;expires=40\r\nExpires: 40\r\n",
            advertised
        ),
    );
    pbx.send_to(&ok, advertised).unwrap();
    let events = coordinator
        .poll_network(1504, wall, &mut registrar, &mut devices)
        .unwrap();
    assert_eq!(events.len(), 2);
    let reply = match &events[0] {
        Event::Response { flow: got, bytes } => {
            assert_eq!(*got, flow);
            Message::parse_datagram(bytes, &ParseLimits::default()).unwrap()
        }
        _ => panic!("response missing"),
    };
    assert_eq!(reply.transaction_fields().unwrap().cseq_number, 3);
    assert_eq!(
        reply.header_values("contact").next().unwrap(),
        "<sip:alice@client.invalid;transport=ws>;expires=40"
    );
    assert!(matches!(
        &events[1],
        Event::Committed {
            registration: Some(_),
            device: Some(_),
            publication: Some(_),
            ..
        }
    ));
    assert_eq!(
        registrar
            .lookup(1, "sip:m-alice.blue@lab.invalid")
            .unwrap()
            .len(),
        1
    );
    assert!(matches!(
        coordinator.begin(ingress(), 1505).unwrap(),
        Begin::Cached(_)
    ));
    let altered = String::from_utf8(request().serialize())
        .unwrap()
        .replace("expires=60", "expires=30");
    let altered = Message::parse_datagram(altered.as_bytes(), &ParseLimits::default()).unwrap();
    let spoof = Ingress {
        flow,
        peer: "127.0.0.1:4000".parse().unwrap(),
        secure: false,
        alive: live.clone(),
        message: altered,
        push: None,
    };
    assert!(matches!(
        coordinator.begin(spoof, 1505),
        Err(ksip::ws_upstream::Error::Invalid)
    ));
    live.store(false, Ordering::Release);
    coordinator
        .disconnect(flow, 1506, &mut registrar, &mut devices)
        .unwrap();
    assert!(
        registrar
            .lookup(1, "sip:m-alice.blue@lab.invalid")
            .unwrap()
            .is_empty()
    );
    let flow2 = NonZeroU64::new(18).unwrap();
    let live2 = Arc::new(AtomicBool::new(true));
    let next = Ingress {
        flow: flow2,
        peer: "127.0.0.1:4001".parse().unwrap(),
        secure: false,
        alive: live2,
        message: request(),
        push: None,
    };
    let id2 = match coordinator.begin(next, 2000).unwrap() {
        Begin::Pending(value) => value,
        _ => panic!("expected new flow"),
    };
    let deadline = Instant::now() + Duration::from_secs(3);
    let rev2 = loop {
        if let Some(Event::Authorize {
            id: received,
            revision,
            ..
        }) = coordinator
            .poll_auth(2000, wall)
            .unwrap()
            .into_iter()
            .next()
        {
            assert_eq!(received, id2);
            break revision;
        }
        assert!(Instant::now() < deadline);
        thread::sleep(Duration::from_millis(2));
    };
    coordinator.approve(id2, rev2, 2000, wall).unwrap();
    let (n, _) = pbx.recv_from(&mut buf).unwrap();
    let timed = Message::parse_datagram(&buf[..n], &ParseLimits::default()).unwrap();
    let events = coordinator
        .poll_network(34_000, wall, &mut registrar, &mut devices)
        .unwrap();
    assert!(
        matches!(&events[..], [Event::Response { flow: received, bytes }] if *received == flow2 && bytes.starts_with(b"SIP/2.0 504 "))
    );
    let late = response(
        &timed,
        200,
        &format!(
            "Contact: <sip:m-alice@{}>;expires=40\r\nExpires: 40\r\n",
            advertised
        ),
    );
    pbx.send_to(&late, advertised).unwrap();
    assert!(
        coordinator
            .poll_network(34_001, wall, &mut registrar, &mut devices)
            .unwrap()
            .is_empty()
    );
    assert!(
        registrar
            .lookup(34, "sip:m-alice.blue@lab.invalid")
            .unwrap()
            .is_empty()
    );
    let third = Ingress {
        flow: NonZeroU64::new(19).unwrap(),
        peer: "127.0.0.1:4002".parse().unwrap(),
        secure: false,
        alive: Arc::new(AtomicBool::new(true)),
        message: request(),
        push: None,
    };
    let id3 = match coordinator.begin(third, 35_000).unwrap() {
        Begin::Pending(value) => value,
        _ => panic!("expected new flow"),
    };
    let deadline = Instant::now() + Duration::from_secs(3);
    let rev3 = loop {
        if let Some(Event::Authorize {
            id: received,
            revision,
            ..
        }) = coordinator
            .poll_auth(35_000, wall)
            .unwrap()
            .into_iter()
            .next()
        {
            assert_eq!(received, id3);
            break revision;
        }
        assert!(Instant::now() < deadline);
        thread::sleep(Duration::from_millis(2));
    };
    assert!(matches!(
        coordinator.approve(id3, rev3, 35_000, wall + 301),
        Err(ksip::ws_upstream::Error::Denied)
    ));
    assert!(matches!(
        coordinator.poll_network(35_001, wall, &mut registrar, &mut devices),
        Err(ksip::ws_upstream::Error::Stale)
    ));
    pbx.set_read_timeout(Some(Duration::from_millis(40)))
        .unwrap();
    assert!(
        pbx.recv_from(&mut buf).is_err(),
        "stale credentials sent upstream"
    );
    web.join().unwrap();
    fs::remove_dir_all(temp).unwrap();
}
