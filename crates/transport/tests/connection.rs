use ksip_transport::connection::{
    Admission, Connection, Limits, Listener, PollEvent, client_config, client_config_pem,
    server_config, server_config_pem,
};
use ksip_transport::framing::StreamEvent;
use ksip_transport::outbound::{Event as OutboundEvent, Mode, OutboundFlow};
use rustls::RootCertStore;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::fs;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const REQUEST: &[u8] = b"OPTIONS sip:test@localhost SIP/2.0\r\nContent-Length: 0\r\n\r\n";

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!(
            "ksip-tls-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&dir).unwrap();
        let fixture = Self(dir);
        for ca in ["good", "other"] {
            fixture.run(&[
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
                "-nodes",
                "-keyout",
                &format!("{ca}.key"),
                "-out",
                &format!("{ca}.pem"),
                "-subj",
                &format!("/CN=KSIP-{ca}"),
                "-days",
                "1",
            ]);
            fixture.run(&[
                "x509",
                "-in",
                &format!("{ca}.pem"),
                "-outform",
                "DER",
                "-out",
                &format!("{ca}.der"),
            ]);
        }
        for (name, ca, eku) in [
            ("server", "good", "serverAuth"),
            ("client", "good", "clientAuth"),
            ("bad-client", "other", "clientAuth"),
        ] {
            fs::write(fixture.0.join(format!("{name}.ext")), format!("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage={eku}\nsubjectAltName=DNS:localhost\n")).unwrap();
            fixture.run(&[
                "req",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
                "-nodes",
                "-keyout",
                &format!("{name}.key"),
                "-out",
                &format!("{name}.csr"),
                "-subj",
                "/CN=localhost",
            ]);
            fixture.run(&[
                "x509",
                "-req",
                "-in",
                &format!("{name}.csr"),
                "-CA",
                &format!("{ca}.pem"),
                "-CAkey",
                &format!("{ca}.key"),
                "-CAcreateserial",
                "-out",
                &format!("{name}.pem"),
                "-days",
                "1",
                "-extfile",
                &format!("{name}.ext"),
            ]);
            fixture.run(&[
                "x509",
                "-in",
                &format!("{name}.pem"),
                "-outform",
                "DER",
                "-out",
                &format!("{name}.der"),
            ]);
            fixture.run(&[
                "pkcs8",
                "-topk8",
                "-inform",
                "PEM",
                "-outform",
                "DER",
                "-in",
                &format!("{name}.key"),
                "-nocrypt",
                "-out",
                &format!("{name}.key.der"),
            ]);
        }
        fixture
    }
    fn run(&self, args: &[&str]) {
        let status = Command::new("openssl")
            .args(args)
            .current_dir(&self.0)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .expect("openssl unavailable");
        assert!(status.success(), "test certificate generation failed");
    }
    fn cert(&self, name: &str) -> CertificateDer<'static> {
        CertificateDer::from(fs::read(self.0.join(format!("{name}.der"))).unwrap())
    }
    fn key(&self, name: &str) -> PrivateKeyDer<'static> {
        PrivatePkcs8KeyDer::from(fs::read(self.0.join(format!("{name}.key.der"))).unwrap()).into()
    }
    fn roots(&self, name: &str) -> RootCertStore {
        let mut roots = RootCertStore::empty();
        roots.add(self.cert(name)).unwrap();
        roots
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn accept(listener: &Listener) -> io::Result<Connection> {
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        if let Some(connection) = listener.accept()? {
            return Ok(connection);
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "accept timeout"));
        }
        thread::sleep(Duration::from_millis(5));
    }
}
fn addr() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

#[test]
fn outbound_tcp_owner_sends_once_and_reads_framed_response() {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64},
        mpsc,
    };
    let limits = Limits::default();
    let listener = Listener::bind(addr(), limits).unwrap();
    let endpoint = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let mut conn = accept(&listener).unwrap();
        assert!(matches!(
            conn.read_event().unwrap(),
            Some(StreamEvent::Message(_))
        ));
        conn.write_frame(REQUEST).unwrap();
    });
    let (sender, receiver) = mpsc::sync_channel(8);
    let admission = Arc::new(Admission::new(1).unwrap());
    let flow = OutboundFlow::start(
        endpoint,
        Mode::Tcp,
        Arc::clone(&admission),
        limits,
        Arc::new(AtomicU64::new(1)),
        sender,
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();
    assert!(matches!(
        receiver.recv_timeout(Duration::from_secs(2)).unwrap(),
        OutboundEvent::Opened { id: 1, .. }
    ));
    assert!(flow.try_send(vec![0; limits.max_write_bytes + 1]).is_err());
    flow.try_send(REQUEST.to_vec()).unwrap();
    assert!(matches!(
        receiver.recv_timeout(Duration::from_secs(2)).unwrap(),
        OutboundEvent::Message { id: 1, .. }
    ));
    assert!(matches!(
        receiver.recv_timeout(Duration::from_secs(2)).unwrap(),
        OutboundEvent::Closed { id: 1, .. }
    ));
    assert!(flow.try_send(REQUEST.to_vec()).is_err());
    flow.join();
    server.join().unwrap();
    assert_eq!(admission.active(), 0);
}

#[test]
fn outbound_admission_is_reserved_before_worker_start() {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc,
    };
    let admission = Arc::new(Admission::new(1).unwrap());
    let permit = admission.acquire().unwrap();
    let ids = Arc::new(AtomicU64::new(1));
    let (sender, _receiver) = mpsc::sync_channel(1);
    let result = OutboundFlow::start(
        "127.0.0.1:5060".parse().unwrap(),
        Mode::Tcp,
        Arc::clone(&admission),
        Limits::default(),
        Arc::clone(&ids),
        sender,
        Arc::new(AtomicBool::new(false)),
    );
    assert!(matches!(result, Err(ref e) if e.kind() == io::ErrorKind::WouldBlock));
    assert_eq!(ids.load(Ordering::Acquire), 1);
    drop(permit);
    assert_eq!(admission.active(), 0);
}

#[test]
fn polling_retains_partial_frame_deadline_and_allows_writes() {
    let limits = Limits {
        read_timeout: Duration::from_millis(250),
        ..Limits::default()
    };
    let listener = Listener::bind(addr(), limits).unwrap();
    let mut peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
    let mut connection = accept(&listener).unwrap();
    peer.write_all(&REQUEST[..10]).unwrap();
    assert!(matches!(
        connection.poll_event(Duration::from_millis(20)).unwrap(),
        PollEvent::Pending
    ));
    connection.write_frame(b"\r\n").unwrap();
    let mut reply = [0; 2];
    peer.read_exact(&mut reply).unwrap();
    assert_eq!(&reply, b"\r\n");
    peer.write_all(&REQUEST[10..]).unwrap();
    loop {
        match connection.poll_event(Duration::from_millis(20)).unwrap() {
            PollEvent::Event(StreamEvent::Message(_)) => break,
            PollEvent::Pending => continue,
            _ => panic!("unexpected polling result"),
        }
    }
    peer.write_all(&REQUEST[..10]).unwrap();
    let started = Instant::now();
    loop {
        match connection.poll_event(Duration::from_millis(20)) {
            Ok(PollEvent::Pending) => continue,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                ) =>
            {
                break;
            }
            _ => panic!("partial frame did not time out"),
        }
    }
    assert!(started.elapsed() < Duration::from_secs(1));
    assert_eq!(
        connection.write_frame(b"x").unwrap_err().kind(),
        io::ErrorKind::BrokenPipe
    );
}

#[test]
fn plaintext_fragmentation_limits_and_admission() {
    let limits = Limits {
        max_connections: 1,
        ..Limits::default()
    };
    let listener = Listener::bind(addr(), limits).unwrap();
    let mut peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let mut connection = accept(&listener).unwrap();
    assert_eq!(listener.active(), 1);
    let _second = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    assert!(matches!(listener.accept(), Err(ref e) if e.kind() == io::ErrorKind::WouldBlock));
    peer.write_all(&REQUEST[..10]).unwrap();
    peer.write_all(&REQUEST[10..]).unwrap();
    assert!(matches!(
        connection.read_event().unwrap(),
        Some(StreamEvent::Message(_))
    ));
    assert_eq!(
        connection.write_frame(&vec![0; 65_536]).unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
    connection.write_frame(REQUEST).unwrap();
    let mut buf = vec![0; REQUEST.len()];
    peer.read_exact(&mut buf).unwrap();
    assert_eq!(buf, REQUEST);
    drop(connection);
    assert_eq!(listener.active(), 0);
    assert!(accept(&listener).is_ok());
}

#[test]
fn verified_mutual_tls_and_rejection_paths() {
    let f = Fixture::new();
    assert!(
        server_config_pem(
            &fs::read(f.0.join("server.pem")).unwrap(),
            &fs::read(f.0.join("server.key")).unwrap(),
            &fs::read(f.0.join("good.pem")).unwrap(),
        )
        .is_ok()
    );
    assert!(server_config_pem(b"bad", b"bad", b"bad").is_err());
    let server_cfg =
        server_config(f.roots("good"), vec![f.cert("server")], f.key("server")).unwrap();
    let client_cfg =
        client_config(f.roots("good"), vec![f.cert("client")], f.key("client")).unwrap();
    let limits = Limits::default();
    let listener = Listener::bind(addr(), limits).unwrap();
    let endpoint = listener.local_addr().unwrap();
    let server = thread::spawn(move || -> io::Result<()> {
        let mut conn = accept(&listener)?.into_tls_server(server_cfg)?;
        assert!(matches!(conn.read_event()?, Some(StreamEvent::Message(_))));
        conn.write_frame(REQUEST)
    });
    let admission = Admission::new(1).unwrap();
    let mut client = Connection::connect(endpoint, &admission, limits)
        .unwrap()
        .into_tls_client("localhost", client_cfg)
        .unwrap();
    client.write_frame(REQUEST).unwrap();
    assert!(matches!(
        client.read_event().unwrap(),
        Some(StreamEvent::Message(_))
    ));
    server.join().unwrap().unwrap();
    drop(client);
    assert_eq!(admission.active(), 0);

    // Incorrect server name and untrusted CA are rejected without fallback.
    for (roots, name) in [("good", "wrong.invalid"), ("other", "localhost")] {
        let server_cfg =
            server_config(f.roots("good"), vec![f.cert("server")], f.key("server")).unwrap();
        let client_cfg =
            client_config(f.roots(roots), vec![f.cert("client")], f.key("client")).unwrap();
        let listener = Listener::bind(addr(), limits).unwrap();
        let endpoint = listener.local_addr().unwrap();
        let server =
            thread::spawn(move || accept(&listener).and_then(|s| s.into_tls_server(server_cfg)));
        let admission = Admission::new(1).unwrap();
        assert!(
            Connection::connect(endpoint, &admission, limits)
                .unwrap()
                .into_tls_client(name, client_cfg)
                .is_err()
        );
        assert!(server.join().unwrap().is_err());
        assert_eq!(admission.active(), 0);
    }
    // The client trusts the server, but the server rejects the client's unrelated CA.
    let server_cfg =
        server_config(f.roots("good"), vec![f.cert("server")], f.key("server")).unwrap();
    let client_cfg = client_config(
        f.roots("good"),
        vec![f.cert("bad-client")],
        f.key("bad-client"),
    )
    .unwrap();
    let listener = Listener::bind(addr(), limits).unwrap();
    let endpoint = listener.local_addr().unwrap();
    let server =
        thread::spawn(move || accept(&listener).and_then(|s| s.into_tls_server(server_cfg)));
    let admission = Admission::new(1).unwrap();
    let client = Connection::connect(endpoint, &admission, limits)
        .unwrap()
        .into_tls_client("localhost", client_cfg);
    assert!(server.join().unwrap().is_err());
    drop(client);
    assert_eq!(admission.active(), 0);
}

#[test]
fn outbound_mutual_tls_verifies_server_name_and_pem_trust() {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64},
        mpsc,
    };
    let f = Fixture::new();
    let cert = fs::read(f.0.join("client.pem")).unwrap();
    let key = fs::read(f.0.join("client.key")).unwrap();
    let ca = fs::read(f.0.join("good.pem")).unwrap();
    assert!(client_config_pem(&cert, &key, b"not a CA").is_err());
    let config = client_config_pem(&cert, &key, &ca).unwrap();
    let limits = Limits::default();
    for name in ["localhost", "wrong.invalid"] {
        let listener = Listener::bind(addr(), limits).unwrap();
        let endpoint = listener.local_addr().unwrap();
        let server_cfg =
            server_config(f.roots("good"), vec![f.cert("server")], f.key("server")).unwrap();
        let valid = name == "localhost";
        let server = thread::spawn(move || {
            let result = accept(&listener).unwrap().into_tls_server(server_cfg);
            if valid {
                let mut conn = result.unwrap();
                assert!(matches!(
                    conn.read_event().unwrap(),
                    Some(StreamEvent::Message(_))
                ));
                conn.write_frame(REQUEST).unwrap();
            } else {
                assert!(result.is_err());
            }
        });
        let (sender, receiver) = mpsc::sync_channel(8);
        let flow = OutboundFlow::start(
            endpoint,
            Mode::Tls {
                server_name: name.into(),
                config: config.clone(),
            },
            Arc::new(Admission::new(1).unwrap()),
            limits,
            Arc::new(AtomicU64::new(1)),
            sender,
            Arc::new(AtomicBool::new(false)),
        )
        .unwrap();
        if valid {
            assert!(matches!(
                receiver.recv_timeout(Duration::from_secs(3)).unwrap(),
                OutboundEvent::Opened { .. }
            ));
            flow.try_send(REQUEST.to_vec()).unwrap();
            assert!(matches!(
                receiver.recv_timeout(Duration::from_secs(3)).unwrap(),
                OutboundEvent::Message { .. }
            ));
        } else {
            assert!(matches!(
                receiver.recv_timeout(Duration::from_secs(3)).unwrap(),
                OutboundEvent::Closed { .. }
            ));
            assert!(flow.try_send(REQUEST.to_vec()).is_err());
        }
        flow.join();
        server.join().unwrap();
    }
}

#[test]
fn mutual_tls_polling_survives_timeout_and_writes() {
    let f = Fixture::new();
    let server_cfg =
        server_config(f.roots("good"), vec![f.cert("server")], f.key("server")).unwrap();
    let client_cfg =
        client_config(f.roots("good"), vec![f.cert("client")], f.key("client")).unwrap();
    let limits = Limits::default();
    let listener = Listener::bind(addr(), limits).unwrap();
    let endpoint = listener.local_addr().unwrap();
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let server = thread::spawn(move || {
        let mut conn = accept(&listener)
            .unwrap()
            .into_tls_server(server_cfg)
            .unwrap();
        assert!(matches!(
            conn.poll_event(Duration::from_millis(20)).unwrap(),
            PollEvent::Pending
        ));
        conn.write_frame(REQUEST).unwrap();
        ready_tx.send(()).unwrap();
        loop {
            match conn.poll_event(Duration::from_millis(20)).unwrap() {
                PollEvent::Event(StreamEvent::Message(_)) => break,
                PollEvent::Pending => continue,
                _ => panic!("unexpected TLS polling result"),
            }
        }
    });
    let admission = Admission::new(1).unwrap();
    let mut client = Connection::connect(endpoint, &admission, limits)
        .unwrap()
        .into_tls_client("localhost", client_cfg)
        .unwrap();
    ready_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    assert!(matches!(
        client.read_event().unwrap(),
        Some(StreamEvent::Message(_))
    ));
    client.write_frame(REQUEST).unwrap();
    server.join().unwrap();
}

#[test]
fn tls_handshake_deadline_resists_slow_trickle() {
    let f = Fixture::new();
    let server_cfg =
        server_config(f.roots("good"), vec![f.cert("server")], f.key("server")).unwrap();
    let limits = Limits {
        handshake_timeout: Duration::from_millis(150),
        read_timeout: Duration::from_secs(1),
        ..Limits::default()
    };
    let listener = Listener::bind(addr(), limits).unwrap();
    let endpoint = listener.local_addr().unwrap();
    let started = Instant::now();
    let server =
        thread::spawn(move || accept(&listener).and_then(|s| s.into_tls_server(server_cfg)));
    let attacker = thread::spawn(move || {
        let mut peer = TcpStream::connect(endpoint).unwrap();
        for byte in [0x16, 0x03, 0x03, 0x00, 0x20, 0, 0, 0, 0, 0] {
            if peer.write_all(&[byte]).is_err() {
                break;
            }
            thread::sleep(Duration::from_millis(45));
        }
    });
    assert!(server.join().unwrap().is_err());
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "handshake deadline exceeded"
    );
    attacker.join().unwrap();
}

#[test]
fn plaintext_io_forbids_tls_upgrade_even_after_frames_are_consumed() {
    let f = Fixture::new();
    let client_cfg =
        client_config(f.roots("good"), vec![f.cert("client")], f.key("client")).unwrap();
    let server_cfg =
        server_config(f.roots("good"), vec![f.cert("server")], f.key("server")).unwrap();
    let limits = Limits::default();
    let listener = Listener::bind(addr(), limits).unwrap();
    let mut peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let mut conn = accept(&listener).unwrap();
    peer.write_all(REQUEST).unwrap();
    assert!(matches!(
        conn.read_event().unwrap(),
        Some(StreamEvent::Message(_))
    ));
    assert!(
        matches!(conn.into_tls_client("localhost", client_cfg), Err(ref e) if e.kind() == io::ErrorKind::InvalidInput)
    );
    let _peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let mut conn = accept(&listener).unwrap();
    conn.write_frame(REQUEST).unwrap();
    assert!(
        matches!(conn.into_tls_server(server_cfg), Err(ref e) if e.kind() == io::ErrorKind::InvalidInput)
    );
}

#[test]
fn tls_partial_frame_timeout_closes_connection() {
    let f = Fixture::new();
    let server_cfg =
        server_config(f.roots("good"), vec![f.cert("server")], f.key("server")).unwrap();
    let client_cfg =
        client_config(f.roots("good"), vec![f.cert("client")], f.key("client")).unwrap();
    let limits = Limits {
        read_timeout: Duration::from_millis(150),
        handshake_timeout: Duration::from_secs(2),
        ..Limits::default()
    };
    let listener = Listener::bind(addr(), limits).unwrap();
    let endpoint = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let mut conn = accept(&listener)
            .unwrap()
            .into_tls_server(server_cfg)
            .unwrap();
        let start = Instant::now();
        assert!(conn.read_event().is_err());
        assert!(start.elapsed() < Duration::from_secs(1));
        assert!(matches!(conn.read_event(), Err(ref e) if e.kind() == io::ErrorKind::BrokenPipe));
    });
    let admission = Admission::new(1).unwrap();
    let mut client = Connection::connect(endpoint, &admission, limits)
        .unwrap()
        .into_tls_client("localhost", client_cfg)
        .unwrap();
    client
        .write_frame(b"OPTIONS sip:test@localhost SIP/2.0\r\n")
        .unwrap();
    thread::sleep(Duration::from_millis(300));
    server.join().unwrap();
}

#[test]
fn concurrent_admission_and_peer_churn_release_all_permits() {
    use std::sync::{
        Arc, Barrier,
        atomic::{AtomicUsize, Ordering},
    };
    let limits = Limits {
        max_connections: 2,
        ..Limits::default()
    };
    let listener = Listener::bind(addr(), limits).unwrap();
    let admission = Arc::new(Admission::new(2).unwrap());
    let barrier = Arc::new(Barrier::new(17));
    let accepted = Arc::new(AtomicUsize::new(0));
    let endpoint = listener.local_addr().unwrap();
    let mut threads = Vec::new();
    for _ in 0..16 {
        let admission = Arc::clone(&admission);
        let barrier = Arc::clone(&barrier);
        let accepted = Arc::clone(&accepted);
        threads.push(thread::spawn(move || {
            let conn = Connection::connect(endpoint, &admission, limits);
            if conn.is_ok() {
                accepted.fetch_add(1, Ordering::Relaxed);
            }
            barrier.wait();
            drop(conn);
        }));
    }
    barrier.wait();
    assert_eq!(accepted.load(Ordering::Relaxed), 2);
    for worker in threads {
        worker.join().unwrap();
    }
    assert_eq!(admission.active(), 0);
    // Drain the two accepted peers before repeatedly opening new connections.
    for _ in 0..2 {
        drop(accept(&listener).unwrap());
    }
    for _ in 0..128 {
        let peer = TcpStream::connect(endpoint).unwrap();
        let connection = accept(&listener).unwrap();
        assert_eq!(listener.active(), 1);
        drop(connection);
        drop(peer);
        assert_eq!(listener.active(), 0);
    }
}

#[test]
fn idle_peer_times_out_and_connection_cannot_be_reused() {
    let limits = Limits {
        read_timeout: Duration::from_millis(120),
        ..Limits::default()
    };
    let listener = Listener::bind(addr(), limits).unwrap();
    let _idle = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let mut connection = accept(&listener).unwrap();
    let start = Instant::now();
    assert!(connection.read_event().is_err());
    assert!(start.elapsed() < Duration::from_secs(1));
    assert!(
        matches!(connection.write_frame(REQUEST), Err(ref e) if e.kind() == io::ErrorKind::BrokenPipe)
    );
    drop(connection);
    assert_eq!(listener.active(), 0);
}
