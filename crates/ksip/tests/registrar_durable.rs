#![cfg(target_os = "linux")]
use sha2::{Digest, Sha256};
use std::{
    fs,
    net::{SocketAddr, UdpSocket},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

struct Lab {
    dir: PathBuf,
    child: Option<Child>,
}
impl Drop for Lab {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        let _ = fs::remove_dir_all(&self.dir);
    }
}
fn hash(value: &str) -> String {
    Sha256::digest(value.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}
fn config(root: &Path, server: SocketAddr, peer: SocketAddr, generation: u64) {
    let text = format!(
        "[server]\nlisten='{server}'\nworkers=1\nqueue_capacity=8\n[routing]\ncomponent='router.wasm'\n[application]\ndomain='sip.lab.invalid'\n[registrar]\nadvertised='{server}'\ncredentials='users.ha1'\nnonce_ttl_seconds=30\n[registrar.persistence]\ndirectory='{}'\nkey_ref='env:KSIP_TEST_STATE_KEY'\nexpected_generation={generation}\nallowed=[{{aor='sip:alice@sip.lab.invalid',contact='sip:alice@{peer}'}}]\n",
        root.join("state").display()
    );
    fs::write(root.join("server.toml"), text).unwrap();
}
fn start(root: &Path) -> Child {
    Command::new(env!("CARGO_BIN_EXE_ksip"))
        .args(["--config", root.join("server.toml").to_str().unwrap()])
        .env(
            "KSIP_TEST_STATE_KEY",
            "synthetic-test-key-32-bytes-long-only",
        )
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap()
}
fn packet(seq: u32, branch: &str, peer: SocketAddr, contact: bool, auth: Option<&str>) -> String {
    let contact = if contact {
        format!("Contact: <sip:alice@{peer}>;expires=60\r\n")
    } else {
        String::new()
    };
    let auth = auth.map_or(String::new(), |v| format!("Authorization: {v}\r\n"));
    format!(
        "REGISTER sip:sip.lab.invalid SIP/2.0\r\nVia: SIP/2.0/UDP {peer};branch=z9hG4bK-{branch}\r\nFrom: <sip:alice@sip.lab.invalid>;tag=client\r\nTo: <sip:alice@sip.lab.invalid>\r\nCall-ID: synthetic-durable\r\nCSeq: {seq} REGISTER\r\nMax-Forwards: 70\r\n{contact}{auth}Content-Length: 0\r\n\r\n"
    )
}
fn exchange(socket: &UdpSocket, server: SocketAddr, data: &str) -> String {
    socket.send_to(data.as_bytes(), server).unwrap();
    let mut buf = [0; 8192];
    let (n, _) = socket.recv_from(&mut buf).unwrap();
    String::from_utf8(buf[..n].to_vec()).unwrap()
}
fn auth(nonce: &str) -> String {
    let ha1 = hash("alice:sip.lab.invalid:synthetic-password");
    let ha2 = hash("REGISTER:sip:sip.lab.invalid");
    let digest = hash(&format!("{ha1}:{nonce}:00000001:clientnonce:auth:{ha2}"));
    format!(
        "Digest username=\"alice\", realm=\"sip.lab.invalid\", nonce=\"{nonce}\", uri=\"sip:sip.lab.invalid\", response=\"{digest}\", algorithm=SHA-256, qop=auth, nc=00000001, cnonce=\"clientnonce\""
    )
}
fn ready(socket: &UdpSocket, server: SocketAddr, child: &mut Child) {
    let deadline = Instant::now() + Duration::from_secs(15);
    socket
        .set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    let peer = socket.local_addr().unwrap();
    loop {
        assert!(
            child.try_wait().unwrap().is_none(),
            "server exited before readiness"
        );
        let msg = format!(
            "OPTIONS sip:health@localhost SIP/2.0\r\nVia: SIP/2.0/UDP {peer};branch=z9hG4bK-health\r\nFrom: <sip:a@localhost>;tag=a\r\nTo: <sip:b@localhost>\r\nCall-ID: health\r\nCSeq: 1 OPTIONS\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n"
        );
        socket.send_to(msg.as_bytes(), server).unwrap();
        let mut buf = [0; 2048];
        if socket.recv_from(&mut buf).is_ok() {
            break;
        }
        assert!(Instant::now() < deadline, "startup timed out");
    }
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
}
fn challenge(socket: &UdpSocket, server: SocketAddr, seq: u32, branch: &str) -> String {
    let response = exchange(
        socket,
        server,
        &packet(seq, branch, socket.local_addr().unwrap(), false, None),
    );
    assert!(response.starts_with("SIP/2.0 401 "));
    response
        .split("nonce=\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap()
        .to_owned()
}
#[test]
#[ignore = "requires KSIP_TEST_COMPONENT pointing to a built Rust component"]
fn durable_register_restarts_only_with_exact_trusted_fence() {
    let component = std::env::var("KSIP_TEST_COMPONENT")
        .expect("set KSIP_TEST_COMPONENT to the built Rust component");
    let root =
        std::env::temp_dir().join(format!("ksip-reg-durable-process-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let mut lab = Lab {
        dir: root.clone(),
        child: None,
    };
    fs::create_dir(root.join("state")).unwrap();
    fs::set_permissions(root.join("state"), fs::Permissions::from_mode(0o700)).unwrap();
    fs::copy(component, root.join("router.wasm")).unwrap();
    fs::write(
        root.join("users.ha1"),
        format!(
            "alice:sip.lab.invalid:{}\n",
            hash("alice:sip.lab.invalid:synthetic-password")
        ),
    )
    .unwrap();
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let peer = socket.local_addr().unwrap();
    let reserve = UdpSocket::bind("127.0.0.1:0").unwrap();
    let server = reserve.local_addr().unwrap();
    drop(reserve);
    config(&root, server, peer, 0);
    lab.child = Some(start(&root));
    ready(&socket, server, lab.child.as_mut().unwrap());
    let nonce = challenge(&socket, server, 1, "first-challenge");
    let original = packet(2, "first-register", peer, true, Some(&auth(&nonce)));
    let reply = exchange(&socket, server, &original);
    assert!(reply.starts_with("SIP/2.0 200 "));
    assert!(root.join("state/registrar.snapshot").is_file());
    assert_eq!(exchange(&socket, server, &original), reply);
    let snapshot = fs::read(root.join("state/registrar.snapshot")).unwrap();
    assert_eq!(u64::from_be_bytes(snapshot[8..16].try_into().unwrap()), 1);
    let nonce = challenge(&socket, server, 3, "fault-challenge");
    let staging = root.join("state/registrar.snapshot.next");
    std::os::unix::fs::symlink("missing", &staging).unwrap();
    let attempted = packet(4, "fault-register", peer, true, Some(&auth(&nonce)));
    socket.send_to(attempted.as_bytes(), server).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut response = [0; 2048];
    if let Ok((n, _)) = socket.recv_from(&mut response) {
        assert!(!response[..n].starts_with(b"SIP/2.0 200 "));
    }
    let mut child = lab.child.take().unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            assert!(!status.success());
            break;
        }
        assert!(Instant::now() < deadline);
        thread::sleep(Duration::from_millis(10));
    }
    fs::remove_file(staging).unwrap();
    let mut wrong = start(&root);
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(status) = wrong.try_wait().unwrap() {
            assert!(!status.success());
            break;
        }
        assert!(Instant::now() < deadline);
        thread::sleep(Duration::from_millis(10));
    }
    config(&root, server, peer, 1);
    lab.child = Some(start(&root));
    ready(&socket, server, lab.child.as_mut().unwrap());
    let nonce = challenge(&socket, server, 3, "restart-challenge");
    let reply = exchange(
        &socket,
        server,
        &packet(4, "restart-query", peer, false, Some(&auth(&nonce))),
    );
    assert!(reply.starts_with("SIP/2.0 200 "));
    assert!(reply.contains(&format!("Contact: <sip:alice@{peer}>")));
}
