//! Abrupt owner loss after an observed NG offer, before any relay reply.
#![cfg(target_os = "linux")]

use ksip::media::Coordinator;
use ksip_config::MediaConfig;
use ksip_media::{Action, Completion, Error, Request};
use serde_json::{Value, json};
use std::{
    env, fs, io,
    net::{IpAddr, SocketAddr, UdpSocket},
    os::unix::{
        fs::{DirBuilderExt, PermissionsExt},
        process::ExitStatusExt,
    },
    path::PathBuf,
    process::{Child, Command, ExitStatus, Stdio},
    sync::{
        atomic::{AtomicU64, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

const CALL: &str = "crash-unconfirmed-private-call";
const ORIGINAL_TAG: &str = "crash-original-tag";
const NEW_TAG: &str = "crash-replacement-tag";
const CHILD_DIRECTORY: &str = "KSIP_MEDIA_CRASH_CHILD_DIRECTORY";
const CHILD_ENDPOINT: &str = "KSIP_MEDIA_CRASH_CHILD_ENDPOINT";
static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(0);

struct Directory(PathBuf);

impl Directory {
    fn new() -> Self {
        let path = env::temp_dir().join(format!(
            "ksip-media-crash-{}-{}",
            std::process::id(),
            NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed),
        ));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        Self(path)
    }

    fn assert_private(&self) {
        assert_eq!(
            fs::metadata(&self.0).unwrap().permissions().mode() & 0o7777,
            0o700
        );
    }
}

impl Drop for Directory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct TestChild {
    process: Child,
    reaped: bool,
}

impl TestChild {
    fn spawn(directory: &Directory, endpoint: SocketAddr) -> Self {
        Self {
            process: Command::new(env::current_exe().unwrap())
                .args(["--exact", "sigkill_after_offer_before_reply_quarantines_call_and_new_tag_without_wire_effects", "--nocapture"])
                .env(CHILD_DIRECTORY, &directory.0)
                .env(CHILD_ENDPOINT, endpoint.to_string())
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::inherit())
                .spawn()
                .unwrap(),
            reaped: false,
        }
    }

    fn kill_and_reap(&mut self) -> ExitStatus {
        self.process.kill().expect("kill only the owned test child");
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            if let Some(status) = self.process.try_wait().unwrap() {
                self.reaped = true;
                return status;
            }
            assert!(
                Instant::now() < deadline,
                "test child SIGKILL reap deadline"
            );
            thread::yield_now();
        }
    }
}

impl Drop for TestChild {
    fn drop(&mut self) {
        if self.reaped {
            return;
        }
        let _ = self.process.kill();
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            match self.process.try_wait() {
                Ok(Some(_)) => {
                    self.reaped = true;
                    break;
                }
                Err(_) => break,
                Ok(None) => {
                    if Instant::now() >= deadline {
                        break;
                    }
                    thread::yield_now();
                }
            }
        }
    }
}

fn settings(endpoint: SocketAddr) -> MediaConfig {
    MediaConfig {
        endpoint,
        relay_ip: endpoint.ip(),
        port_min: 30000,
        port_max: 30100,
        delayed_offer: false,
    }
}

fn offer(ip: IpAddr, tag: &str, id: u64) -> Request {
    Request {
        id,
        revision: 1,
        generation: id + 7,
        call_id: CALL.into(),
        from_tag: tag.into(),
        to_tag: None,
        action: Action::Offer,
        sdp: format!("v=0\r\no=- 1 1 IN IP4 {ip}\r\ns=KSIP\r\nc=IN IP4 {ip}\r\nt=0 0\r\nm=audio 12000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=sendrecv\r\n").into_bytes(),
        source_ip: ip,
    }
}

fn rejected(owner: &mut Coordinator, request: &Request) -> Completion {
    let mut completed = owner.begin(request.clone()).unwrap();
    let deadline = Instant::now() + Duration::from_secs(4);
    loop {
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
                    request.id,
                    request.revision,
                    request.generation,
                    request.action
                ),
            );
            assert!(completion.is_unsent());
            assert_eq!(completion.result, Err(Error::Conflict));
            return completion;
        }
        assert!(
            Instant::now() < deadline,
            "recovered media rejection deadline"
        );
        completed = owner.poll().unwrap();
        thread::yield_now();
    }
}

fn unconfirmed_offer_crash_child(directory: PathBuf) {
    let endpoint = env::var(CHILD_ENDPOINT).unwrap().parse().unwrap();
    let mut owner = Coordinator::new_durable(settings(endpoint), &directory).unwrap();
    assert!(
        owner
            .begin(offer(endpoint.ip(), ORIGINAL_TAG, 1))
            .unwrap()
            .is_empty()
    );
    // The parent uses the observed UDP datagram as its barrier. Retain this
    // owner without polling or graceful drop until that parent sends SIGKILL.
    let (_hold_open, wait) = mpsc::channel::<()>();
    assert!(
        wait.recv_timeout(Duration::from_secs(15)).is_ok(),
        "parent did not kill crash fixture"
    );
}

#[test]
fn sigkill_after_offer_before_reply_quarantines_call_and_new_tag_without_wire_effects() {
    if let Some(directory) = env::var_os(CHILD_DIRECTORY) {
        return unconfirmed_offer_crash_child(directory.into());
    }
    let directory = Directory::new();
    directory.assert_private();
    // This UDP connect selects the container's private interface without a send.
    let probe = UdpSocket::bind("0.0.0.0:0").unwrap();
    probe.connect("10.255.255.1:9").unwrap();
    let ip = probe.local_addr().unwrap().ip();
    assert!(matches!(ip, IpAddr::V4(ip) if ip.is_private()));
    let daemon = UdpSocket::bind(SocketAddr::new(ip, 0)).unwrap();
    daemon
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let endpoint = daemon.local_addr().unwrap();
    let mut child = TestChild::spawn(&directory, endpoint);
    let original = offer(ip, ORIGINAL_TAG, 1);
    let mut bytes = [0; 16384];
    let (length, _) = daemon
        .recv_from(&mut bytes)
        .expect("child's first NG offer");
    let (cookie, body) = std::str::from_utf8(&bytes[..length])
        .unwrap()
        .split_once(' ')
        .unwrap();
    assert!(cookie.starts_with('k'));
    assert_eq!(
        serde_json::from_str::<Value>(body).unwrap(),
        json!({
            "command": "offer",
            "call-id": CALL,
            "from-tag": ORIGINAL_TAG,
            "sdp": String::from_utf8(original.sdp.clone()).unwrap(),
        })
    );
    // Intentionally send no relay reply, even if the child has timed out locally.
    let status = child.kill_and_reap();
    assert_eq!(status.signal(), Some(libc::SIGKILL));
    assert!(!status.success());
    directory.assert_private();

    let mut reopened = Coordinator::new_durable(settings(endpoint), &directory.0).unwrap();
    assert_eq!(reopened.recovered_slots(), Some(1));
    rejected(&mut reopened, &original);
    rejected(&mut reopened, &offer(ip, NEW_TAG, 2));
    assert!(!reopened.take_recovery_failure());
    assert!(reopened.poll().unwrap().is_empty());
    // A pending prior offer cannot be upgraded by querying absence, nor can
    // another caller tag authorize allocation or deletion for the same call.
    daemon
        .set_read_timeout(Some(Duration::from_millis(200)))
        .unwrap();
    match daemon.recv_from(&mut bytes) {
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            ) => {}
        other => panic!("unexpected replay, cleanup or recovery query: {other:?}"),
    }
    drop(reopened);
    directory.assert_private();
}
