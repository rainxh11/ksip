//! Durable media admission across owner loss, using only a test-owned UDP peer.
#![cfg(target_os = "linux")]

use ksip::media::Coordinator;
use ksip_config::MediaConfig;
use ksip_media::{Action, Completion, Error, Request};
use serde_json::{Value, json};
use std::{
    fs, io,
    net::{IpAddr, SocketAddr, UdpSocket},
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::PathBuf,
    sync::{
        atomic::{AtomicU64, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

const CALL: &str = "restart-private-call-sentinel";
const OTHER: &str = "restart-other-call-sentinel";
const A: &str = "restart-private-tag-a";
const B: &str = "restart-private-tag-b";
const C: &str = "restart-private-tag-c";
static NEXT: AtomicU64 = AtomicU64::new(0);

struct Directory(PathBuf);

impl Directory {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "ksip-media-restart-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        Self(path)
    }

    fn private_without_sip(&self) {
        assert_eq!(
            fs::metadata(&self.0).unwrap().permissions().mode() & 0o777,
            0o700
        );
        let mut files = 0;
        for entry in fs::read_dir(&self.0).unwrap() {
            let entry = entry.unwrap();
            assert!(entry.file_type().unwrap().is_file());
            assert_eq!(
                entry.metadata().unwrap().permissions().mode() & 0o777,
                0o600
            );
            let bytes = fs::read(entry.path()).unwrap();
            let name = entry.file_name();
            for secret in [CALL, OTHER, A, B, C, "SIP/2.0", "v=0", "m=audio"] {
                assert!(
                    !bytes
                        .windows(secret.len())
                        .any(|window| window == secret.as_bytes()),
                    "journal contains raw SIP identity or SDP"
                );
                assert!(!name.to_string_lossy().contains(secret));
            }
            files += 1;
        }
        assert!(
            files >= 2,
            "durability requires a stable lock and persisted state"
        );
    }
}

impl Drop for Directory {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn sdp(ip: IpAddr, port: u16) -> Vec<u8> {
    format!("v=0\r\no=- 1 1 IN IP4 {ip}\r\ns=KSIP\r\nc=IN IP4 {ip}\r\nt=0 0\r\nm=audio {port} RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=sendrecv\r\n").into_bytes()
}

fn request(settings: MediaConfig, call: &str, tag: &str, owner: u64, action: Action) -> Request {
    Request {
        id: owner,
        revision: match action {
            Action::Offer => 1,
            Action::Answer => 2,
            Action::Delete => 3,
        },
        generation: owner + 7,
        call_id: call.into(),
        from_tag: tag.into(),
        to_tag: (action == Action::Answer).then(|| "callee".into()),
        action,
        sdp: if action == Action::Delete {
            Vec::new()
        } else {
            sdp(settings.relay_ip, 12000)
        },
        source_ip: settings.relay_ip,
    }
}

fn completion(owner: &mut Coordinator, request: &Request) -> Completion {
    let mut completed = owner
        .begin(request.clone())
        .expect("admitted media request");
    let deadline = Instant::now() + Duration::from_secs(4);
    loop {
        if !completed.is_empty() {
            assert_eq!(completed.len(), 1);
            let result = completed.remove(0);
            assert_eq!(
                (result.id, result.revision, result.generation, result.action),
                (
                    request.id,
                    request.revision,
                    request.generation,
                    request.action
                )
            );
            return result;
        }
        assert!(Instant::now() < deadline, "media completion deadline");
        completed = owner.poll().unwrap();
        thread::sleep(Duration::from_millis(2));
    }
}

fn allocated(owner: &mut Coordinator, request: &Request) {
    let result = completion(owner, request);
    assert!(!result.is_unsent());
    assert!(result.result.unwrap().is_some());
}

fn blocked(owner: &mut Coordinator, request: &Request) {
    let result = completion(owner, request);
    assert!(
        result.is_unsent(),
        "rejected recovery must send no allocating effect"
    );
    assert!(result.result.is_err());
}

#[derive(Clone, Copy)]
enum Reply {
    Sdp,
    Deleted,
    Absent,
    Live,
    Lost,
    Malformed,
}

struct Step {
    command: &'static str,
    call: &'static str,
    tag: Option<&'static str>,
    reply: Reply,
}

fn effect(command: &'static str, call: &'static str, tag: &'static str, reply: Reply) -> Step {
    Step {
        command,
        call,
        tag: Some(tag),
        reply,
    }
}

fn query(reply: Reply) -> Step {
    Step {
        command: "query",
        call: CALL,
        tag: None,
        reply,
    }
}

struct Peer {
    settings: MediaConfig,
    seen: mpsc::Receiver<usize>,
    done: mpsc::SyncSender<()>,
    handle: thread::JoinHandle<()>,
}

impl Peer {
    fn new(steps: Vec<Step>) -> Self {
        Self::with_snapshot_failure(steps, None)
    }

    fn with_snapshot_failure(steps: Vec<Step>, snapshot: Option<PathBuf>) -> Self {
        // Select the container's private interface without sending any packet.
        let probe = UdpSocket::bind("0.0.0.0:0").unwrap();
        probe.connect("10.255.255.1:9").unwrap();
        let ip = probe.local_addr().unwrap().ip();
        let socket = UdpSocket::bind(SocketAddr::new(ip, 0)).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(4)))
            .unwrap();
        let settings = MediaConfig {
            endpoint: socket.local_addr().unwrap(),
            relay_ip: ip,
            port_min: 30000,
            port_max: 30100,
            delayed_offer: false,
        };
        let (seen, observed) = mpsc::sync_channel(16);
        let (done, finished) = mpsc::sync_channel(1);
        let handle = thread::spawn(move || {
            let mut bytes = [0u8; 16384];
            let mut cookies = Vec::new();
            for (index, step) in steps.into_iter().enumerate() {
                let (size, peer) = socket
                    .recv_from(&mut bytes)
                    .expect("expected scripted NG request");
                let (cookie, body) = std::str::from_utf8(&bytes[..size])
                    .unwrap()
                    .split_once(' ')
                    .unwrap();
                let value: Value = serde_json::from_str(body).unwrap();
                assert_eq!(value["command"], step.command);
                assert_eq!(value["call-id"], step.call);
                assert!(!cookies.iter().any(|previous| previous == cookie));
                cookies.push(cookie.to_owned());
                if step.command == "query" {
                    assert!(
                        cookie.starts_with('r'),
                        "restart query requires a fresh recovery cookie"
                    );
                    assert_eq!(value, json!({"command":"query", "call-id":step.call}));
                } else {
                    assert_eq!(value["from-tag"].as_str(), step.tag);
                    assert!(value.get("via-branch").is_none());
                }
                seen.send(index).unwrap();
                if index == 0
                    && let Some(snapshot) = &snapshot
                {
                    fs::write(snapshot, b"corrupt snapshot after dispatched offer").unwrap();
                }
                let reply = match step.reply {
                    Reply::Sdp => Some(
                        json!({"result":"ok", "sdp":String::from_utf8(sdp(ip, 30000)).unwrap()})
                            .to_string(),
                    ),
                    Reply::Deleted => Some(json!({"result":"ok"}).to_string()),
                    Reply::Absent => Some(
                        json!({"result":"error", "error-reason":"Unknown call-id"}).to_string(),
                    ),
                    Reply::Live => Some(json!({"result":"ok", "tags":{"caller":{}}}).to_string()),
                    Reply::Malformed => {
                        Some("{\"result\":\"error\",\"error-reason\":\"Unknown call-id\"".into())
                    }
                    Reply::Lost => None,
                };
                if let Some(reply) = reply {
                    socket
                        .send_to(format!("{cookie} {reply}").as_bytes(), peer)
                        .unwrap();
                }
            }
            socket
                .set_read_timeout(Some(Duration::from_millis(50)))
                .unwrap();
            let deadline = Instant::now() + Duration::from_secs(4);
            loop {
                match socket.recv_from(&mut bytes) {
                    Err(error)
                        if matches!(
                            error.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                        ) => {}
                    other => panic!("unexpected replay or recovery effect: {other:?}"),
                }
                match finished.try_recv() {
                    Ok(()) => break,
                    Err(mpsc::TryRecvError::Empty) => {
                        assert!(Instant::now() < deadline, "owner checks deadline")
                    }
                    Err(mpsc::TryRecvError::Disconnected) => panic!("owner checks aborted"),
                }
            }
        });
        Self {
            settings,
            seen: observed,
            done,
            handle,
        }
    }

    fn finish(self) {
        self.done.send(()).unwrap();
        self.handle.join().unwrap();
    }
}

#[test]
fn durable_owner_exclusively_locks_private_bound_directory_and_rejects_bad_paths() {
    let directory = Directory::new();
    let peer = Peer::new(Vec::new());
    let settings = peer.settings;
    let owner = Coordinator::new_durable(settings, &directory.0).unwrap();
    assert!(Coordinator::new_durable(settings, &directory.0).is_err());
    assert!(Coordinator::new_durable(settings, &directory.0.join("missing")).is_err());
    directory.private_without_sip();
    drop(owner);
    let reopened = Coordinator::new_durable(settings, &directory.0).unwrap();
    drop(reopened);
    let mut changed = settings;
    changed.port_max += 2;
    assert!(Coordinator::new_durable(changed, &directory.0).is_err());
    fs::set_permissions(&directory.0, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(Coordinator::new_durable(settings, &directory.0).is_err());
    fs::set_permissions(&directory.0, fs::Permissions::from_mode(0o700)).unwrap();
    peer.finish();
}

#[test]
fn pending_or_uncertain_offer_after_owner_loss_is_quarantined_without_replay() {
    for observe_completion in [false, true] {
        let directory = Directory::new();
        let peer = Peer::new(vec![
            effect("offer", CALL, A, Reply::Lost),
            effect("offer", OTHER, A, Reply::Sdp),
        ]);
        let settings = peer.settings;
        let offer = request(settings, CALL, A, 1, Action::Offer);
        let mut owner = Coordinator::new_durable(settings, &directory.0).unwrap();
        if observe_completion {
            let result = completion(&mut owner, &offer);
            assert!(!result.is_unsent());
            assert!(result.result.is_err());
        } else {
            assert!(owner.begin(offer.clone()).unwrap().is_empty());
            assert_eq!(peer.seen.recv_timeout(Duration::from_secs(3)).unwrap(), 0);
        }
        drop(owner);
        let mut owner = Coordinator::new_durable(settings, &directory.0).unwrap();
        blocked(&mut owner, &offer);
        blocked(&mut owner, &request(settings, CALL, B, 2, Action::Offer));
        allocated(&mut owner, &request(settings, OTHER, A, 3, Action::Offer));
        directory.private_without_sip();
        drop(owner);
        peer.finish();
    }
}

#[test]
fn confirmed_orphan_rejects_live_lost_or_malformed_recovery_and_preserves_other_keys() {
    for reply in [Reply::Live, Reply::Lost, Reply::Malformed] {
        let directory = Directory::new();
        let peer = Peer::new(vec![
            effect("offer", CALL, A, Reply::Sdp),
            query(reply),
            effect("offer", OTHER, A, Reply::Sdp),
        ]);
        let settings = peer.settings;
        let mut owner = Coordinator::new_durable(settings, &directory.0).unwrap();
        let offer = request(settings, CALL, A, 1, Action::Offer);
        allocated(&mut owner, &offer);
        drop(owner);
        let mut owner = Coordinator::new_durable(settings, &directory.0).unwrap();
        blocked(&mut owner, &offer);
        blocked(&mut owner, &request(settings, CALL, B, 2, Action::Offer));
        allocated(&mut owner, &request(settings, OTHER, A, 3, Action::Offer));
        directory.private_without_sip();
        drop(owner);
        peer.finish();
    }
}

#[test]
fn strict_absence_allows_new_tags_history_survives_restart_and_confirmed_delete_clears_it() {
    let directory = Directory::new();
    let peer = Peer::new(vec![
        effect("offer", CALL, A, Reply::Sdp),
        query(Reply::Absent),
        effect("offer", CALL, B, Reply::Sdp),
        query(Reply::Absent),
        effect("offer", CALL, C, Reply::Sdp),
        effect("answer", CALL, C, Reply::Sdp),
        effect("delete", CALL, C, Reply::Deleted),
        effect("offer", CALL, A, Reply::Sdp),
    ]);
    let settings = peer.settings;
    let mut owner = Coordinator::new_durable(settings, &directory.0).unwrap();
    allocated(&mut owner, &request(settings, CALL, A, 1, Action::Offer));
    drop(owner);
    let mut owner = Coordinator::new_durable(settings, &directory.0).unwrap();
    blocked(&mut owner, &request(settings, CALL, A, 2, Action::Offer));
    allocated(&mut owner, &request(settings, CALL, B, 2, Action::Offer));
    drop(owner);
    let mut owner = Coordinator::new_durable(settings, &directory.0).unwrap();
    blocked(&mut owner, &request(settings, CALL, A, 3, Action::Offer));
    blocked(&mut owner, &request(settings, CALL, B, 3, Action::Offer));
    allocated(&mut owner, &request(settings, CALL, C, 3, Action::Offer));
    allocated(&mut owner, &request(settings, CALL, C, 3, Action::Answer));
    let deleted = completion(&mut owner, &request(settings, CALL, C, 3, Action::Delete));
    assert!(!deleted.is_unsent());
    assert_eq!(deleted.result, Ok(None));
    directory.private_without_sip();
    drop(owner);
    let mut owner = Coordinator::new_durable(settings, &directory.0).unwrap();
    allocated(&mut owner, &request(settings, CALL, A, 4, Action::Offer));
    directory.private_without_sip();
    drop(owner);
    peer.finish();
}

#[test]
fn postdispatch_snapshot_failure_preserves_uncertain_effect_and_sticks_without_new_traffic() {
    let directory = Directory::new();
    let peer = Peer::with_snapshot_failure(
        vec![effect("offer", CALL, A, Reply::Sdp)],
        Some(directory.0.join("relay-recovery.json")),
    );
    let settings = peer.settings;
    let mut owner = Coordinator::new_durable(settings, &directory.0).unwrap();
    assert!(!owner.take_recovery_failure());
    let offer = request(settings, CALL, A, 1, Action::Offer);
    let result = completion(&mut owner, &offer);
    assert!(
        !result.is_unsent(),
        "journal failure must not erase the already-sent relay effect"
    );
    assert_eq!(result.result, Err(Error::Indeterminate));
    assert!(owner.take_recovery_failure());
    assert!(!owner.take_recovery_failure());
    blocked(&mut owner, &request(settings, OTHER, B, 2, Action::Offer));
    let cleanup = completion(&mut owner, &request(settings, CALL, A, 1, Action::Delete));
    assert!(cleanup.is_unsent());
    assert!(
        cleanup.result.is_err(),
        "failed persistence must not claim cleanup succeeded"
    );
    assert!(
        owner
            .begin(request(settings, CALL, A, 3, Action::Offer))
            .is_err()
    );
    assert!(
        !owner.take_recovery_failure(),
        "sticky failures must not repeatedly emit the notification"
    );
    drop(owner);
    assert!(Coordinator::new_durable(settings, &directory.0).is_err());
    peer.finish();
}
