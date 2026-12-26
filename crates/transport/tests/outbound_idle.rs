use ksip_transport::connection::{Admission, Limits};
use ksip_transport::outbound::{Event, Mode, OutboundFlow};
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicU64, Ordering},
    mpsc::{self, Receiver, RecvTimeoutError},
};
use std::thread;
use std::time::{Duration, Instant};

const FRAME: &[u8] = b"OPTIONS sip:test@localhost SIP/2.0\r\nContent-Length: 0\r\n\r\n";
const PARTIAL: &[u8] = b"OPTIONS sip:test@localhost SIP/2.0\r\n";
const FRAME_TIMEOUT: Duration = Duration::from_millis(150);
const WAIT: Duration = Duration::from_secs(2);

fn listener() -> TcpListener {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    listener
}

fn accept(listener: &TcpListener) -> TcpStream {
    let deadline = Instant::now() + WAIT;
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                stream.set_read_timeout(Some(WAIT)).unwrap();
                return stream;
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
            Err(error) => panic!("accept failed: {error}"),
        }
        assert!(Instant::now() < deadline, "outbound connection missing");
        thread::sleep(Duration::from_millis(5));
    }
}

fn start(
    peer: SocketAddr,
    idle_timeout: Option<Duration>,
) -> (OutboundFlow, Receiver<Event>, Arc<Admission>) {
    let (sender, events) = mpsc::sync_channel(8);
    let admission = Arc::new(Admission::new(1).unwrap());
    let limits = Limits {
        read_timeout: FRAME_TIMEOUT,
        ..Limits::default()
    };
    let ids = Arc::new(AtomicU64::new(1));
    let stopping = Arc::new(AtomicBool::new(false));
    let flow = if let Some(timeout) = idle_timeout {
        OutboundFlow::start_with_idle_timeout(
            peer,
            Mode::Tcp,
            Arc::clone(&admission),
            limits,
            ids,
            sender,
            stopping,
            timeout,
        )
    } else {
        OutboundFlow::start(
            peer,
            Mode::Tcp,
            Arc::clone(&admission),
            limits,
            ids,
            sender,
            stopping,
        )
    }
    .unwrap();
    (flow, events, admission)
}

fn opened(events: &Receiver<Event>, peer: SocketAddr) {
    assert!(matches!(
        events.recv_timeout(WAIT).unwrap(),
        Event::Opened { id: 1, peer: actual } if actual == peer
    ));
}

fn closed(flow: OutboundFlow, events: &Receiver<Event>, admission: &Admission) {
    assert!(matches!(
        events.recv_timeout(WAIT).unwrap(),
        Event::Closed { id: 1, .. }
    ));
    assert!(!flow.is_alive());
    assert_eq!(admission.active(), 0);
    assert_eq!(
        flow.try_send(FRAME.to_vec()).unwrap_err().kind(),
        io::ErrorKind::BrokenPipe
    );
    flow.join();
    assert!(matches!(
        events.try_recv(),
        Err(mpsc::TryRecvError::Disconnected)
    ));
}

#[test]
fn clean_outbound_idle_survives_before_first_and_after_complete_frame() {
    let listener = listener();
    let peer = listener.local_addr().unwrap();
    let (flow, events, admission) = start(peer, Some(Duration::from_secs(2)));
    let mut remote = accept(&listener);
    opened(&events, peer);
    for _ in 0..2 {
        assert!(matches!(
            events.recv_timeout(Duration::from_millis(400)),
            Err(RecvTimeoutError::Timeout)
        ));
        assert!(flow.is_alive());
        assert_eq!(admission.active(), 1);
        remote.write_all(FRAME).unwrap();
        assert!(matches!(
            events.recv_timeout(WAIT).unwrap(),
            Event::Message { id: 1, .. }
        ));
    }
    drop(remote);
    closed(flow, &events, &admission);
}

#[test]
fn partial_outbound_input_closes_promptly_before_or_after_complete_frame() {
    for complete_first in [false, true] {
        let listener = listener();
        let peer = listener.local_addr().unwrap();
        let (flow, events, admission) = start(peer, Some(Duration::from_secs(5)));
        let mut remote = accept(&listener);
        opened(&events, peer);
        if complete_first {
            remote.write_all(FRAME).unwrap();
            assert!(matches!(
                events.recv_timeout(WAIT).unwrap(),
                Event::Message { .. }
            ));
        }
        let started = Instant::now();
        remote.write_all(PARTIAL).unwrap();
        closed(flow, &events, &admission);
        assert!(
            started.elapsed() < WAIT,
            "partial frame inherited idle timeout"
        );
        assert_eq!(remote.read(&mut [0; 1]).unwrap(), 0);
    }
}

#[test]
fn clean_outbound_idle_eventually_closes_and_releases_permit() {
    let listener = listener();
    let peer = listener.local_addr().unwrap();
    let (flow, events, admission) = start(peer, Some(Duration::from_millis(600)));
    let mut remote = accept(&listener);
    opened(&events, peer);
    assert!(matches!(
        events.recv_timeout(Duration::from_millis(300)),
        Err(RecvTimeoutError::Timeout)
    ));
    closed(flow, &events, &admission);
    assert_eq!(remote.read(&mut [0; 1]).unwrap(), 0);
}

#[test]
fn original_start_keeps_its_silent_read_deadline() {
    let listener = listener();
    let peer = listener.local_addr().unwrap();
    let (flow, events, admission) = start(peer, None);
    let mut remote = accept(&listener);
    opened(&events, peer);
    closed(flow, &events, &admission);
    assert_eq!(remote.read(&mut [0; 1]).unwrap(), 0);
}

#[test]
fn partial_timeout_does_not_reconnect_or_replay_an_outbound_frame() {
    let listener = listener();
    let peer = listener.local_addr().unwrap();
    let (flow, events, admission) = start(peer, Some(Duration::from_secs(5)));
    let mut remote = accept(&listener);
    opened(&events, peer);
    flow.try_send(FRAME.to_vec()).unwrap();
    let mut received = vec![0; FRAME.len()];
    remote.read_exact(&mut received).unwrap();
    assert_eq!(received, FRAME);
    remote.write_all(PARTIAL).unwrap();
    closed(flow, &events, &admission);
    let mut extra = Vec::new();
    remote.read_to_end(&mut extra).unwrap();
    assert!(extra.is_empty(), "outbound frame was replayed");
    assert!(
        matches!(listener.accept(), Err(ref error) if error.kind() == io::ErrorKind::WouldBlock)
    );

    let (replacement, replacement_events, replacement_admission) =
        start(peer, Some(Duration::from_secs(5)));
    let mut replacement_remote = accept(&listener);
    opened(&replacement_events, peer);
    replacement_remote
        .set_read_timeout(Some(Duration::from_millis(300)))
        .unwrap();
    assert!(matches!(
        replacement_remote.read(&mut [0; 1]),
        Err(ref error) if matches!(error.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut)
    ));
    drop(replacement_remote);
    closed(replacement, &replacement_events, &replacement_admission);
}

#[test]
fn invalid_idle_policy_does_not_reserve_admission_or_allocate_id() {
    for timeout in [Duration::ZERO, Duration::MAX] {
        let admission = Arc::new(Admission::new(1).unwrap());
        let ids = Arc::new(AtomicU64::new(1));
        let (sender, _events) = mpsc::sync_channel(1);
        let result = OutboundFlow::start_with_idle_timeout(
            "127.0.0.1:5060".parse().unwrap(),
            Mode::Tcp,
            Arc::clone(&admission),
            Limits::default(),
            Arc::clone(&ids),
            sender,
            Arc::new(AtomicBool::new(false)),
            timeout,
        );
        assert!(matches!(result, Err(ref error) if error.kind() == io::ErrorKind::InvalidInput));
        assert_eq!(admission.active(), 0);
        assert_eq!(ids.load(Ordering::Acquire), 1);
    }
}
