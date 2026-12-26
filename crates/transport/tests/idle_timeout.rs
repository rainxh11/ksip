use ksip_transport::connection::{Connection, Limits, Listener, PollEvent};
use ksip_transport::framing::StreamEvent;
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::thread;
use std::time::{Duration, Instant};

const REQUEST: &[u8] = b"OPTIONS sip:test@localhost SIP/2.0\r\nContent-Length: 0\r\n\r\n";
const QUANTUM: Duration = Duration::from_millis(15);
const READ_TIMEOUT: Duration = Duration::from_millis(350);
const IDLE_TIMEOUT: Duration = Duration::from_secs(4);
const TEST_BUDGET: Duration = Duration::from_secs(2);

fn pair(limits: Limits) -> (TcpStream, Connection) {
    let listener = Listener::bind("127.0.0.1:0".parse().unwrap(), limits).unwrap();
    let peer = TcpStream::connect_timeout(&listener.local_addr().unwrap(), Duration::from_secs(2))
        .unwrap();
    peer.set_nodelay(true).unwrap();
    peer.set_read_timeout(Some(TEST_BUDGET)).unwrap();
    peer.set_write_timeout(Some(TEST_BUDGET)).unwrap();
    let deadline = Instant::now() + TEST_BUDGET;
    loop {
        if let Some(connection) = listener.accept().unwrap() {
            return (peer, connection);
        }
        assert!(Instant::now() < deadline, "loopback accept exceeded budget");
        thread::sleep(Duration::from_millis(1));
    }
}

fn message(connection: &mut Connection) {
    let _ = message_bytes(connection);
}

fn message_bytes(connection: &mut Connection) -> Vec<u8> {
    let deadline = Instant::now() + TEST_BUDGET;
    loop {
        assert!(Instant::now() < deadline, "message exceeded test budget");
        match connection.poll_event(QUANTUM).unwrap() {
            PollEvent::Event(StreamEvent::Message(message)) => return message.serialize(),
            PollEvent::Pending => {}
            _ => panic!("expected a validated SIP message"),
        }
    }
}

fn admitted() -> (TcpStream, Connection) {
    admitted_with_limits(Limits {
        read_timeout: READ_TIMEOUT,
        ..Limits::default()
    })
}

fn admitted_with_limits(limits: Limits) -> (TcpStream, Connection) {
    let (mut peer, mut connection) = pair(limits);
    peer.write_all(REQUEST).unwrap();
    message(&mut connection);
    connection.enable_idle_timeout(IDLE_TIMEOUT).unwrap();
    (peer, connection)
}

fn pending_for(connection: &mut Connection, duration: Duration) {
    let deadline = Instant::now() + duration;
    while Instant::now() < deadline {
        assert!(matches!(
            connection.poll_event(QUANTUM).unwrap(),
            PollEvent::Pending
        ));
    }
}

fn timeout(connection: &mut Connection, deadline: Instant) {
    loop {
        assert!(Instant::now() < deadline, "deadline was not enforced");
        match connection.poll_event(QUANTUM) {
            Ok(PollEvent::Pending) => {}
            Err(error) => {
                assert!(
                    matches!(
                        error.kind(),
                        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                    ),
                    "unexpected timeout error: {error}"
                );
                assert!(Instant::now() < deadline, "timeout exceeded test budget");
                return;
            }
            _ => panic!("expected an incomplete frame or idle timeout"),
        }
    }
}

fn terminal(connection: &mut Connection) {
    assert!(matches!(
        connection.poll_event(QUANTUM),
        Err(error) if error.kind() == io::ErrorKind::BrokenPipe
    ));
    assert_eq!(
        connection.write_frame(REQUEST).unwrap_err().kind(),
        io::ErrorKind::BrokenPipe
    );
}

#[test]
fn clean_boundary_survives_short_read_timeout_and_services_writes() {
    let (mut peer, mut connection) = admitted();
    pending_for(&mut connection, READ_TIMEOUT * 2);

    // The owner can drain queued outbound work while the inbound side is idle.
    connection.write_frame(REQUEST).unwrap();
    let mut received = vec![0; REQUEST.len()];
    peer.read_exact(&mut received).unwrap();
    assert_eq!(received, REQUEST);

    peer.write_all(REQUEST).unwrap();
    message(&mut connection);
    // Idle mode remains enabled after later messages without enabling it again.
    pending_for(&mut connection, READ_TIMEOUT * 2);
    peer.write_all(REQUEST).unwrap();
    message(&mut connection);
}

#[test]
fn fragmented_message_after_idle_completes_and_coalesced_frames_stay_separate() {
    let (mut peer, mut connection) = admitted();
    pending_for(&mut connection, READ_TIMEOUT * 2);
    let fragmented = b"OPTIONS sip:test@localhost SIP/2.0\r\nCall-ID: fragmented\r\nContent-Length: 3\r\n\r\none";
    peer.write_all(&fragmented[..10]).unwrap();
    assert!(matches!(
        connection.poll_event(QUANTUM).unwrap(),
        PollEvent::Pending
    ));
    peer.write_all(&fragmented[10..]).unwrap();
    assert_eq!(message_bytes(&mut connection), fragmented);

    pending_for(&mut connection, READ_TIMEOUT * 2);
    let first =
        b"OPTIONS sip:test@localhost SIP/2.0\r\nCall-ID: first\r\nContent-Length: 3\r\n\r\ntwo";
    let second =
        b"OPTIONS sip:test@localhost SIP/2.0\r\nCall-ID: second\r\nContent-Length: 5\r\n\r\nthree";
    let mut coalesced = first.to_vec();
    coalesced.extend_from_slice(second);
    peer.write_all(&coalesced).unwrap();
    assert_eq!(message_bytes(&mut connection), first);
    assert_eq!(message_bytes(&mut connection), second);
    pending_for(&mut connection, READ_TIMEOUT * 2);
}

#[test]
fn each_chained_partial_frame_gets_its_own_absolute_deadline() {
    let read_timeout = Duration::from_secs(1);
    let (mut peer, mut connection) = pair(Limits {
        read_timeout,
        ..Limits::default()
    });
    peer.write_all(REQUEST).unwrap();
    message(&mut connection);
    connection.enable_idle_timeout(IDLE_TIMEOUT).unwrap();
    peer.write_all(&REQUEST[..10]).unwrap();
    assert!(matches!(
        connection.poll_event(QUANTUM).unwrap(),
        PollEvent::Pending
    ));

    let started = Instant::now();
    for _ in 0..6 {
        pending_for(&mut connection, Duration::from_millis(400));
        let mut next = REQUEST[10..].to_vec();
        next.extend_from_slice(&REQUEST[..10]);
        peer.write_all(&next).unwrap();
        assert_eq!(message_bytes(&mut connection), REQUEST);
    }
    assert!(started.elapsed() > read_timeout * 2);
    peer.write_all(&REQUEST[10..]).unwrap();
    assert_eq!(message_bytes(&mut connection), REQUEST);
}

#[test]
fn capped_complete_backlog_drains_after_short_timeout_and_remains_live() {
    let (mut peer, mut connection) = admitted_with_limits(Limits {
        read_timeout: READ_TIMEOUT,
        max_events: 1,
        ..Limits::default()
    });
    let mut pipeline = REQUEST.to_vec();
    pipeline.extend_from_slice(REQUEST);
    peer.write_all(&pipeline).unwrap();
    message(&mut connection);
    // Leave the complete backlog untouched while the short budget elapses.
    thread::sleep(READ_TIMEOUT * 2);
    assert_eq!(message_bytes(&mut connection), REQUEST);
    pending_for(&mut connection, READ_TIMEOUT * 2);
    peer.write_all(REQUEST).unwrap();
    assert_eq!(message_bytes(&mut connection), REQUEST);
}

#[test]
fn capped_complete_backlog_does_not_extend_trailing_partial_deadline() {
    let (mut peer, mut connection) = admitted_with_limits(Limits {
        read_timeout: READ_TIMEOUT,
        max_events: 1,
        ..Limits::default()
    });
    let mut pipeline = REQUEST.to_vec();
    pipeline.extend_from_slice(REQUEST);
    pipeline.extend_from_slice(&REQUEST[..10]);
    peer.write_all(&pipeline).unwrap();
    message(&mut connection);
    thread::sleep(READ_TIMEOUT * 2);
    assert_eq!(message_bytes(&mut connection), REQUEST);
    assert!(matches!(
        connection.poll_event(QUANTUM),
        Err(error) if matches!(
            error.kind(),
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
        )
    ));
    terminal(&mut connection);
}

#[test]
fn partial_frame_after_idle_has_absolute_deadline_despite_trickled_bytes() {
    let (mut peer, mut connection) = admitted();
    pending_for(&mut connection, READ_TIMEOUT * 2);
    peer.write_all(&REQUEST[..10]).unwrap();
    let started = Instant::now();
    let deadline = started + TEST_BUDGET;
    let mut next_byte = started + Duration::from_millis(60);
    let mut position = 10;
    loop {
        assert!(
            Instant::now() < deadline,
            "trickles extended the frame deadline"
        );
        match connection.poll_event(QUANTUM) {
            Ok(PollEvent::Pending) => {}
            Err(error) => {
                assert!(matches!(
                    error.kind(),
                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                ));
                assert!(started.elapsed() < TEST_BUDGET);
                break;
            }
            _ => panic!("incomplete trickled frame was accepted or closed"),
        }
        if Instant::now() >= next_byte {
            // Never complete the frame, including on a faulty implementation.
            assert!(position < REQUEST.len() - 1);
            peer.write_all(&REQUEST[position..position + 1]).unwrap();
            position += 1;
            next_byte = Instant::now() + Duration::from_millis(60);
        }
    }
    terminal(&mut connection);
}

#[test]
fn partial_pipelined_after_complete_message_uses_short_deadline() {
    let (mut peer, mut connection) = admitted();
    let mut pipeline = REQUEST.to_vec();
    pipeline.extend_from_slice(&REQUEST[..10]);
    peer.write_all(&pipeline).unwrap();
    let deadline = Instant::now() + TEST_BUDGET;
    message(&mut connection);
    timeout(&mut connection, deadline);
    terminal(&mut connection);
}

#[test]
fn partial_buffered_with_first_message_is_not_extended_by_idle_opt_in() {
    let (mut peer, mut connection) = pair(Limits {
        read_timeout: READ_TIMEOUT,
        ..Limits::default()
    });
    let mut pipeline = REQUEST.to_vec();
    pipeline.extend_from_slice(&REQUEST[..10]);
    peer.write_all(&pipeline).unwrap();
    let deadline = Instant::now() + TEST_BUDGET;
    message(&mut connection);
    connection.enable_idle_timeout(IDLE_TIMEOUT).unwrap();
    timeout(&mut connection, deadline);
    terminal(&mut connection);
}

#[test]
fn idle_expiration_is_terminal() {
    let (mut peer, mut connection) = pair(Limits {
        read_timeout: Duration::from_millis(100),
        ..Limits::default()
    });
    peer.write_all(REQUEST).unwrap();
    message(&mut connection);
    let idle_timeout = Duration::from_millis(600);
    let started = Instant::now();
    connection.enable_idle_timeout(idle_timeout).unwrap();
    pending_for(&mut connection, Duration::from_millis(300));
    timeout(&mut connection, started + TEST_BUDGET);
    assert!(started.elapsed() >= idle_timeout - QUANTUM * 2);
    terminal(&mut connection);
}

#[test]
fn zero_and_overflowing_idle_timeouts_are_rejected_without_poisoning() {
    for invalid in [Duration::ZERO, Duration::MAX] {
        let (mut peer, mut connection) = pair(Limits {
            read_timeout: READ_TIMEOUT,
            ..Limits::default()
        });
        peer.write_all(REQUEST).unwrap();
        message(&mut connection);
        assert_eq!(
            connection.enable_idle_timeout(invalid).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        connection.write_frame(REQUEST).unwrap();
        let mut received = vec![0; REQUEST.len()];
        peer.read_exact(&mut received).unwrap();
        assert_eq!(received, REQUEST);
        peer.write_all(REQUEST).unwrap();
        message(&mut connection);
    }
}

#[test]
fn repeated_idle_timeout_opt_in_is_rejected_without_poisoning() {
    let (mut peer, mut connection) = admitted();
    assert_eq!(
        connection
            .enable_idle_timeout(Duration::from_millis(1))
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
    pending_for(&mut connection, READ_TIMEOUT * 2);
    peer.write_all(REQUEST).unwrap();
    message(&mut connection);
}
