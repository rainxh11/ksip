//! Real native WS loopback regression for a mobile-style ringing interval.
//!
//! Opt in from the pinned Linux KSIP development container with Forge v0.2.2:
//! `forge test --locked --offline -p ksip-ws-edge --test ringing_keepalive -- --ignored --nocapture`
//! The 22-second hold deliberately exceeds the observed 20-second mobile failure
//! boundary. This synthetic transport fixture does not test Android lifecycle,
//! routing policy, SIP transaction timers, external services or media.

use ksip_sip::{Message as SipMessage, ParseLimits, StartLine};
use ksip_ws_edge::native::{Event, HandshakeSnapshot, Server, WriteError};
use std::{
    io::{Read, Write},
    net::{Shutdown, SocketAddr, TcpStream},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc::{self, Receiver, TryRecvError},
    },
    thread,
    time::{Duration, Instant},
};

const IO_TIMEOUT: Duration = Duration::from_secs(2);
const TOTAL_TIMEOUT: Duration = Duration::from_secs(35);
const RINGING_INTERVAL: Duration = Duration::from_secs(22);
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(2);
const MAX_FRAME: usize = 65_535;
const VIA: &str = "SIP/2.0/WS ksip.lab.invalid;branch=z9hG4bKringing-keepalive";
const FROM: &str = "<sip:caller@lab.invalid>;tag=caller";
const TO: &str = "<sip:mobile@lab.invalid>";
const CALL_ID: &str = "ringing-keepalive@lab.invalid";

// Join the real listener on both success and assertion failure. Worker socket
// polling is already bounded by the native listener; no detached fixture thread.
struct Listener {
    server: Option<Server>,
    stopping: Arc<AtomicBool>,
}

impl Listener {
    fn finish(mut self) -> HandshakeSnapshot {
        self.stopping.store(true, Ordering::Release);
        self.server
            .take()
            .unwrap()
            .join_with_snapshot()
            .expect("native listener must not panic")
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        self.stopping.store(true, Ordering::Release);
        if let Some(server) = self.server.take() {
            server.join();
        }
    }
}

struct Mobile {
    stream: TcpStream,
    deadline: Instant,
}

impl Mobile {
    fn connect(address: SocketAddr, deadline: Instant) -> Self {
        let stream = TcpStream::connect_timeout(&address, IO_TIMEOUT).unwrap();
        stream.set_nodelay(true).unwrap();
        let mut mobile = Self { stream, deadline };
        mobile.set_timeout();
        let upgrade = format!(
            "GET /ws HTTP/1.1\r\nHost: {address}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: sip\r\n\r\n"
        );
        mobile.stream.write_all(upgrade.as_bytes()).unwrap();
        let mut response = Vec::new();
        while !response.ends_with(b"\r\n\r\n") {
            assert!(response.len() < 8192, "bounded upgrade response");
            let mut byte = [0];
            mobile.read_exact(&mut byte);
            response.push(byte[0]);
        }
        let response = String::from_utf8(response).unwrap().to_ascii_lowercase();
        assert!(response.starts_with("http/1.1 101 "));
        assert!(response.contains("sec-websocket-protocol: sip\r\n"));
        assert!(response.contains("sec-websocket-accept: s3pplmbitxaq9kygzzhzrbk+xoo=\r\n"));
        mobile
    }

    fn set_timeout(&self) {
        let remaining = self.deadline.saturating_duration_since(Instant::now());
        assert!(
            !remaining.is_zero(),
            "fixture exceeded its overall deadline"
        );
        let timeout = Some(remaining.min(IO_TIMEOUT));
        self.stream.set_read_timeout(timeout).unwrap();
        self.stream.set_write_timeout(timeout).unwrap();
    }

    fn read_exact(&mut self, bytes: &mut [u8]) {
        self.set_timeout();
        self.stream.read_exact(bytes).unwrap();
    }

    // A raw client makes masking explicit for Ping, SIP, CRLF and Close frames.
    // The deterministic mask is public synthetic test data, never a credential.
    fn send(&mut self, opcode: u8, payload: &[u8]) {
        assert!(payload.len() <= MAX_FRAME);
        assert!(opcode < 8 || payload.len() <= 125);
        let mut frame = vec![0x80 | opcode];
        if payload.len() <= 125 {
            frame.push(0x80 | payload.len() as u8);
        } else {
            frame.push(0x80 | 126);
            frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        }
        let mask = [0x13, 0x37, 0x5a, 0xc3];
        frame.extend_from_slice(&mask);
        frame.extend(
            payload
                .iter()
                .enumerate()
                .map(|(i, byte)| *byte ^ mask[i % 4]),
        );
        self.set_timeout();
        self.stream.write_all(&frame).unwrap();
    }

    fn expect(&mut self, opcode: u8, payload: &[u8]) {
        let mut header = [0; 2];
        self.read_exact(&mut header);
        assert_eq!(header[0], 0x80 | opcode, "expected final, unextended frame");
        assert_eq!(header[1] & 0x80, 0, "server frames must be unmasked");
        let length = match header[1] & 0x7f {
            126 => {
                let mut length = [0; 2];
                self.read_exact(&mut length);
                usize::from(u16::from_be_bytes(length))
            }
            127 => panic!("fixture never expects an oversized frame"),
            length => usize::from(length),
        };
        assert!(length <= MAX_FRAME);
        assert_eq!(length, payload.len(), "unexpected frame payload length");
        let mut received = vec![0; length];
        self.read_exact(&mut received);
        assert_eq!(received, payload, "frame payload must match exactly");
    }
}

fn request(method: &str, tagged: bool) -> Vec<u8> {
    let to = if tagged {
        format!("{TO};tag=mobile")
    } else {
        TO.to_owned()
    };
    format!(
        "{method} sip:mobile@mobile.invalid;transport=ws SIP/2.0\r\nVia: {VIA}\r\nMax-Forwards: 70\r\nFrom: {FROM}\r\nTo: {to}\r\nCall-ID: {CALL_ID}\r\nCSeq: 1 {method}\r\nContact: <sip:caller@ksip.lab.invalid;transport=ws>\r\nContent-Length: 0\r\n\r\n"
    )
    .into_bytes()
}

fn response(status: u16, reason: &str) -> Vec<u8> {
    let to = if status == 100 {
        TO.to_owned()
    } else {
        format!("{TO};tag=mobile")
    };
    format!(
        "SIP/2.0 {status} {reason}\r\nVia: {VIA}\r\nFrom: {FROM}\r\nTo: {to}\r\nCall-ID: {CALL_ID}\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n"
    )
    .into_bytes()
}

fn expect_response(events: &Receiver<Event>, id: u64, peer: SocketAddr, wire: &[u8]) {
    match events.recv_timeout(IO_TIMEOUT).unwrap() {
        Event::Message {
            id: received,
            peer: source,
            secure,
            message,
        } => {
            assert_eq!(received, id, "responses stay on the original flow");
            assert_eq!(source, peer);
            assert!(!secure);
            assert_eq!(
                message,
                SipMessage::parse_datagram(wire, &ParseLimits::default()).unwrap()
            );
            assert!(matches!(message.start_line(), StartLine::Response { .. }));
        }
        _ => panic!("expected ordered native SIP response event"),
    }
}

fn expect_no_events(events: &Receiver<Event>) {
    assert!(
        matches!(events.try_recv(), Err(TryRecvError::Empty)),
        "keepalives must not become SIP events or disconnect the ringing flow"
    );
}

#[test]
#[ignore = "real 22-second ringing hold; run through Linux Docker Forge with --ignored"]
fn ringing_flow_survives_keepalives_past_twenty_seconds_then_declines() {
    let deadline = Instant::now() + TOTAL_TIMEOUT;
    let stopping = Arc::new(AtomicBool::new(false));
    let (tx, events) = mpsc::sync_channel(16);
    let server = Server::start(
        "127.0.0.1:0".parse().unwrap(),
        None,
        Arc::new(AtomicU64::new(1)),
        tx,
        stopping.clone(),
    )
    .unwrap();
    let address = server.local_addr();
    let listener = Listener {
        server: Some(server),
        stopping,
    };
    let mut mobile = Mobile::connect(address, deadline);
    let peer = mobile.stream.local_addr().unwrap();
    let (id, output, alive) = match events.recv_timeout(IO_TIMEOUT).unwrap() {
        Event::Open {
            id,
            peer: received,
            secure,
            output,
            alive,
        } => {
            assert_eq!(received, peer);
            assert!(!secure);
            assert!(alive.load(Ordering::Acquire));
            (id, output, alive)
        }
        _ => panic!("expected native flow open before SIP traffic"),
    };

    let invite = request("INVITE", false);
    output.try_send(invite.clone()).unwrap();
    mobile.expect(0x1, &invite);
    for (status, reason) in [(100, "Trying"), (180, "Ringing")] {
        let wire = response(status, reason);
        mobile.send(0x1, &wire);
        expect_response(&events, id, peer, &wire);
    }

    let ringing_started = Instant::now();
    for sequence in 0..=11 {
        let scheduled = ringing_started + KEEPALIVE_INTERVAL * sequence;
        thread::sleep(scheduled.saturating_duration_since(Instant::now()));
        assert!(Instant::now() < deadline, "bounded ringing interval");
        let ping = format!("ksip-ringing-{sequence:02}");
        mobile.send(0x9, ping.as_bytes());
        mobile.expect(0xa, ping.as_bytes());
        mobile.send(0x1, b"\r\n\r\n");
        mobile.expect(0x1, b"\r\n");
        // A one-CRLF reply is consumed without generating another reply/event.
        mobile.send(0x1, b"\r\n");
        assert!(alive.load(Ordering::Acquire));
        expect_no_events(&events);
    }
    assert!(ringing_started.elapsed() >= RINGING_INTERVAL);

    let declined = response(486, "Busy Here");
    mobile.send(0x1, &declined);
    expect_response(&events, id, peer, &declined);
    let ack = request("ACK", true);
    output.try_send(ack.clone()).unwrap();
    mobile.expect(0x1, &ack);
    assert!(alive.load(Ordering::Acquire));
    expect_no_events(&events);

    // RFC 6455 normal closure, then EOF; native close must follow the final SIP
    // event and clear liveness before notifying its downstream consumer.
    mobile.send(0x8, &1000_u16.to_be_bytes());
    mobile.stream.shutdown(Shutdown::Write).unwrap();
    match events.recv_timeout(IO_TIMEOUT).unwrap() {
        Event::Closed { id: received } => assert_eq!(received, id),
        _ => panic!("expected orderly native close after ACK delivery"),
    }
    assert!(!alive.load(Ordering::Acquire));
    expect_no_events(&events);
    drop(mobile);
    let snapshot = listener.finish();
    // Joining fences worker teardown before checking that its output is closed.
    assert_eq!(output.try_send(invite), Err(WriteError::Closed));
    assert_eq!(
        snapshot.accepted, 1,
        "no replacement connection during ringing"
    );
    assert_eq!(snapshot.upgraded, 1);
    assert_eq!(snapshot.invalid, 0);
    assert_eq!(snapshot.rejected, 0);
    assert_eq!(snapshot.post_upgrade_failure, 0);
    assert!(
        Instant::now() < deadline,
        "bounded complete fixture lifetime"
    );
}
