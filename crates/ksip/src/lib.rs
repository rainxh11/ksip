//! Native SIP ingress, routing workers and local health handling.
pub mod access;
pub mod admission;
pub mod app;
pub mod cdr;
pub mod cluster;
#[cfg(feature = "dns-pin")]
pub mod dispatcher;
pub mod generation;
pub mod introspection;
pub mod logging;
pub mod media;
pub mod outbox;
pub mod proxy;
pub mod push;
pub mod registrar_storage;
pub mod registration;
pub mod services;
pub mod stream;
pub mod subscriptions;
pub mod upstream_auth;
#[cfg(feature = "browser-edge")]
pub mod ws_access;
#[cfg(feature = "browser-edge")]
pub mod ws_upstream;
use ksip_sip::{Message, ParseLimits, StartLine};
use std::net::SocketAddr;
use std::time::Duration;

/// Monotonic time source for deterministic protocol tests and future timer engines.
pub trait Clock {
    fn now(&self) -> Duration;
}

/// Datagram output boundary. Implementations must report send failures.
pub trait Transport {
    type Error;
    fn send(&mut self, destination: SocketAddr, bytes: &[u8]) -> Result<(), Self::Error>;
}

/// A deterministic operation journal. Entries describe attempted sends, not delivery.
#[derive(Debug, Default)]
pub struct Journal {
    pub sends: Vec<(Duration, SocketAddr, Vec<u8>)>,
}

impl Journal {
    pub fn send<C: Clock, T: Transport>(
        &mut self,
        clock: &C,
        transport: &mut T,
        destination: SocketAddr,
        bytes: &[u8],
    ) -> Result<(), T::Error> {
        self.sends.push((clock.now(), destination, bytes.to_vec()));
        transport.send(destination, bytes)
    }
}

/// Packet classification, deliberately containing no untrusted data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Reply200,
    Reply483,
    Invalid,
    Ack,
    Unsupported,
    Reply405,
}

/// A validated response, or a decision to silently drop the datagram.
pub struct Decision {
    pub outcome: Outcome,
    pub response: Option<Vec<u8>>,
}

/// Process one datagram without side effects or external I/O.
pub fn process_datagram(data: &[u8], limits: &ParseLimits) -> Decision {
    let drop = |outcome| Decision {
        outcome,
        response: None,
    };
    let Ok(message) = Message::parse_datagram(data, limits) else {
        return drop(Outcome::Invalid);
    };
    process_message(&message)
}

/// Process an already parsed datagram without reparsing.
pub fn process_message(message: &Message) -> Decision {
    let drop = |outcome| Decision {
        outcome,
        response: None,
    };
    let StartLine::Request { method, uri } = message.start_line() else {
        return drop(Outcome::Unsupported);
    };
    if method == "ACK" {
        return drop(Outcome::Ack);
    }
    if uri != "sip:health@localhost" {
        return drop(Outcome::Unsupported);
    }
    let Ok(max_forwards) = message.max_forwards() else {
        return drop(Outcome::Invalid);
    };
    let (status, reason, outcome) = if max_forwards == Some(0) {
        (483, "Too Many Hops", Outcome::Reply483)
    } else if method == "OPTIONS" {
        (200, "OK", Outcome::Reply200)
    } else {
        (405, "Method Not Allowed", Outcome::Reply405)
    };
    let result = if outcome == Outcome::Reply405 {
        message.local_response_with_allow(status, reason)
    } else {
        message.local_response(status, reason)
    };
    match result {
        Ok(response) => Decision {
            outcome,
            response: Some(response),
        },
        Err(_) => drop(Outcome::Invalid),
    }
}

/// Bounded-cardinality counters. No addresses, SIP headers, or bodies are retained.
#[derive(Debug, Default)]
pub struct Metrics {
    pub received: u64,
    pub reply_200: u64,
    pub reply_483: u64,
    pub reply_405: u64,
    pub invalid: u64,
    pub ack: u64,
    pub unsupported: u64,
    pub send_errors: u64,
}
impl Metrics {
    pub fn record(&mut self, outcome: Outcome) {
        self.received = self.received.saturating_add(1);
        let counter = match outcome {
            Outcome::Reply200 => &mut self.reply_200,
            Outcome::Reply483 => &mut self.reply_483,
            Outcome::Reply405 => &mut self.reply_405,
            Outcome::Invalid => &mut self.invalid,
            Outcome::Ack => &mut self.ack,
            Outcome::Unsupported => &mut self.unsupported,
        };
        *counter = counter.saturating_add(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    fn request(method: &str, hops: &str) -> Vec<u8> {
        format!("{method} sip:health@localhost SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:5061;branch=z9hG4bK-test\r\nFrom: <sip:a@localhost>;tag=1\r\nTo: <sip:b@localhost>\r\nCall-ID: test\r\nCSeq: 1 {method}\r\nMax-Forwards: {hops}\r\nContent-Length: 0\r\n\r\n").into_bytes()
    }
    #[test]
    fn packet_decisions_fail_closed() {
        let limits = ParseLimits::default();
        for (method, hops, expected) in [
            ("OPTIONS", "70", Outcome::Reply200),
            ("OPTIONS", "0", Outcome::Reply483),
            ("INVITE", "0", Outcome::Reply483),
            ("ACK", "0", Outcome::Ack),
            ("INVITE", "70", Outcome::Reply405),
            ("OPTIONS", "bad", Outcome::Invalid),
        ] {
            let decision = process_datagram(&request(method, hops), &limits);
            assert_eq!(decision.outcome, expected);
            assert_eq!(
                decision.response.is_some(),
                matches!(
                    expected,
                    Outcome::Reply200 | Outcome::Reply483 | Outcome::Reply405
                )
            );
        }
        assert_eq!(
            process_datagram(b"not sip", &limits).outcome,
            Outcome::Invalid
        );
        let mut truncated = request("OPTIONS", "70");
        truncated.truncate(30);
        assert_eq!(
            process_datagram(&truncated, &limits).outcome,
            Outcome::Invalid
        );
        assert_eq!(
            process_datagram(&request("OPTIONS", "70"), &limits).outcome,
            Outcome::Reply200
        );
    }
    struct FakeClock(Cell<Duration>);
    impl Clock for FakeClock {
        fn now(&self) -> Duration {
            self.0.get()
        }
    }
    #[derive(Default)]
    struct FakeTransport(Vec<(SocketAddr, Vec<u8>)>);
    impl Transport for FakeTransport {
        type Error = ();
        fn send(&mut self, destination: SocketAddr, bytes: &[u8]) -> Result<(), ()> {
            self.0.push((destination, bytes.to_vec()));
            Ok(())
        }
    }
    #[test]
    fn fake_clock_transport_and_journal_are_deterministic() {
        let clock = FakeClock(Cell::new(Duration::from_millis(42)));
        let mut transport = FakeTransport::default();
        let mut journal = Journal::default();
        let destination = "127.0.0.1:5060".parse().unwrap();
        journal
            .send(&clock, &mut transport, destination, b"hello")
            .unwrap();
        assert_eq!(
            journal.sends,
            vec![(Duration::from_millis(42), destination, b"hello".to_vec())]
        );
        assert_eq!(transport.0, vec![(destination, b"hello".to_vec())]);
    }
}
