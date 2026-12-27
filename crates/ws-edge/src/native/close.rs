use ntex::{
    util::Either,
    ws::{CloseCode, CloseReason as CloseFrame, error::ProtocolError},
};
use std::{
    io,
    sync::atomic::{AtomicU64, Ordering},
};
type Error = Either<ProtocolError, io::Error>;

/// Bounded termination counters for one listener, without peer data or close-reason text.
/// Every established flow increments exactly one category. Counts saturate at `u64::MAX`;
/// concurrent reads are not atomic as a group.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CloseSnapshot {
    /// Peer sent code 1000 or a close frame without a code.
    pub peer_normal: u64,
    /// Peer close reported as 1002.
    pub peer_protocol: u64,
    pub peer_other: u64,
    /// EOF or reset without a WebSocket close handshake.
    pub abrupt: u64,
    pub read_io: u64,
    pub write_io: u64,
    /// Locally detected WebSocket framing or text-encoding violation.
    pub protocol: u64,
    pub capacity: u64,
    pub invalid_sip: u64,
    pub event_queue: u64,
    pub output_closed: u64,
    pub rate_limit: u64,
    pub shutdown: u64,
    pub other: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(usize)]
pub(super) enum CloseReason {
    PeerNormal,
    PeerProtocol,
    PeerOther,
    Abrupt,
    ReadIo,
    WriteIo,
    Protocol,
    Capacity,
    InvalidSip,
    EventQueue,
    OutputClosed,
    RateLimit,
    Shutdown,
    Other,
}

impl CloseReason {
    pub(super) fn peer(frame: Option<&CloseFrame>) -> Self {
        match frame.map(|frame| frame.code) {
            None | Some(CloseCode::Normal) => Self::PeerNormal,
            Some(CloseCode::Protocol) => Self::PeerProtocol,
            Some(_) => Self::PeerOther,
        }
    }

    pub(super) fn read_error(error: &Error) -> Self {
        match error {
            Either::Right(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::UnexpectedEof
                        | io::ErrorKind::ConnectionReset
                        | io::ErrorKind::ConnectionAborted
                ) =>
            {
                Self::Abrupt
            }
            Either::Right(_) => Self::ReadIo,
            Either::Left(ProtocolError::Overflow) => Self::Capacity,
            Either::Left(_) => Self::Protocol,
        }
    }
}

const CLOSE_REASON_COUNT: usize = CloseReason::Other as usize + 1;

#[derive(Default)]
pub(super) struct CloseCounters([AtomicU64; CLOSE_REASON_COUNT]);

impl CloseCounters {
    pub(super) fn record(&self, reason: CloseReason) {
        super::increment(&self.0[reason as usize]);
    }

    pub(super) fn snapshot(&self) -> CloseSnapshot {
        let value = |reason: CloseReason| self.0[reason as usize].load(Ordering::Relaxed);
        CloseSnapshot {
            peer_normal: value(CloseReason::PeerNormal),
            peer_protocol: value(CloseReason::PeerProtocol),
            peer_other: value(CloseReason::PeerOther),
            abrupt: value(CloseReason::Abrupt),
            read_io: value(CloseReason::ReadIo),
            write_io: value(CloseReason::WriteIo),
            protocol: value(CloseReason::Protocol),
            capacity: value(CloseReason::Capacity),
            invalid_sip: value(CloseReason::InvalidSip),
            event_queue: value(CloseReason::EventQueue),
            output_closed: value(CloseReason::OutputClosed),
            rate_limit: value(CloseReason::RateLimit),
            shutdown: value(CloseReason::Shutdown),
            other: value(CloseReason::Other),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn close_classification_uses_only_codes_variants_and_io_direction() {
        assert_eq!(CloseReason::peer(None), CloseReason::PeerNormal);
        for (code, expected) in [
            (CloseCode::Normal, CloseReason::PeerNormal),
            (CloseCode::Protocol, CloseReason::PeerProtocol),
            (CloseCode::Policy, CloseReason::PeerOther),
        ] {
            assert_eq!(
                CloseReason::peer(Some(&CloseFrame {
                    code,
                    description: Some("synthetic reason".into()),
                })),
                expected
            );
        }
        for (error, read) in [
            (
                Either::Right(io::ErrorKind::UnexpectedEof.into()),
                CloseReason::Abrupt,
            ),
            (
                Either::Right(io::ErrorKind::ConnectionReset.into()),
                CloseReason::Abrupt,
            ),
            (
                Either::Right(io::Error::other("synthetic")),
                CloseReason::ReadIo,
            ),
            (
                Either::Left(ProtocolError::UnmaskedFrame),
                CloseReason::Protocol,
            ),
            (
                Either::Left(ProtocolError::InvalidUtf8),
                CloseReason::Protocol,
            ),
            (Either::Left(ProtocolError::Overflow), CloseReason::Capacity),
        ] {
            assert_eq!(CloseReason::read_error(&error), read);
        }
    }

    #[test]
    fn close_counters_saturate_each_category_and_are_independent() {
        let counters = CloseCounters::default();
        let untouched = CloseCounters::default();
        for reason in [
            CloseReason::PeerNormal,
            CloseReason::PeerProtocol,
            CloseReason::PeerOther,
            CloseReason::Abrupt,
            CloseReason::ReadIo,
            CloseReason::WriteIo,
            CloseReason::Protocol,
            CloseReason::Capacity,
            CloseReason::InvalidSip,
            CloseReason::EventQueue,
            CloseReason::OutputClosed,
            CloseReason::RateLimit,
            CloseReason::Shutdown,
            CloseReason::Other,
        ] {
            counters.0[reason as usize].store(u64::MAX - 1, Ordering::Relaxed);
            counters.record(reason);
            counters.record(reason);
            assert_eq!(
                counters.0[reason as usize].load(Ordering::Relaxed),
                u64::MAX
            );
        }
        assert_eq!(
            counters.snapshot(),
            CloseSnapshot {
                peer_normal: u64::MAX,
                peer_protocol: u64::MAX,
                peer_other: u64::MAX,
                abrupt: u64::MAX,
                read_io: u64::MAX,
                write_io: u64::MAX,
                protocol: u64::MAX,
                capacity: u64::MAX,
                invalid_sip: u64::MAX,
                event_queue: u64::MAX,
                output_closed: u64::MAX,
                rate_limit: u64::MAX,
                shutdown: u64::MAX,
                other: u64::MAX,
            }
        );
        assert_eq!(untouched.snapshot(), CloseSnapshot::default());
    }
}
