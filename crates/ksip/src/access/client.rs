//! Bounded native UDP REGISTER client transactions with caller-owned I/O.
use ksip_sip::{Message, StartLine};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, net::SocketAddr};

const T1: u64 = 500;
const T2: u64 = 4_000;
const TIMER_F: u64 = 64 * T1;
const TIMER_K: u64 = 5_000;
const MAX_BYTES: usize = 16_384;
const MAX_PROVISIONALS: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Id(u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Invalid,
    Capacity,
    Collision,
    Unmatched,
    ClockRegression,
    Expired,
    Overflow,
}

/// Only a fresh insertion authorizes the caller's initial network send.
pub struct Started {
    pub id: Id,
    pub forwarded: Message,
    pub fresh: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Response {
    Provisional(Id),
    Final(Id),
    Duplicate(Id),
}

/// A send action is an attempt, not proof of network delivery.
pub enum Action {
    Retransmit {
        id: Id,
        target: SocketAddr,
        bytes: Vec<u8>,
    },
    Timeout {
        id: Id,
    },
    Reaped {
        id: Id,
    },
}

enum State {
    Prepared,
    Trying,
    Proceeding,
    Completed { reap_at: u64 },
    Stopped { reap_at: u64 },
}
struct Entry {
    target: SocketAddr,
    forwarded: Message,
    bytes: Vec<u8>,
    deadline: u64,
    next_retransmit: u64,
    interval: u64,
    state: State,
    provisionals: Vec<[u8; 32]>,
}

/// A single native owner serializes operations. Times are monotonic milliseconds.
pub struct ClientTransactions {
    entries: BTreeMap<Id, Entry>,
    capacity: usize,
    next_id: u64,
    last_now: u64,
}
impl ClientTransactions {
    pub fn new(capacity: usize) -> Result<Self, Error> {
        if capacity == 0 || capacity > 4096 {
            return Err(Error::Invalid);
        }
        Ok(Self {
            entries: BTreeMap::new(),
            capacity,
            next_id: 1,
            last_now: 0,
        })
    }

    /// Branch and sent-by are native-owned values. Generate a unique branch for
    /// each new transaction and never reuse one after retention expires. The
    /// caller authorizes the destination before this method. This does no I/O.
    pub fn start(
        &mut self,
        now: u64,
        target: SocketAddr,
        original: &Message,
        via_sent_by: &str,
        branch: &str,
    ) -> Result<Started, Error> {
        let forwarded = original
            .forward_request(via_sent_by, branch, None, None)
            .map_err(|_| Error::Invalid)?;
        self.start_forwarded(now, target, forwarded, via_sent_by)
    }

    /// Reserve an already transformed authenticated retry without adding a Via
    /// or decrementing Max-Forwards a second time. The caller owns the branch.
    pub fn start_forwarded(
        &mut self,
        now: u64,
        target: SocketAddr,
        forwarded: Message,
        expected_sent_by: &str,
    ) -> Result<Started, Error> {
        if now < self.last_now {
            return Err(Error::ClockRegression);
        }
        if target.port() == 0
            || target.ip().is_unspecified()
            || !matches!(forwarded.start_line(), StartLine::Request { method, .. } if method == "REGISTER")
        {
            return Err(Error::Invalid);
        }
        let bytes = forwarded.serialize();
        if bytes.len() > MAX_BYTES {
            return Err(Error::Invalid);
        }
        let tx = forwarded.transaction_fields().map_err(|_| Error::Invalid)?;
        let vias = forwarded.via_chain().map_err(|_| Error::Invalid)?;
        if vias.len() < 2
            || !tx.via.transport.eq_ignore_ascii_case("UDP")
            || !tx.via.sent_by.eq_ignore_ascii_case(expected_sent_by)
        {
            return Err(Error::Invalid);
        }
        for (id, entry) in &self.entries {
            let other = entry
                .forwarded
                .transaction_fields()
                .map_err(|_| Error::Invalid)?;
            if other.via.same_transaction_hop(&tx.via) {
                if entry.target == target && entry.forwarded == forwarded {
                    self.last_now = now;
                    return Ok(Started {
                        id: *id,
                        forwarded,
                        fresh: false,
                    });
                }
                return Err(Error::Collision);
            }
        }
        if self.entries.len() >= self.capacity {
            return Err(Error::Capacity);
        }
        let deadline = now.checked_add(TIMER_F).ok_or(Error::Overflow)?;
        let next_retransmit = now.checked_add(T1).ok_or(Error::Overflow)?;
        let next_id = self.next_id.checked_add(1).ok_or(Error::Overflow)?;
        let id = Id(self.next_id);
        self.next_id = next_id;
        self.entries.insert(
            id,
            Entry {
                target,
                forwarded: forwarded.clone(),
                bytes,
                deadline,
                next_retransmit,
                interval: T1,
                state: State::Prepared,
                provisionals: Vec::new(),
            },
        );
        self.last_now = now;
        Ok(Started {
            id,
            forwarded,
            fresh: true,
        })
    }

    /// Publish once, after the caller has staged all associated registration
    /// state. Publication precedes the returned send attempt; never replay it.
    pub fn publish(&mut self, now: u64, id: Id) -> Result<(SocketAddr, Vec<u8>), Error> {
        if now < self.last_now {
            return Err(Error::ClockRegression);
        }
        let entry = self.entries.get_mut(&id).ok_or(Error::Unmatched)?;
        if !matches!(entry.state, State::Prepared) {
            return Err(Error::Collision);
        }
        if now >= entry.deadline {
            return Err(Error::Expired);
        }
        entry.deadline = now.checked_add(TIMER_F).ok_or(Error::Overflow)?;
        entry.next_retransmit = now.checked_add(T1).ok_or(Error::Overflow)?;
        entry.state = State::Trying;
        self.last_now = now;
        Ok((entry.target, entry.bytes.clone()))
    }
    /// Cancel an unpublished reservation; never use this for an uncertain send.
    pub fn abandon(&mut self, id: Id) -> Result<(), Error> {
        let entry = self.entries.get(&id).ok_or(Error::Unmatched)?;
        if !matches!(entry.state, State::Prepared) {
            return Err(Error::Collision);
        }
        self.entries.remove(&id);
        Ok(())
    }
    /// Stop future sends after transport failure or flow loss. Keep a tombstone
    /// until the original Timer F/K deadline so duplicate starts cannot resend.
    pub fn stop(&mut self, id: Id) -> Result<(), Error> {
        let entry = self.entries.get_mut(&id).ok_or(Error::Unmatched)?;
        let reap_at = match entry.state {
            State::Completed { reap_at } | State::Stopped { reap_at } => reap_at,
            _ => entry.deadline,
        };
        entry.state = State::Stopped { reap_at };
        Ok(())
    }

    /// Match the entire native Via chain, response CSeq, Call-ID, From tag and
    /// configured source. A final response is reported once, then suppressed.
    pub fn response(
        &mut self,
        now: u64,
        peer: SocketAddr,
        response: &Message,
    ) -> Result<Response, Error> {
        if now < self.last_now {
            return Err(Error::ClockRegression);
        }
        let StartLine::Response { status, .. } = response.start_line() else {
            return Err(Error::Invalid);
        };
        if !(100..=699).contains(status) || response.serialize().len() > MAX_BYTES {
            return Err(Error::Invalid);
        }
        let rx = response.transaction_fields().map_err(|_| Error::Invalid)?;
        let rx_vias = response.via_chain().map_err(|_| Error::Invalid)?;
        let found = self.entries.iter_mut().find(|(_, entry)| {
            let Ok(tx) = entry.forwarded.transaction_fields() else {
                return false;
            };
            let Ok(vias) = entry.forwarded.via_chain() else {
                return false;
            };
            entry.target == peer
                && tx.via.same_transaction_hop(&rx.via)
                && tx.cseq_number == rx.cseq_number
                && rx.cseq_method == "REGISTER"
                && tx.call_id == rx.call_id
                && tx.from_tag == rx.from_tag
                && vias.len() == rx_vias.len()
                && vias
                    .iter()
                    .zip(&rx_vias)
                    .all(|(a, b)| a.same_transaction_hop(b))
        });
        let (id, entry) = found.ok_or(Error::Unmatched)?;
        self.last_now = now;
        if matches!(entry.state, State::Prepared) {
            return Err(Error::Unmatched);
        }
        if let State::Completed { reap_at } | State::Stopped { reap_at } = entry.state {
            return if now < reap_at {
                Ok(Response::Duplicate(*id))
            } else {
                Err(Error::Expired)
            };
        }
        if now >= entry.deadline {
            return Err(Error::Expired);
        }
        if *status < 200 {
            let digest: [u8; 32] = Sha256::digest(response.serialize()).into();
            if entry.provisionals.contains(&digest) {
                return Ok(Response::Duplicate(*id));
            }
            if entry.provisionals.len() >= MAX_PROVISIONALS {
                return Err(Error::Capacity);
            }
            entry.provisionals.push(digest);
            entry.state = State::Proceeding;
            entry.interval = T2;
            Ok(Response::Provisional(*id))
        } else {
            let reap_at = now.checked_add(TIMER_K).ok_or(Error::Overflow)?;
            entry.state = State::Completed { reap_at };
            Ok(Response::Final(*id))
        }
    }

    /// Emit at most one timer action per transaction per call. Delayed polling
    /// never bursts missed retransmissions; Timer F wins over Timer E.
    pub fn advance(&mut self, now: u64) -> Result<Vec<Action>, Error> {
        if now < self.last_now {
            return Err(Error::ClockRegression);
        }
        let mut actions = Vec::new();
        actions
            .try_reserve(self.entries.len())
            .map_err(|_| Error::Capacity)?;
        let mut remove = Vec::new();
        remove
            .try_reserve(self.entries.len())
            .map_err(|_| Error::Capacity)?;
        for (id, entry) in &mut self.entries {
            match entry.state {
                State::Completed { reap_at } | State::Stopped { reap_at } if now >= reap_at => {
                    remove.push(*id);
                    actions.push(Action::Reaped { id: *id });
                }
                State::Completed { .. } | State::Stopped { .. } => (),
                _ if now >= entry.deadline => {
                    remove.push(*id);
                    actions.push(Action::Timeout { id: *id });
                }
                State::Prepared => (),
                _ if now >= entry.next_retransmit => {
                    entry.interval = match entry.state {
                        State::Trying => entry.interval.saturating_mul(2).min(T2),
                        State::Proceeding => T2,
                        State::Prepared | State::Completed { .. } | State::Stopped { .. } => {
                            unreachable!()
                        }
                    };
                    entry.next_retransmit = now.saturating_add(entry.interval);
                    actions.push(Action::Retransmit {
                        id: *id,
                        target: entry.target,
                        bytes: entry.bytes.clone(),
                    });
                }
                _ => (),
            }
        }
        for id in remove {
            self.entries.remove(&id);
        }
        self.last_now = now;
        Ok(actions)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ksip_sip::ParseLimits;

    fn request() -> Message {
        Message::parse_datagram(b"REGISTER sip:lab.invalid SIP/2.0\r\nVia: SIP/2.0/WS client.invalid;branch=z9hG4bK-client\r\nFrom: <sip:alice@lab.invalid>;tag=a\r\nTo: <sip:alice@lab.invalid>\r\nCall-ID: synthetic\r\nCSeq: 1 REGISTER\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n", &ParseLimits::default()).unwrap()
    }
    fn response(message: &Message, status: u16) -> Message {
        Message::parse_datagram(
            &message.local_response(status, "Test").unwrap(),
            &ParseLimits::default(),
        )
        .unwrap()
    }
    fn peer() -> SocketAddr {
        "127.0.0.1:5060".parse().unwrap()
    }
    fn start(owner: &mut ClientTransactions) -> Started {
        owner
            .start(0, peer(), &request(), "127.0.0.1:5062", "z9hG4bK-native")
            .unwrap()
    }
    #[test]
    fn reservation_publish_and_idempotent_start() {
        let mut owner = ClientTransactions::new(1).unwrap();
        let first = start(&mut owner);
        assert!(first.fresh);
        assert!(owner.advance(500).unwrap().is_empty());
        let duplicate = owner
            .start(500, peer(), &request(), "127.0.0.1:5062", "z9hG4bK-native")
            .unwrap();
        assert!(!duplicate.fresh);
        assert_eq!(duplicate.id, first.id);
        let (target, bytes) = owner.publish(500, first.id).unwrap();
        assert_eq!(target, peer());
        assert_eq!(bytes, first.forwarded.serialize());
        assert!(matches!(
            owner.publish(500, first.id),
            Err(Error::Collision)
        ));
        assert!(matches!(owner.abandon(first.id), Err(Error::Collision)));
        assert!(matches!(
            owner.start(500, peer(), &request(), "127.0.0.1:5062", "z9hG4bK-other"),
            Err(Error::Capacity)
        ));
        assert!(matches!(
            owner.start(499, peer(), &request(), "127.0.0.1:5062", "z9hG4bK-native"),
            Err(Error::ClockRegression)
        ));
    }
    #[test]
    fn timer_e_doubles_caps_and_timer_f_wins() {
        let mut owner = ClientTransactions::new(2).unwrap();
        let tx = start(&mut owner);
        owner.publish(0, tx.id).unwrap();
        assert!(owner.advance(499).unwrap().is_empty());
        for time in [500, 1500, 3500, 7500, 11500] {
            let mut events = owner.advance(time).unwrap();
            assert_eq!(events.len(), 1);
            assert!(
                matches!(events.remove(0), Action::Retransmit { id, target, bytes } if id == tx.id && target == peer() && bytes == tx.forwarded.serialize())
            );
        }
        assert!(
            matches!(owner.advance(32000).unwrap().as_slice(), [Action::Timeout { id }] if *id == tx.id)
        );
        assert!(owner.advance(32001).unwrap().is_empty());
    }
    #[test]
    fn provisional_final_spoof_and_timer_k() {
        let mut owner = ClientTransactions::new(1).unwrap();
        let tx = start(&mut owner);
        let ringing = response(&tx.forwarded, 180);
        let final_response = response(&tx.forwarded, 200);
        assert!(matches!(
            owner.response(0, peer(), &ringing),
            Err(Error::Unmatched)
        ));
        owner.publish(0, tx.id).unwrap();
        assert!(matches!(
            owner.response(1, "127.0.0.1:5061".parse().unwrap(), &ringing),
            Err(Error::Unmatched)
        ));
        let forged = response(
            &request()
                .forward_request("127.0.0.1:5062", "z9hG4bK-forged", None, None)
                .unwrap(),
            200,
        );
        assert!(matches!(
            owner.response(1, peer(), &forged),
            Err(Error::Unmatched)
        ));
        assert_eq!(
            owner.response(1, peer(), &ringing).unwrap(),
            Response::Provisional(tx.id)
        );
        assert_eq!(
            owner.response(2, peer(), &ringing).unwrap(),
            Response::Duplicate(tx.id)
        );
        assert!(matches!(
            owner.advance(500).unwrap().as_slice(),
            [Action::Retransmit { .. }]
        ));
        assert!(owner.advance(4499).unwrap().is_empty());
        assert!(matches!(
            owner.advance(4500).unwrap().as_slice(),
            [Action::Retransmit { .. }]
        ));
        assert_eq!(
            owner.response(4501, peer(), &final_response).unwrap(),
            Response::Final(tx.id)
        );
        assert_eq!(
            owner.response(4502, peer(), &final_response).unwrap(),
            Response::Duplicate(tx.id)
        );
        assert!(owner.advance(9500).unwrap().is_empty());
        assert!(
            matches!(owner.advance(9501).unwrap().as_slice(), [Action::Reaped { id }] if *id == tx.id)
        );
    }
    #[test]
    fn stop_retains_tombstone_and_unpublished_can_be_abandoned() {
        let mut owner = ClientTransactions::new(2).unwrap();
        let tx = start(&mut owner);
        owner.publish(0, tx.id).unwrap();
        owner.stop(tx.id).unwrap();
        assert!(
            !owner
                .start(1, peer(), &request(), "127.0.0.1:5062", "z9hG4bK-native")
                .unwrap()
                .fresh
        );
        assert!(owner.advance(1000).unwrap().is_empty());
        assert_eq!(
            owner
                .response(1001, peer(), &response(&tx.forwarded, 200))
                .unwrap(),
            Response::Duplicate(tx.id)
        );
        assert!(
            matches!(owner.advance(32000).unwrap().as_slice(), [Action::Reaped { id }] if *id == tx.id)
        );
        let next = owner
            .start(32001, peer(), &request(), "127.0.0.1:5062", "z9hG4bK-next")
            .unwrap();
        owner.abandon(next.id).unwrap();
        assert!(matches!(
            owner.publish(32001, next.id),
            Err(Error::Unmatched)
        ));
    }
    #[test]
    fn retry_reservation_does_not_add_via_or_decrement_twice() {
        let mut owner = ClientTransactions::new(2).unwrap();
        let forwarded = request()
            .forward_request("127.0.0.1:5062", "z9hG4bK-retry", None, None)
            .unwrap();
        assert!(matches!(
            owner.start_forwarded(0, peer(), forwarded.clone(), "127.0.0.1:9999"),
            Err(Error::Invalid)
        ));
        let reserved = owner
            .start_forwarded(0, peer(), forwarded.clone(), "127.0.0.1:5062")
            .unwrap();
        assert_eq!(reserved.forwarded, forwarded);
        assert_eq!(reserved.forwarded.max_forwards().unwrap(), Some(69));
        assert_eq!(reserved.forwarded.via_chain().unwrap().len(), 2);
        assert!(
            !owner
                .start_forwarded(0, peer(), forwarded, "127.0.0.1:5062")
                .unwrap()
                .fresh
        );
    }
}
