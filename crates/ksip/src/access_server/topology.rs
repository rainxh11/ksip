//! Reservation and native-owner binding for opt-in Via privacy.
use ksip::access::{
    call_wire::via::Mapper,
    calls::{self, Direction},
};
use ksip_sip::{Message, StartLine};
use ksip_transaction::{TransactionId, flow::Endpoint};
use std::num::NonZeroU64;

struct Reservation {
    source: Endpoint,
    branch: String,
    call_id: String,
    method: String,
    cseq: u32,
    original: [u8; 32],
    token: u64,
    native: Option<(NonZeroU64, Direction, TransactionId)>,
}
pub struct State {
    mapper: Mapper,
    entries: Vec<Reservation>,
    next: u64,
}
impl State {
    pub fn new() -> Result<Self, &'static str> {
        Ok(Self {
            mapper: Mapper::new(4096).map_err(|_| "topology unavailable")?,
            entries: Vec::new(),
            next: 1,
        })
    }
    pub fn stage(&mut self, source: Endpoint, m: &Message) -> Result<Option<u64>, &'static str> {
        let StartLine::Request { method, .. } = m.start_line() else {
            return Ok(None);
        };
        if method == "ACK" || method == "CANCEL" {
            return Ok(None);
        }
        let f = m
            .transaction_fields()
            .map_err(|_| "invalid topology request")?;
        let digest = ring::digest::digest(&ring::digest::SHA256, &m.serialize());
        let original: [u8; 32] = digest
            .as_ref()
            .try_into()
            .map_err(|_| "invalid topology digest")?;
        if let Some(e) = self.entries.iter().find(|e| {
            e.source == source
                && e.branch == f.via.branch
                && e.call_id == f.call_id
                && e.method == f.cseq_method
                && e.cseq == f.cseq_number
        }) {
            return if e.original == original {
                Ok(Some(e.token))
            } else {
                Err("changed topology retransmission")
            };
        }
        let token = self.next;
        self.next = self.next.checked_add(1).ok_or("topology token exhausted")?;
        self.mapper
            .reserve(token, if method == "INVITE" { 3 } else { 1 })
            .map_err(|_| "topology capacity")?;
        if self.entries.try_reserve(1).is_err() {
            self.mapper.retire(token);
            return Err("topology capacity");
        }
        self.entries.push(Reservation {
            source,
            branch: f.via.branch.into(),
            call_id: f.call_id.into(),
            method: f.cseq_method.into(),
            cseq: f.cseq_number,
            original,
            token,
            native: None,
        });
        Ok(Some(token))
    }
    pub fn bind(
        &mut self,
        token: Option<u64>,
        actions: &[calls::Event],
    ) -> Result<(), &'static str> {
        let Some(token) = token else {
            return Ok(());
        };
        let mut found = None;
        for action in actions {
            let key = match action {
                calls::Event::Authorize {
                    flow,
                    direction,
                    transaction,
                    ..
                } => Some((*flow, *direction, *transaction)),
                calls::Event::SendWs {
                    flow,
                    direction,
                    transaction: Some(tx),
                    ..
                }
                | calls::Event::SendPbx {
                    flow,
                    direction,
                    transaction: Some(tx),
                    ..
                } => Some((*flow, *direction, *tx)),
                _ => None,
            };
            if let Some(key) = key {
                if found.is_some_and(|old| old != key) {
                    return Err("ambiguous topology owner");
                }
                found = Some(key);
            }
        }
        let Some(i) = self.entries.iter().position(|entry| entry.token == token) else {
            return Err("missing topology reservation");
        };
        if let Some(key) = found {
            if self.entries[i].native.is_some_and(|old| old != key)
                || self
                    .entries
                    .iter()
                    .any(|e| e.token != token && e.native == Some(key))
            {
                return Err("conflicting topology owner");
            }
            self.entries[i].native = Some(key);
        } else if self.entries[i].native.is_none() {
            self.mapper.retire(token);
            self.entries.remove(i);
        }
        Ok(())
    }
    pub fn outbound(
        &mut self,
        flow: NonZeroU64,
        direction: Direction,
        transaction: Option<TransactionId>,
        peer: Endpoint,
        sent_by: &str,
        m: &Message,
    ) -> Result<Message, &'static str> {
        let StartLine::Request { method, .. } = m.start_line() else {
            return Ok(m.clone());
        };
        let chain = m.via_chain().map_err(|_| "invalid topology via")?;
        if !chain[0].sent_by.eq_ignore_ascii_case(sent_by) {
            return Err("invalid topology top via");
        }
        if chain.len() == 1 {
            return Ok(m.clone());
        }
        if method == "ACK" {
            return self
                .mapper
                .hide_ack(sent_by, m)
                .map_err(|_| "invalid topology ACK");
        }
        let tx = transaction.ok_or("missing topology transaction")?;
        let entry = self
            .entries
            .iter()
            .find(|e| e.native == Some((flow, direction, tx)))
            .ok_or("missing topology owner")?;
        self.mapper
            .hide(entry.token, peer, sent_by, m)
            .map_err(|_| "topology mapping failed")
    }
    pub fn inbound(&self, source: Endpoint, m: &Message) -> Result<Message, &'static str> {
        if !matches!(m.start_line(), StartLine::Response { .. }) {
            return Ok(m.clone());
        }
        self.mapper
            .restore(source, m)
            .map(|(_, m)| m)
            .map_err(|_| "unmatched topology response")
    }
    pub fn reap(
        &mut self,
        owner: &calls::Owner,
        proofs: impl Fn(NonZeroU64) -> Option<calls::Flow>,
    ) {
        self.entries.retain(|e| {
            let keep = e.native.is_some_and(|(id, dir, tx)| {
                proofs(id).is_some_and(|f| owner.transaction_live(&f, dir, tx))
            });
            if !keep {
                self.mapper.retire(e.token);
            }
            keep
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ksip_sip::ParseLimits;
    fn parse(text: &str) -> Message {
        Message::parse_datagram(text.as_bytes(), &ParseLimits::default()).unwrap()
    }
    fn request() -> Message {
        parse(
            "INVITE sip:bob@lab.invalid SIP/2.0\r\nVia: SIP/2.0/UDP private.invalid;branch=z9hG4bK-in\r\nFrom: <sip:a@lab.invalid>;tag=a\r\nTo: <sip:b@lab.invalid>\r\nCall-ID: call\r\nCSeq: 1 INVITE\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n",
        )
    }
    #[test]
    fn preflight_binds_once_and_rejects_conflicting_replays() {
        let source = Endpoint::Udp("127.0.0.1:5000".parse().unwrap());
        let mut state = State::new().unwrap();
        let req = request();
        let token = state.stage(source, &req).unwrap();
        assert_eq!(state.stage(source, &req).unwrap(), token);
        assert_eq!(state.mapper.available(), 4093);
        let changed = parse(
            &String::from_utf8(req.serialize())
                .unwrap()
                .replace("Max-Forwards: 70", "Max-Forwards: 69"),
        );
        assert!(state.stage(source, &changed).is_err());
        let flow = NonZeroU64::new(1).unwrap();
        let action = calls::Event::Authorize {
            flow,
            direction: Direction::PbxToWs,
            transaction: TransactionId(7),
            revision: 1,
            deadline_ms: 100,
            message: req.clone(),
        };
        state.bind(token, &[action]).unwrap();
        let next = parse(
            &String::from_utf8(req.serialize())
                .unwrap()
                .replace("z9hG4bK-in", "z9hG4bK-other"),
        );
        let second = state.stage(source, &next).unwrap();
        let conflict = calls::Event::Authorize {
            flow,
            direction: Direction::PbxToWs,
            transaction: TransactionId(7),
            revision: 1,
            deadline_ms: 100,
            message: next,
        };
        assert!(state.bind(second, &[conflict]).is_err());
    }
    #[test]
    fn rejected_admission_releases_reserved_capacity() {
        let source = Endpoint::Udp("127.0.0.1:5000".parse().unwrap());
        let mut state = State::new().unwrap();
        let token = state.stage(source, &request()).unwrap();
        state.bind(token, &[]).unwrap();
        assert!(state.entries.is_empty());
        assert_eq!(state.mapper.available(), 4096);
    }
}
