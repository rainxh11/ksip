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
pub struct Egress<'a> {
    pub flow: NonZeroU64,
    pub direction: Direction,
    pub transaction: Option<TransactionId>,
    pub peer: Endpoint,
    pub sent_by: &'a str,
    pub core: &'a str,
    pub face: &'a str,
    pub now: u64,
}
pub struct State {
    mapper: Mapper,
    entries: Vec<Reservation>,
    next: u64,
    routes: super::routes::Routes,
}
impl State {
    pub fn new() -> Result<Self, &'static str> {
        Ok(Self {
            mapper: Mapper::new(4096).map_err(|_| "topology unavailable")?,
            entries: Vec::new(),
            next: 1,
            routes: super::routes::Routes::new(),
        })
    }
    pub fn stage(
        &mut self,
        source: Endpoint,
        m: &Message,
        now: u64,
    ) -> Result<Option<u64>, &'static str> {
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
        if let Err(error) = self.routes.stage(token, source, m, now) {
            self.mapper.retire(token);
            return Err(error);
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
            self.routes.retire(token);
            self.entries.remove(i);
        }
        Ok(())
    }
    pub fn outbound(&mut self, egress: Egress<'_>, m: &Message) -> Result<Message, &'static str> {
        let Egress {
            flow,
            direction,
            transaction,
            peer,
            sent_by,
            core,
            face,
            now,
        } = egress;
        let native = transaction.map(|tx| (flow, direction, tx));
        let token = native.and_then(|key| {
            self.entries
                .iter()
                .find(|e| e.native == Some(key))
                .map(|e| e.token)
        });
        let routed = if let (Some(token), Some(native)) = (token, native) {
            self.routes.outbound(
                super::routes::Egress {
                    reservation: token,
                    native,
                    peer,
                    core,
                    face,
                    now,
                },
                m,
            )?
        } else {
            m.clone()
        };
        let m = &routed;
        let StartLine::Request { method, .. } = m.start_line() else {
            return Ok(routed);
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
    pub fn inbound(
        &self,
        source: Endpoint,
        m: &Message,
        now: u64,
    ) -> Result<Message, &'static str> {
        if !matches!(m.start_line(), StartLine::Response { .. }) {
            return self.routes.request(source, m, now);
        }
        let (token, restored) = self
            .mapper
            .restore(source, m)
            .map_err(|_| "unmatched topology response")?;
        self.routes.response(token, source, &restored, now)
    }
    pub fn disconnect(&mut self, flow: NonZeroU64) {
        self.routes.disconnect(flow);
    }
    pub fn check_initial(&self, message: &Message) -> Result<(), &'static str> {
        if matches!(message.start_line(), StartLine::Request { method, .. } if method == "INVITE")
            && message
                .transaction_fields()
                .is_ok_and(|fields| fields.to_tag.is_none())
            && (message.header_values("route").next().is_some()
                || message.header_values("record-route").next().is_some())
        {
            return Err("unsupported initial route set");
        }
        Ok(())
    }
    pub fn reap(
        &mut self,
        owner: &calls::Owner,
        proofs: impl Fn(NonZeroU64) -> Option<calls::Flow>,
        live: impl Fn((NonZeroU64, Direction, TransactionId)) -> bool,
        now: u64,
    ) {
        self.entries.retain(|e| {
            let keep = e.native.is_some_and(|(id, dir, tx)| {
                proofs(id).is_some_and(|f| owner.transaction_live(&f, dir, tx))
            });
            if !keep {
                self.mapper.retire(e.token);
                self.routes.retire(e.token);
            }
            keep
        });
        self.routes.reap(
            now,
            |reservation| {
                self.entries
                    .binary_search_by_key(&reservation, |entry| entry.token)
                    .is_ok()
            },
            live,
        );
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
        let token = state.stage(source, &req, 1).unwrap();
        assert_eq!(state.stage(source, &req, 1).unwrap(), token);
        assert_eq!(state.mapper.available(), 4093);
        let changed = parse(
            &String::from_utf8(req.serialize())
                .unwrap()
                .replace("Max-Forwards: 70", "Max-Forwards: 69"),
        );
        assert!(state.stage(source, &changed, 1).is_err());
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
        let second = state.stage(source, &next, 1).unwrap();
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
        let token = state.stage(source, &request(), 1).unwrap();
        state.bind(token, &[]).unwrap();
        assert!(state.entries.is_empty());
        assert_eq!(state.mapper.available(), 4096);
    }
}
