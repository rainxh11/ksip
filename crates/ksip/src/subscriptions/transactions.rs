//! Bounded UDP non-INVITE transaction state for subscription proxying.
use ksip_sip::{Message, StartLine};
use ring::rand::{SecureRandom, SystemRandom};
use std::net::SocketAddr;

const MAX_TRANSACTIONS: usize = 512;
const MAX_PACKET: usize = 16_384;
const T1: u64 = 500;
const T2: u64 = 4_000;
const LIFETIME: u64 = 32_000;

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Replay {
    Fresh,
    Pending,
    Cached(Vec<u8>),
    Conflict,
}

struct Entry {
    key: u64,
    source: SocketAddr,
    dest: SocketAddr,
    request: Message,
    incoming_branch: String,
    outgoing_branch: String,
    original: Vec<u8>,
    forwarded: Vec<u8>,
    deadline: u64,
    next: u64,
    interval: u64,
    // A timed-out entry remains a tombstone for another transaction lifetime.
    timed_out: bool,
    final_response: Option<Vec<u8>>,
}

pub(super) struct Table {
    entries: Vec<Entry>,
}

fn same_transaction(a: &Message, b: &Message) -> bool {
    match (a.transaction_fields(), b.transaction_fields()) {
        (Ok(a), Ok(b)) => a.via.same_transaction_hop(&b.via) && a.cseq_method == b.cseq_method,
        _ => false,
    }
}

fn response_matches(entry: &Entry, response: &Message) -> bool {
    let (Ok(req), Ok(sent), Ok(reply)) = (
        entry.request.transaction_fields(),
        Message::parse_datagram(&entry.forwarded, &ksip_sip::ParseLimits::default()),
        response.transaction_fields(),
    ) else {
        return false;
    };
    let Ok(sent_chain) = sent.via_chain() else {
        return false;
    };
    let Ok(reply_chain) = response.via_chain() else {
        return false;
    };
    let hops = |message: &Message| -> Vec<String> {
        message
            .header_values("via")
            .flat_map(|v| v.split(','))
            .map(|v| v.trim().to_owned())
            .collect()
    };
    let sent_hops = hops(&sent);
    let reply_hops = hops(response);
    matches!(response.start_line(), StartLine::Response { .. })
        && sent_chain.len() == reply_chain.len()
        && sent_chain
            .iter()
            .zip(&reply_chain)
            .all(|(a, b)| a.same_transaction_hop(b))
        && sent_hops.get(1..) == reply_hops.get(1..)
        && reply.cseq_method == req.cseq_method
        && reply.cseq_number == req.cseq_number
        && reply.call_id == req.call_id
        && reply.from_tag == req.from_tag
        && req.to_tag.is_none_or(|tag| reply.to_tag == Some(tag))
}

impl Table {
    pub(super) fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    pub(super) fn replay(&self, request: &Message, source: SocketAddr) -> Replay {
        let Ok(fields) = request.transaction_fields() else {
            return Replay::Conflict;
        };
        if request.via_chain().is_err() {
            return Replay::Conflict;
        }
        let original = request.serialize();
        if original.len() > MAX_PACKET {
            return Replay::Conflict;
        }
        let branch = fields.via.branch;
        for entry in &self.entries {
            if entry.incoming_branch == branch && same_transaction(&entry.request, request) {
                if entry.source != source || entry.original != original {
                    return Replay::Conflict;
                }
                return match &entry.final_response {
                    Some(bytes) => Replay::Cached(bytes.clone()),
                    None => Replay::Pending,
                };
            }
        }
        Replay::Fresh
    }

    pub(super) fn begin(
        &mut self,
        now: u64,
        request: &Message,
        source: SocketAddr,
        dest: SocketAddr,
        advertised: SocketAddr,
        key: u64,
    ) -> Option<Vec<u8>> {
        if self.entries.len() >= MAX_TRANSACTIONS
            || self.entries.iter().any(|e| e.key == key)
            || self.replay(request, source) != Replay::Fresh
        {
            return None;
        }
        let fields = request.transaction_fields().ok()?;
        if !matches!(fields.cseq_method, "SUBSCRIBE" | "NOTIFY") || fields.from_tag.is_none() {
            return None;
        }
        let route = format!("sip:{advertised};lr");
        let record_route = fields.cseq_method == "SUBSCRIBE" && fields.to_tag.is_none();
        let input = if record_route {
            if request.header_values("route").next().is_some() {
                return None;
            }
            request.clone()
        } else {
            let stripped = request.consume_loose_route(&route).ok()?;
            if stripped.header_values("route").next().is_some() {
                return None;
            }
            stripped
        };
        let mut random = [0u8; 16];
        SystemRandom::new().fill(&mut random).ok()?;
        let branch = format!(
            "z9hG4bK-{}",
            random
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        );
        let forwarded = input
            .forward_request(
                &advertised.to_string(),
                &branch,
                None,
                record_route.then_some(route.as_str()),
            )
            .ok()?
            .serialize();
        if forwarded.len() > MAX_PACKET {
            return None;
        }
        self.entries.push(Entry {
            key,
            source,
            dest,
            incoming_branch: fields.via.branch.to_owned(),
            outgoing_branch: branch,
            request: request.clone(),
            original: request.serialize(),
            forwarded: forwarded.clone(),
            deadline: now.saturating_add(LIFETIME),
            next: now.saturating_add(T1),
            interval: T1,
            timed_out: false,
            final_response: None,
        });
        Some(forwarded)
    }

    pub(super) fn match_reply(&self, response: &Message, source: SocketAddr) -> Option<u64> {
        if response.serialize().len() > MAX_PACKET {
            return None;
        }
        let branch = response.transaction_fields().ok()?.via.branch;
        self.entries
            .iter()
            .find(|e| {
                e.dest == source
                    && e.outgoing_branch == branch
                    && !e.timed_out
                    && e.final_response.is_none()
                    && response_matches(e, response)
            })
            .map(|e| e.key)
    }

    // Replace only the outgoing client transaction; retain the original
    // server transaction and deadline so late packets cannot take ownership.
    pub(super) fn retry(
        &mut self,
        key: u64,
        dest: SocketAddr,
        advertised: SocketAddr,
        now: u64,
    ) -> Option<Vec<u8>> {
        let entry = self.entries.iter_mut().find(|e| {
            e.key == key && !e.timed_out && e.final_response.is_none() && now < e.deadline
        })?;
        let fields = entry.request.transaction_fields().ok()?;
        if fields.cseq_method != "SUBSCRIBE" || fields.to_tag.is_some() {
            return None;
        }
        let mut random = [0u8; 16];
        SystemRandom::new().fill(&mut random).ok()?;
        let branch = format!(
            "z9hG4bK-{}",
            random
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        );
        let route = format!("sip:{advertised};lr");
        let forwarded = entry
            .request
            .forward_request(&advertised.to_string(), &branch, None, Some(&route))
            .ok()?
            .serialize();
        if forwarded.len() > MAX_PACKET {
            return None;
        }
        entry.dest = dest;
        entry.outgoing_branch = branch;
        entry.forwarded = forwarded.clone();
        entry.next = now.saturating_add(T1);
        entry.interval = T1;
        Some(forwarded)
    }

    pub(super) fn provisional(&mut self, key: u64, now: u64) {
        if let Some(entry) = self.entries.iter_mut().find(|e| e.key == key) {
            entry.interval = T2;
            entry.next = now.saturating_add(T2);
        }
    }

    pub(super) fn finish(
        &mut self,
        now: u64,
        key: u64,
        response: &Message,
    ) -> Option<(SocketAddr, Vec<u8>)> {
        let entry = self
            .entries
            .iter_mut()
            .find(|e| e.key == key && !e.timed_out && e.final_response.is_none())?;
        if !matches!(
            response.start_line(),
            StartLine::Response {
                status: 200..=699,
                ..
            }
        ) || response.serialize().len() > MAX_PACKET
            || !response_matches(entry, response)
            || response.transaction_fields().ok()?.to_tag.is_none()
        {
            return None;
        }
        let bytes = response.remove_top_via().ok()?.serialize();
        if bytes.len() > MAX_PACKET {
            return None;
        }
        entry.final_response = Some(bytes.clone());
        entry.deadline = now.saturating_add(LIFETIME);
        Some((entry.source, bytes))
    }

    pub(super) fn timeout(&mut self, key: u64) -> Option<super::Packet> {
        let entry = self
            .entries
            .iter_mut()
            .find(|e| e.key == key && e.timed_out && e.final_response.is_none())?;
        let bytes = entry.request.local_response(408, "Request Timeout").ok()?;
        entry.final_response = Some(bytes.clone());
        Some((entry.source, bytes))
    }

    pub(super) fn tick(&mut self, now: u64) -> Vec<(u64, Option<super::Packet>)> {
        let mut events = Vec::new();
        self.entries.retain_mut(|entry| {
            if now >= entry.deadline {
                if entry.final_response.is_some() || entry.timed_out {
                    return false;
                }
                entry.timed_out = true;
                entry.deadline = now.saturating_add(LIFETIME);
                events.push((entry.key, None));
            } else if entry.final_response.is_none() && !entry.timed_out && now >= entry.next {
                events.push((entry.key, Some((entry.dest, entry.forwarded.clone()))));
                entry.interval = entry.interval.saturating_mul(2).min(T2);
                entry.next = now.saturating_add(entry.interval);
            }
            true
        });
        events
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ksip_sip::ParseLimits;

    fn parse(raw: &str) -> Message {
        Message::parse_datagram(raw.as_bytes(), &ParseLimits::default()).unwrap()
    }
    fn request() -> Message {
        parse(
            "SUBSCRIBE sip:b@lab.invalid SIP/2.0\r\nVia: SIP/2.0/UDP client.invalid;branch=z9hG4bK-client\r\nFrom: <sip:a@lab.invalid>;tag=a\r\nTo: <sip:b@lab.invalid>\r\nCall-ID: id\r\nCSeq: 1 SUBSCRIBE\r\nContent-Length: 0\r\n\r\n",
        )
    }
    fn addr(port: u16) -> SocketAddr {
        format!("127.0.0.1:{port}").parse().unwrap()
    }
    fn response(forwarded: &[u8]) -> Message {
        let sent = Message::parse_datagram(forwarded, &ParseLimits::default()).unwrap();
        let vias = sent
            .header_values("via")
            .map(|v| format!("Via: {v}\r\n"))
            .collect::<String>();
        parse(&format!(
            "SIP/2.0 200 OK\r\n{vias}From: <sip:a@lab.invalid>;tag=a\r\nTo: <sip:b@lab.invalid>;tag=b\r\nCall-ID: id\r\nCSeq: 1 SUBSCRIBE\r\nContent-Length: 0\r\n\r\n"
        ))
    }
    #[test]
    fn replay_response_and_forgery() {
        let mut table = Table::new();
        let req = request();
        let wire = table.begin(0, &req, addr(1), addr(2), addr(3), 9).unwrap();
        assert_eq!(table.replay(&req, addr(1)), Replay::Pending);
        assert_eq!(table.replay(&req, addr(4)), Replay::Conflict);
        let altered = parse(
            &String::from_utf8(req.serialize())
                .unwrap()
                .replace("Call-ID: id", "Call-ID: other"),
        );
        assert_eq!(table.replay(&altered, addr(1)), Replay::Conflict);
        let reply = response(&wire);
        assert_eq!(table.match_reply(&reply, addr(4)), None);
        assert_eq!(table.match_reply(&reply, addr(2)), Some(9));
        let forged = parse(
            &String::from_utf8(reply.serialize())
                .unwrap()
                .replace("branch=z9hG4bK-client", "branch=z9hG4bK-forged"),
        );
        assert_eq!(table.match_reply(&forged, addr(2)), None);
        let (_, bytes) = table.finish(20, 9, &reply).unwrap();
        assert_eq!(table.replay(&req, addr(1)), Replay::Cached(bytes));
        assert!(table.finish(21, 9, &reply).is_none());
        assert!(table.tick(32_020).is_empty());
        assert_eq!(table.replay(&req, addr(1)), Replay::Fresh);
    }
    #[test]
    fn retransmits_and_timeout_leave_tombstone() {
        let mut table = Table::new();
        let req = request();
        let wire = table.begin(0, &req, addr(1), addr(2), addr(3), 1).unwrap();
        assert!(table.tick(499).is_empty());
        assert_eq!(table.tick(500), vec![(1, Some((addr(2), wire)))]);
        assert!(table.tick(1499).is_empty());
        assert_eq!(table.tick(32_000), vec![(1, None)]);
        assert_eq!(table.replay(&req, addr(1)), Replay::Pending);
        let (dest, reply) = table.timeout(1).unwrap();
        assert_eq!(dest, addr(1));
        assert!(reply.starts_with(b"SIP/2.0 408 "));
        assert_eq!(table.replay(&req, addr(1)), Replay::Cached(reply));
        assert!(table.timeout(1).is_none());
        assert!(table.tick(64_000).is_empty());
        assert_eq!(table.replay(&req, addr(1)), Replay::Fresh);
    }

    #[test]
    fn retry_replaces_branch_and_peer_without_extending_deadline() {
        let mut table = Table::new();
        let req = request();
        let first = table.begin(0, &req, addr(1), addr(2), addr(3), 1).unwrap();
        let second = table.retry(1, addr(4), addr(3), 16_000).unwrap();
        assert_ne!(first, second);
        assert_eq!(table.match_reply(&response(&first), addr(2)), None);
        assert_eq!(table.match_reply(&response(&second), addr(2)), None);
        assert_eq!(table.match_reply(&response(&second), addr(4)), Some(1));
        assert_eq!(table.replay(&req, addr(1)), Replay::Pending);
        assert_eq!(table.tick(32_000), vec![(1, None)]);
        assert!(table.retry(1, addr(2), addr(3), 32_000).is_none());
    }
}
