//! Opt-in, transaction-bound removal of downstream-visible Via hops.
//!
//! The host must reserve capacity before committing a send, restore responses
//! before native transaction matching, and retire entries only after the native
//! transaction ends. This helper neither authenticates ingress nor routes SIP.
use ksip_sip::{Message, ParseLimits, StartLine};
use ksip_transaction::flow::Endpoint;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Invalid,
    Capacity,
    Conflict,
    Unmatched,
}

struct Entry {
    transaction: u64,
    peer: Endpoint,
    request: [u8; 32],
    branch: String,
    transport: String,
    sent_by: String,
    call_id: String,
    from_tag: Option<String>,
    cseq: u32,
    method: String,
    lower: Vec<String>,
}

pub struct Mapper {
    entries: Vec<Entry>,
    capacity: usize,
    reservations: Vec<(u64, usize)>,
}

fn via(name: &str) -> bool {
    name.eq_ignore_ascii_case("via") || name.eq_ignore_ascii_case("v")
}
fn build(message: &Message, top: &str, lower: &[String]) -> Result<Message, Error> {
    let mut bytes = match message.start_line() {
        StartLine::Request { method, uri } => format!("{method} {uri} SIP/2.0\r\n").into_bytes(),
        StartLine::Response { status, reason } => {
            format!("SIP/2.0 {status} {reason}\r\n").into_bytes()
        }
    };
    let mut inserted = false;
    for (name, value) in message.headers() {
        if via(name) {
            if !inserted {
                bytes.extend_from_slice(format!("Via: {top}\r\n").as_bytes());
                for hop in lower {
                    bytes.extend_from_slice(format!("Via: {hop}\r\n").as_bytes());
                }
                inserted = true;
            }
        } else {
            bytes.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
        }
    }
    if !inserted {
        return Err(Error::Invalid);
    }
    bytes.extend_from_slice(b"\r\n");
    bytes.extend_from_slice(message.body());
    Message::parse_datagram(&bytes, &ParseLimits::default()).map_err(|_| Error::Invalid)
}
fn hops(message: &Message) -> Result<Vec<String>, Error> {
    let chain = message.via_chain().map_err(|_| Error::Invalid)?;
    if chain.len() > 16 {
        return Err(Error::Invalid);
    }
    let mut result = Vec::new();
    for (name, value) in message.headers() {
        if via(name) {
            for hop in value.split(',') {
                result.push(hop.trim().to_owned());
            }
        }
    }
    if result.len() != chain.len() || result.iter().map(String::len).sum::<usize>() > 4096 {
        return Err(Error::Invalid);
    }
    Ok(result)
}
impl Mapper {
    pub fn new(capacity: usize) -> Result<Self, Error> {
        if !(1..=65536).contains(&capacity) {
            return Err(Error::Invalid);
        }
        Ok(Self {
            entries: Vec::new(),
            capacity,
            reservations: Vec::new(),
        })
    }
    /// Reserve every branch slot before committing the native ingress. A host
    /// chooses the bound for retries and CANCEL; reserved slots remain charged
    /// until the corresponding native transaction has actually expired.
    pub fn reserve(&mut self, transaction: u64, slots: usize) -> Result<(), Error> {
        if transaction == 0 || !(1..=8).contains(&slots) {
            return Err(Error::Invalid);
        }
        if let Some((_, prior)) = self.reservations.iter().find(|(id, _)| *id == transaction) {
            return if *prior == slots {
                Ok(())
            } else {
                Err(Error::Conflict)
            };
        }
        if self.available() < slots {
            return Err(Error::Capacity);
        }
        let reserved: usize = self.reservations.iter().map(|(_, n)| *n).sum();
        self.entries
            .try_reserve(reserved + slots - self.entries.len())
            .map_err(|_| Error::Capacity)?;
        self.reservations
            .try_reserve(1)
            .map_err(|_| Error::Capacity)?;
        self.reservations.push((transaction, slots));
        Ok(())
    }
    /// The transaction token must include the flow and engine incarnation at the
    /// host boundary. Identical retransmissions reuse their previously saved map.
    pub fn hide(
        &mut self,
        transaction: u64,
        peer: Endpoint,
        expected_sent_by: &str,
        message: &Message,
    ) -> Result<Message, Error> {
        if !matches!(message.start_line(), StartLine::Request { .. }) || transaction == 0 {
            return Err(Error::Invalid);
        }
        let reserved = self
            .reservations
            .iter()
            .find(|(id, _)| *id == transaction)
            .map(|(_, slots)| *slots)
            .ok_or(Error::Capacity)?;
        let fields = message.transaction_fields().map_err(|_| Error::Invalid)?;
        if !fields.via.sent_by.eq_ignore_ascii_case(expected_sent_by) {
            return Err(Error::Invalid);
        }
        let chain = hops(message)?;
        if chain.len() < 2 {
            return Err(Error::Invalid);
        }
        let hidden = build(message, &chain[0], &[])?;
        let digest = ring::digest::digest(&ring::digest::SHA256, &message.serialize());
        let request: [u8; 32] = digest.as_ref().try_into().map_err(|_| Error::Invalid)?;
        let same = self
            .entries
            .iter()
            .find(|e| e.branch == fields.via.branch && e.method == fields.cseq_method);
        if let Some(entry) = same {
            if entry.transaction != transaction || entry.peer != peer || entry.request != request {
                return Err(Error::Conflict);
            }
        } else {
            if self
                .entries
                .iter()
                .filter(|entry| entry.transaction == transaction)
                .count()
                >= reserved
            {
                return Err(Error::Capacity);
            }
            self.entries.try_reserve(1).map_err(|_| Error::Capacity)?;
            self.entries.push(Entry {
                transaction,
                peer,
                request,
                branch: fields.via.branch.into(),
                transport: fields.via.transport.into(),
                sent_by: fields.via.sent_by.into(),
                call_id: fields.call_id.into(),
                from_tag: fields.from_tag.map(str::to_owned),
                cseq: fields.cseq_number,
                method: fields.cseq_method.into(),
                lower: chain[1..].to_vec(),
            });
        }
        Ok(hidden)
    }
    /// Hide a native-owned ACK; it has no response and consumes no mapping.
    /// The caller must verify its native transaction or dialog before sending.
    pub fn hide_ack(&self, expected_sent_by: &str, message: &Message) -> Result<Message, Error> {
        if !matches!(message.start_line(), StartLine::Request { method, .. } if method == "ACK") {
            return Err(Error::Invalid);
        }
        let fields = message.transaction_fields().map_err(|_| Error::Invalid)?;
        if !fields.via.sent_by.eq_ignore_ascii_case(expected_sent_by) {
            return Err(Error::Invalid);
        }
        let chain = hops(message)?;
        if chain.len() < 2 {
            return Err(Error::Invalid);
        }
        build(message, &chain[0], &[])
    }
    /// Restore only a single-Via response from the exact authorized peer and
    /// matching branch, Call-ID, From tag, CSeq and method. Multiple responses
    /// (including forked provisional/final and retransmits) retain the mapping.
    pub fn restore(&self, peer: Endpoint, message: &Message) -> Result<(u64, Message), Error> {
        if !matches!(message.start_line(), StartLine::Response { .. }) {
            return Err(Error::Invalid);
        }
        let fields = message.transaction_fields().map_err(|_| Error::Invalid)?;
        let chain = hops(message)?;
        if chain.len() != 1 {
            return Err(Error::Invalid);
        }
        let mut found = self.entries.iter().filter(|e| {
            e.peer == peer
                && e.branch == fields.via.branch
                && e.transport.eq_ignore_ascii_case(fields.via.transport)
                && e.sent_by.eq_ignore_ascii_case(fields.via.sent_by)
                && e.call_id == fields.call_id
                && e.from_tag.as_deref() == fields.from_tag
                && e.cseq == fields.cseq_number
                && e.method == fields.cseq_method
        });
        let entry = found.next().ok_or(Error::Unmatched)?;
        if found.next().is_some() {
            return Err(Error::Conflict);
        }
        Ok((entry.transaction, build(message, &chain[0], &entry.lower)?))
    }
    pub fn retire(&mut self, transaction: u64) {
        self.entries
            .retain(|entry| entry.transaction != transaction);
        self.reservations.retain(|(id, _)| *id != transaction);
    }
    pub fn available(&self) -> usize {
        self.capacity - self.reservations.iter().map(|(_, n)| *n).sum::<usize>()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn parse(s: &str) -> Message {
        Message::parse_datagram(s.as_bytes(), &ParseLimits::default()).unwrap()
    }
    fn request() -> Message {
        parse(
            "INVITE sip:bob@pbx.invalid SIP/2.0\r\nVia: SIP/2.0/UDP edge.invalid;branch=z9hG4bK-edge, SIP/2.0/WS private.invalid;branch=z9hG4bK-client\r\nFrom: <sip:alice@example.invalid>;tag=a\r\nTo: <sip:bob@example.invalid>\r\nCall-ID: test-call\r\nCSeq: 1 INVITE\r\nMax-Forwards: 69\r\nContent-Length: 0\r\n\r\n",
        )
    }
    fn response() -> Message {
        parse(
            "SIP/2.0 200 OK\r\nVia: SIP/2.0/UDP edge.invalid;branch=z9hG4bK-edge;received=127.0.0.1\r\nFrom: <sip:alice@example.invalid>;tag=a\r\nTo: <sip:bob@example.invalid>;tag=b\r\nCall-ID: test-call\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n",
        )
    }
    #[test]
    fn reliable_peer_is_bound_to_exact_flow_incarnation() {
        use ksip_transaction::flow::{FlowId, ReliableTransport};
        let addr = "127.0.0.1:5060".parse().unwrap();
        let endpoint = |id| Endpoint::Reliable {
            peer: addr,
            transport: ReliableTransport::Ws,
            id: FlowId::new(id).unwrap(),
        };
        let mut map = Mapper::new(1).unwrap();
        map.reserve(1, 1).unwrap();
        map.hide(1, endpoint(1), "edge.invalid", &request())
            .unwrap();
        assert_eq!(map.restore(endpoint(2), &response()), Err(Error::Unmatched));
        assert!(map.restore(endpoint(1), &response()).is_ok());
    }
    #[test]
    fn reservations_preserve_branch_headroom_and_ack_needs_no_slot() {
        let peer = Endpoint::Udp("127.0.0.1:5060".parse().unwrap());
        let mut map = Mapper::new(3).unwrap();
        assert_eq!(
            map.hide(1, peer, "edge.invalid", &request()),
            Err(Error::Capacity)
        );
        map.reserve(1, 3).unwrap();
        assert_eq!(map.reserve(2, 1), Err(Error::Capacity));
        let invite = request();
        map.hide(1, peer, "edge.invalid", &invite).unwrap();
        let cancel = parse(
            &String::from_utf8(invite.serialize())
                .unwrap()
                .replace("INVITE", "CANCEL"),
        );
        map.hide(1, peer, "edge.invalid", &cancel).unwrap();
        let retry = parse(
            &String::from_utf8(invite.serialize())
                .unwrap()
                .replace("z9hG4bK-edge", "z9hG4bK-retry")
                .replace("CSeq: 1 INVITE", "CSeq: 2 INVITE"),
        );
        map.hide(1, peer, "edge.invalid", &retry).unwrap();
        let ack = parse(
            &String::from_utf8(invite.serialize())
                .unwrap()
                .replace("INVITE", "ACK"),
        );
        assert_eq!(
            map.hide_ack("edge.invalid", &ack)
                .unwrap()
                .via_chain()
                .unwrap()
                .len(),
            1
        );
        assert_eq!(map.available(), 0);
        map.retire(1);
        assert_eq!(map.available(), 3);
        assert!(map.reserve(2, 3).is_ok());
    }
    #[test]
    fn hides_and_restores_exact_chain_for_forked_responses_and_retransmits() {
        let peer = Endpoint::Udp("127.0.0.1:5060".parse().unwrap());
        let mut map = Mapper::new(2).unwrap();
        map.reserve(1, 1).unwrap();
        let req = request();
        let out = map.hide(1, peer, "edge.invalid", &req).unwrap();
        assert_eq!(out.via_chain().unwrap().len(), 1);
        assert!(
            !String::from_utf8(out.serialize())
                .unwrap()
                .contains("private.invalid")
        );
        assert_eq!(map.hide(1, peer, "edge.invalid", &req).unwrap(), out);
        assert_eq!(map.available(), 1);
        for tag in ["b", "c", "b"] {
            let r = parse(
                &String::from_utf8(response().serialize())
                    .unwrap()
                    .replace("tag=b", &format!("tag={tag}")),
            );
            let (id, restored) = map.restore(peer, &r).unwrap();
            assert_eq!(id, 1);
            assert_eq!(restored.via_chain().unwrap().len(), 2);
            assert_eq!(restored.via_chain().unwrap()[1].sent_by, "private.invalid");
            assert_eq!(restored.transaction_fields().unwrap().to_tag, Some(tag));
        }
        map.retire(1);
        assert_eq!(map.restore(peer, &response()), Err(Error::Unmatched));
    }
    #[test]
    fn rejects_wrong_peer_and_transaction_identity_capacity_and_chain_injection() {
        let peer = Endpoint::Udp("127.0.0.1:5060".parse().unwrap());
        let other = Endpoint::Udp("127.0.0.1:5061".parse().unwrap());
        let mut map = Mapper::new(1).unwrap();
        map.reserve(1, 1).unwrap();
        assert_eq!(
            map.hide(1, peer, "wrong.invalid", &request()),
            Err(Error::Invalid)
        );
        map.hide(1, peer, "edge.invalid", &request()).unwrap();
        assert_eq!(map.restore(other, &response()), Err(Error::Unmatched));
        for (a, b) in [
            ("test-call", "other-call"),
            ("tag=a", "tag=x"),
            ("1 INVITE", "2 INVITE"),
            ("z9hG4bK-edge", "z9hG4bK-other"),
        ] {
            let r = parse(
                &String::from_utf8(response().serialize())
                    .unwrap()
                    .replace(a, b),
            );
            assert_eq!(map.restore(peer, &r), Err(Error::Unmatched));
        }
        let extra = parse(&String::from_utf8(response().serialize()).unwrap().replace(
            "From:",
            "Via: SIP/2.0/UDP evil.invalid;branch=z9hG4bK-evil\r\nFrom:",
        ));
        assert_eq!(map.restore(peer, &extra), Err(Error::Invalid));
        let changed = parse(
            &String::from_utf8(request().serialize())
                .unwrap()
                .replace("Max-Forwards: 69", "Max-Forwards: 68"),
        );
        assert_eq!(
            map.hide(1, peer, "edge.invalid", &changed),
            Err(Error::Conflict)
        );
        let another = parse(
            &String::from_utf8(request().serialize())
                .unwrap()
                .replace("z9hG4bK-edge", "z9hG4bK-new"),
        );
        assert_eq!(
            map.hide(2, peer, "edge.invalid", &another),
            Err(Error::Capacity)
        );
    }
}
