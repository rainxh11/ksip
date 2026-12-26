//! Native ownership and validation for one downstream authenticated INVITE retry.
use super::{Action, Engine, Key, Message, ParseLimits, StartLine, T1, TransactionId, flow, send};
use std::net::SocketAddr;

/// Host-only snapshot. Do not log the forwarded message or credentials.
pub struct DigestSnapshot {
    pub id: TransactionId,
    pub revision: u64,
    pub generation: u64,
    pub deadline: u64,
    pub peer: SocketAddr,
    pub forwarded: Message,
    endpoint: flow::Endpoint,
    challenge: Message,
}

pub(super) struct DigestState {
    pub challenge: Message,
    pub ack: Message,
}

/// Replace exactly one validated CSeq while preserving all other headers and the body.
pub(super) fn cseq(message: &Message, number: u32) -> Option<Message> {
    if number == 0 || number > 2_147_483_647 {
        return None;
    }
    let fields = message.transaction_fields().ok()?;
    let mut wire = match message.start_line() {
        StartLine::Request { method, uri } => format!("{method} {uri} SIP/2.0\r\n"),
        StartLine::Response { status, reason } => format!("SIP/2.0 {status} {reason}\r\n"),
    };
    let mut replaced = false;
    for (name, value) in message.headers() {
        if name.eq_ignore_ascii_case("cseq") {
            if replaced {
                return None;
            }
            replaced = true;
            wire.push_str(&format!("{name}: {number} {}\r\n", fields.cseq_method));
        } else {
            wire.push_str(&format!("{name}: {value}\r\n"));
        }
    }
    if !replaced {
        return None;
    }
    let mut bytes = wire.into_bytes();
    bytes.extend_from_slice(b"\r\n");
    bytes.extend_from_slice(message.body());
    Message::parse_datagram(&bytes, &ParseLimits::default()).ok()
}

fn valid_retry(original: &Message, retry: &Message, status: u16) -> bool {
    if original.start_line() != retry.start_line() || original.body() != retry.body() {
        return false;
    }
    let (Ok(old), Ok(new)) = (original.transaction_fields(), retry.transaction_fields()) else {
        return false;
    };
    if old.cseq_method != "INVITE"
        || new.cseq_method != "INVITE"
        || old.cseq_number.checked_add(1) != Some(new.cseq_number)
        || new.cseq_number > 2_147_483_647
        || old.via.branch == new.via.branch
    {
        return false;
    }
    if original.header_values("authorization").next().is_some()
        || original
            .header_values("proxy-authorization")
            .next()
            .is_some()
    {
        return false;
    }
    let expected_name = if status == 401 {
        "authorization"
    } else {
        "proxy-authorization"
    };
    let mut authorization = 0;
    let mut top = true;
    let mut normalized = Vec::new();
    for (name, value) in retry.headers() {
        if name.eq_ignore_ascii_case("authorization")
            || name.eq_ignore_ascii_case("proxy-authorization")
        {
            if !name.eq_ignore_ascii_case(expected_name) || value.is_empty() {
                return false;
            }
            authorization += 1;
        } else if (name.eq_ignore_ascii_case("via") || name.eq_ignore_ascii_case("v")) && top {
            top = false;
            normalized.push((
                name.to_owned(),
                value.replacen(new.via.branch, old.via.branch, 1),
            ));
        } else if name.eq_ignore_ascii_case("cseq") {
            normalized.push((name.to_owned(), format!("{} INVITE", old.cseq_number)));
        } else {
            normalized.push((name.to_owned(), value.to_owned()));
        }
    }
    authorization == 1
        && normalized
            == original
                .headers()
                .map(|(n, v)| (n.to_owned(), v.to_owned()))
                .collect::<Vec<_>>()
}

impl Engine {
    /// Obtain a bounded snapshot only for a matched active initial INVITE branch.
    pub fn digest_snapshot(
        &self,
        challenge: &Message,
        endpoint: flow::Endpoint,
        now: u64,
    ) -> Option<DigestSnapshot> {
        let status = matches!(
            challenge.start_line(),
            StartLine::Response {
                status: 401 | 407,
                ..
            }
        );
        if !status || self.media_enabled || self.endpoint_for_peer(endpoint.peer()) != endpoint {
            return None;
        }
        let key = Key::from(challenge)?;
        let tx = self.transactions.iter().find(|t| {
            t.destination_endpoint == Some(endpoint)
                && t.branch == key.branch
                && t.key.call_id == key.call_id
                && t.key.from_tag == key.from_tag
                && t.key.cseq == key.cseq
                && t.key.method == "INVITE"
                && key.method == "INVITE"
                && t.refresh.is_none()
                && t.digest.is_none()
                && !t.cancel_pending
                && !t.timed_out
                && t.last_status.is_none_or(|s| s < 200)
                && now < t.deadline
        })?;
        if self.forks.iter().any(|group| group.contains(tx.id)) {
            return None;
        }
        let request = tx.forwarded.as_ref()?;
        let (actual, expected) = (challenge.via_chain().ok()?, request.via_chain().ok()?);
        if actual.len() != expected.len()
            || !actual
                .iter()
                .zip(&expected)
                .all(|(a, b)| a.same_transaction_hop(b))
            || request.derive_non2xx_ack(challenge).is_err()
        {
            return None;
        }
        Some(DigestSnapshot {
            id: tx.id,
            revision: tx.revision,
            generation: tx.generation,
            deadline: tx.deadline,
            peer: endpoint.peer(),
            forwarded: request.clone(),
            endpoint,
            challenge: challenge.clone(),
        })
    }

    /// Commit before sending either action. A committed retry may never be replayed as a new attempt.
    pub fn install_digest_retry(
        &mut self,
        snapshot: &DigestSnapshot,
        challenge: &Message,
        ack: &Message,
        retry: &Message,
        now: u64,
    ) -> Option<Vec<Action>> {
        if &snapshot.challenge != challenge {
            return None;
        }
        let current = self.digest_snapshot(challenge, snapshot.endpoint, now)?;
        if current.id != snapshot.id
            || current.revision != snapshot.revision
            || current.generation != snapshot.generation
            || current.deadline != snapshot.deadline
            || current.forwarded != snapshot.forwarded
            || current.peer != snapshot.peer
        {
            return None;
        }
        let status = match challenge.start_line() {
            StartLine::Response { status, .. } => *status,
            _ => return None,
        };
        if snapshot
            .forwarded
            .derive_non2xx_ack(challenge)
            .ok()
            .as_ref()
            != Some(ack)
            || !valid_retry(&snapshot.forwarded, retry, status)
        {
            return None;
        }
        let branch = retry.transaction_fields().ok()?.via.branch.to_owned();
        if self.transactions.iter().any(|tx| tx.branch == branch) {
            return None;
        }
        let tx = self
            .transactions
            .iter_mut()
            .find(|tx| tx.id == snapshot.id)?;
        tx.revision = tx.revision.checked_add(1)?;
        tx.digest = Some(DigestState {
            challenge: challenge.clone(),
            ack: ack.clone(),
        });
        tx.branch = branch;
        tx.forwarded = Some(retry.clone());
        tx.interval = T1;
        tx.retransmit = (!tx.egress_reliable()).then_some(now.saturating_add(T1));
        Some(vec![send(snapshot.peer, ack), send(snapshot.peer, retry)])
    }
}
