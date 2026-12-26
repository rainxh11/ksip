//! Pending upstream registrations. Network I/O and authentication stay with the caller.
pub mod call_wire;
pub mod calls;
pub mod client;
pub mod device;
pub mod digest;
pub mod parking;
pub mod policy;
pub mod registration;
pub mod secrets;
pub mod wire;
use ksip_registrar::{Changes, CommittedRegistration, ContactMetadata, Registrar, Registration};
use ksip_sip::{Message, StartLine};
use std::{collections::BTreeMap, net::SocketAddr};

/// A candidate prepared by the authenticated ingress path, never from guest state.
pub struct Candidate {
    pub principal: String,
    pub registration: Registration,
    pub metadata: BTreeMap<String, ContactMetadata>,
    /// The forwarded request including the native client transaction's top Via.
    pub forwarded: Message,
    pub upstream: SocketAddr,
    pub deadline: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Invalid,
    Full,
    Duplicate,
    Unmatched,
    Expired,
    Rejected,
    Commit,
}

/// Bounded candidates, serialized by the native transaction owner. A terminal
/// response consumes the candidate, including on failure; no effect is replayed.
pub struct PendingRegistrations {
    entries: Vec<(u64, Candidate, bool)>,
    capacity: usize,
}

impl PendingRegistrations {
    pub fn new(capacity: usize) -> Result<Self, Error> {
        if capacity == 0 || capacity > 4096 {
            return Err(Error::Invalid);
        }
        Ok(Self {
            entries: Vec::new(),
            capacity,
        })
    }

    /// Call only after authentication and guest approval, before sending upstream.
    pub fn stage(&mut self, now: u64, candidate: Candidate) -> Result<(), Error> {
        self.expire(now);
        let tx = candidate
            .forwarded
            .transaction_fields()
            .map_err(|_| Error::Invalid)?;
        if !matches!(candidate.forwarded.start_line(), StartLine::Request { method, .. } if method == "REGISTER")
            || candidate.registration.aor != candidate.principal
            || candidate.registration.call_id != tx.call_id
            || candidate.registration.cseq != tx.cseq_number
            || candidate.deadline <= now
            || candidate.deadline - now > 120
            || candidate.forwarded.serialize().len() > 16384
            || candidate.principal.len() > 256
            || candidate.registration.call_id.len() > 256
            || candidate.metadata.len() > 8
            || candidate.metadata.iter().any(|(uri, metadata)| {
                uri.len() > 2048
                    || metadata.path.len() > 8
                    || metadata.path.iter().any(|p| p.len() > 2048)
                    || metadata.methods.len() > 32
                    || metadata.methods.iter().any(|m| m.len() > 64)
                    || metadata
                        .outbound_instance
                        .as_ref()
                        .is_some_and(|s| s.len() > 512)
            })
        {
            return Err(Error::Invalid);
        }
        match &candidate.registration.updates {
            Changes::Contacts(items)
                if items.len() <= 8
                    && items.iter().all(|i| {
                        i.uri.len() <= 2048 && i.flow.as_ref().is_none_or(|s| s.len() <= 128)
                    }) => {}
            Changes::Wildcard => (),
            _ => return Err(Error::Invalid),
        }
        if self.entries.iter().any(|(_, c, _)| {
            let Ok(other) = c.forwarded.transaction_fields() else {
                return false;
            };
            c.upstream == candidate.upstream
                && other.via.same_transaction_hop(&tx.via)
                && other.cseq_number == tx.cseq_number
                && other.cseq_method == tx.cseq_method
        }) {
            return Err(Error::Duplicate);
        }
        if self.entries.len() >= self.capacity {
            return Err(Error::Full);
        }
        self.entries.try_reserve(1).map_err(|_| Error::Full)?;
        self.entries.push((now, candidate, false));
        Ok(())
    }

    pub fn expire(&mut self, now: u64) {
        self.entries.retain(|(_, c, _)| c.deadline > now);
    }

    /// Replace a matched 401/407 branch once before sending the authorized retry.
    /// The original client registration sequence remains the registrar sequence.
    pub fn retry(
        &mut self,
        now: u64,
        peer: SocketAddr,
        challenge: &Message,
        forwarded: Message,
    ) -> Result<(), Error> {
        if !matches!(
            challenge.start_line(),
            StartLine::Response {
                status: 401 | 407,
                ..
            }
        ) || !matches!(forwarded.start_line(), StartLine::Request { method, .. } if method == "REGISTER")
            || forwarded.serialize().len() > 16384
        {
            return Err(Error::Invalid);
        }
        let response_tx = challenge.transaction_fields().map_err(|_| Error::Invalid)?;
        let new_tx = forwarded.transaction_fields().map_err(|_| Error::Invalid)?;
        let index = self
            .entries
            .iter()
            .position(|(_, c, _)| {
                let Ok(tx) = c.forwarded.transaction_fields() else {
                    return false;
                };
                c.upstream == peer
                    && tx.via.same_transaction_hop(&response_tx.via)
                    && tx.cseq_number == response_tx.cseq_number
                    && tx.cseq_method == response_tx.cseq_method
                    && tx.call_id == response_tx.call_id
                    && tx.from_tag == response_tx.from_tag
            })
            .ok_or(Error::Unmatched)?;
        if self.entries.iter().enumerate().any(|(i, (_, c, _))| {
            if i == index || c.upstream != peer {
                return false;
            }
            c.forwarded.transaction_fields().is_ok_and(|tx| {
                tx.via.same_transaction_hop(&new_tx.via)
                    && tx.cseq_number == new_tx.cseq_number
                    && tx.cseq_method == new_tx.cseq_method
            })
        }) {
            return Err(Error::Duplicate);
        }
        let (created, candidate, retried) = &mut self.entries[index];
        if *retried || now < *created || now >= candidate.deadline {
            return Err(Error::Expired);
        }
        let old = candidate
            .forwarded
            .transaction_fields()
            .map_err(|_| Error::Invalid)?;
        if old.cseq_number.checked_add(1) != Some(new_tx.cseq_number)
            || new_tx.cseq_method != "REGISTER"
            || old.call_id != new_tx.call_id
            || old.from_tag != new_tx.from_tag
            || old.via.same_transaction_hop(&new_tx.via)
        {
            return Err(Error::Invalid);
        }
        let unchanged = |message: &Message| {
            message
                .headers()
                .filter(|(name, _)| {
                    !["via", "v", "cseq", "authorization", "proxy-authorization"]
                        .iter()
                        .any(|excluded| name.eq_ignore_ascii_case(excluded))
                })
                .map(|(name, value)| (name.to_ascii_lowercase(), value.to_owned()))
                .collect::<Vec<_>>()
        };
        let old_vias = candidate
            .forwarded
            .via_chain()
            .map_err(|_| Error::Invalid)?;
        let new_vias = forwarded.via_chain().map_err(|_| Error::Invalid)?;
        if candidate.forwarded.start_line() != forwarded.start_line()
            || candidate.forwarded.body() != forwarded.body()
            || unchanged(&candidate.forwarded) != unchanged(&forwarded)
            || old_vias[1..] != new_vias[1..]
        {
            return Err(Error::Invalid);
        }
        candidate.forwarded = forwarded;
        *retried = true;
        Ok(())
    }

    /// The caller must validate the accepted expiry from the upstream response.
    /// A successful result returns a post-commit notification; it is not a send.
    pub fn complete<T, E>(
        &mut self,
        now: u64,
        peer: SocketAddr,
        response: &Message,
        granted_expiry: u32,
        registrar: &mut Registrar,
        prepare: impl FnOnce(&[ksip_registrar::Binding]) -> Result<T, E>,
    ) -> Result<(T, Option<CommittedRegistration>), Error> {
        let StartLine::Response { status, .. } = response.start_line() else {
            return Err(Error::Invalid);
        };
        let response_tx = response.transaction_fields().map_err(|_| Error::Invalid)?;
        let index = self
            .entries
            .iter()
            .position(|(_, c, _)| {
                let Ok(tx) = c.forwarded.transaction_fields() else {
                    return false;
                };
                c.upstream == peer
                    && tx.via.same_transaction_hop(&response_tx.via)
                    && tx.cseq_number == response_tx.cseq_number
                    && tx.cseq_method == response_tx.cseq_method
                    && tx.call_id == response_tx.call_id
                    && tx.from_tag == response_tx.from_tag
            })
            .ok_or(Error::Unmatched)?;
        if *status < 200 {
            return Err(Error::Invalid);
        }
        let (created, mut candidate, _) = self.entries.remove(index);
        if now >= candidate.deadline || now < created {
            return Err(Error::Expired);
        }
        if *status >= 300 {
            return Err(Error::Rejected);
        }
        if let Changes::Contacts(items) = &mut candidate.registration.updates {
            let elapsed = now - created;
            for item in items {
                if item.expires > 0 {
                    item.expires = item
                        .expires
                        .saturating_sub(elapsed.min(u64::from(u32::MAX)) as u32)
                        .min(granted_expiry);
                    if item.expires == 0 {
                        return Err(Error::Expired);
                    }
                }
            }
        }
        registrar
            .register_with_metadata(
                now,
                &candidate.principal,
                candidate.registration,
                candidate.metadata,
                prepare,
            )
            .map_err(|_| Error::Commit)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ksip_registrar::{ContactUpdate, Limits};
    use ksip_sip::ParseLimits;

    fn request(branch: &str, cseq: u32) -> Message {
        Message::parse_datagram(format!("REGISTER sip:lab.invalid SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK-{branch}\r\nFrom: <sip:a@lab.invalid>;tag=1\r\nTo: <sip:a@lab.invalid>\r\nCall-ID: test\r\nCSeq: {cseq} REGISTER\r\nContent-Length: 0\r\n\r\n").as_bytes(), &ParseLimits::default()).unwrap()
    }
    fn candidate(cseq: u32) -> Candidate {
        Candidate {
            principal: "sip:a@lab.invalid".into(),
            registration: Registration {
                aor: "sip:a@lab.invalid".into(),
                call_id: "test".into(),
                cseq,
                updates: Changes::Contacts(vec![ContactUpdate {
                    uri: "sip:a@client.invalid".into(),
                    expires: 60,
                    q: 1000,
                    flow: Some("1".into()),
                }]),
            },
            metadata: BTreeMap::new(),
            forwarded: request("one", cseq),
            upstream: "127.0.0.1:5060".parse().unwrap(),
            deadline: 20,
        }
    }
    fn response(message: &Message, status: u16) -> Message {
        Message::parse_datagram(
            &message.local_response(status, "Test").unwrap(),
            &ParseLimits::default(),
        )
        .unwrap()
    }
    #[test]
    fn confirmation_requires_matching_upstream_and_commits_once() {
        let mut pending = PendingRegistrations::new(2).unwrap();
        let mut registrar = Registrar::new(Limits::default(), &["sip:a@lab.invalid"]).unwrap();
        let c = candidate(1);
        let ok = response(&c.forwarded, 200);
        let peer = c.upstream;
        pending.stage(1, c).unwrap();
        assert_eq!(pending.stage(1, candidate(1)), Err(Error::Duplicate));
        assert_eq!(
            pending.complete(
                2,
                "127.0.0.1:5061".parse().unwrap(),
                &ok,
                30,
                &mut registrar,
                |_| Ok::<_, ()>(())
            ),
            Err(Error::Unmatched)
        );
        assert!(registrar.lookup(2, "sip:a@lab.invalid").unwrap().is_empty());
        let (_, event) = pending
            .complete(2, peer, &ok, 30, &mut registrar, |_| Ok::<_, ()>(()))
            .unwrap();
        assert!(event.is_some());
        assert_eq!(
            registrar.lookup(2, "sip:a@lab.invalid").unwrap()[0].expires_at,
            32
        );
        assert_eq!(
            pending.complete(2, peer, &ok, 30, &mut registrar, |_| Ok::<_, ()>(())),
            Err(Error::Unmatched)
        );
    }
    #[test]
    fn negative_final_timeout_and_prepare_failure_do_not_commit() {
        let mut pending = PendingRegistrations::new(1).unwrap();
        let mut registrar = Registrar::new(Limits::default(), &["sip:a@lab.invalid"]).unwrap();
        let c = candidate(1);
        let peer = c.upstream;
        let fail = response(&c.forwarded, 403);
        pending.stage(1, c).unwrap();
        assert_eq!(
            pending.complete(2, peer, &fail, 60, &mut registrar, |_| Ok::<_, ()>(())),
            Err(Error::Rejected)
        );
        let c = candidate(2);
        let ok = response(&c.forwarded, 200);
        pending.stage(2, c).unwrap();
        assert_eq!(
            pending.complete(3, peer, &ok, 60, &mut registrar, |_| Err::<(), _>(())),
            Err(Error::Commit)
        );
        let c = candidate(3);
        let late = response(&c.forwarded, 200);
        pending.stage(3, c).unwrap();
        assert_eq!(
            pending.complete(20, peer, &late, 60, &mut registrar, |_| Ok::<_, ()>(())),
            Err(Error::Expired)
        );
        assert!(
            registrar
                .lookup(20, "sip:a@lab.invalid")
                .unwrap()
                .is_empty()
        );
    }
    #[test]
    fn challenge_retry_preserves_client_sequence_and_is_one_shot() {
        let mut pending = PendingRegistrations::new(2).unwrap();
        let mut registrar = Registrar::new(Limits::default(), &["sip:a@lab.invalid"]).unwrap();
        let c = candidate(1);
        let peer = c.upstream;
        let challenge = response(&c.forwarded, 401);
        pending.stage(1, c).unwrap();
        assert_eq!(
            pending.retry(2, peer, &challenge, request("one", 2)),
            Err(Error::Invalid)
        );
        let retried = request("two", 2);
        pending.retry(2, peer, &challenge, retried.clone()).unwrap();
        assert_eq!(
            pending.retry(2, peer, &challenge, request("three", 2)),
            Err(Error::Unmatched)
        );
        let ok = response(&retried, 200);
        pending
            .complete(3, peer, &ok, 60, &mut registrar, |_| Ok::<_, ()>(()))
            .unwrap();
        assert_eq!(registrar.lookup(3, "sip:a@lab.invalid").unwrap().len(), 1);
    }
}
