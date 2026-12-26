//! Native parking of one not-yet-forwarded INVITE. All methods run under the
//! same exclusive Engine owner as receive, response and timer processing.
use super::*;

pub struct ParkedInvite {
    pub original: Message,
    pub revision: u64,
    pub deadline: u64,
    pub actions: Vec<Action>,
}

impl Engine {
    /// Commit a tagged 180 and wait at most 30 seconds. The host must authorize
    /// the PBX and stage the corresponding wait/effect journal before sending.
    pub fn park_invite(
        &mut self,
        id: TransactionId,
        revision: u64,
        now: u64,
    ) -> Option<ParkedInvite> {
        if self.media_enabled || self.forks.iter().any(|group| group.contains(id)) {
            return None;
        }
        let tx = self.transactions.iter_mut().find(|tx| {
            tx.id == id
                && tx.revision == revision
                && tx.key.method == "INVITE"
                && tx.admission.is_none()
                && tx.forwarded.is_none()
                && tx.last_status.is_none()
                && tx.operation_deadline.is_none()
                && !tx.operation_attempted
                && !tx.relay_attempted
                && !tx.cancel_pending
                && !tx.reserved
                && now < tx.deadline
        })?;
        if Some(tx.source) != self.config.trusted_ingress {
            return None;
        }
        let deadline = now.checked_add(30_000)?.min(tx.deadline);
        let next = tx.revision.checked_add(1)?;
        let Action::Send { peer, bytes } = local(&tx.original, tx.source, 180, "Ringing")? else {
            return None;
        };
        tx.cached = Some(bytes.clone());
        tx.last_status = Some(180);
        tx.operation_attempted = true;
        tx.operation_deadline = Some(deadline);
        tx.revision = next;
        Some(ParkedInvite {
            original: tx.original.clone(),
            revision: next,
            deadline,
            actions: vec![Action::Send { peer, bytes }],
        })
    }

    /// Test immediately before a claim or after a terminal native event. The
    /// owner must remove its deferred record when this returns false.
    pub fn parked_invite_pending(&self, id: TransactionId, revision: u64, now: u64) -> bool {
        self.transactions.iter().any(|tx| {
            tx.id == id
                && tx.revision == revision
                && tx.key.method == "INVITE"
                && tx.forwarded.is_none()
                && tx.last_status == Some(180)
                && !tx.cancel_pending
                && tx.operation_deadline.is_some_and(|deadline| now < deadline)
                && now < tx.deadline
        })
    }

    /// Commit the first client branch to the exact live, host-authorized WS flow.
    /// Caller must synchronously recheck the registrar/device proof and flow
    /// before calling, under the same serialization boundary; it sends returned
    /// actions only after the transaction and wait are committed. This supports
    /// one previously unforwarded branch, not appending to an existing fork.
    pub fn claim_parked_invite(
        &mut self,
        id: TransactionId,
        revision: u64,
        endpoint: flow::Endpoint,
        contact: &str,
        now: u64,
    ) -> Vec<Action> {
        if !self.parked_invite_pending(id, revision, now)
            || self.media_enabled
            || !ksip_sip::valid_uri(contact, "INVITE")
        {
            return vec![];
        }
        let flow::Endpoint::Reliable {
            peer,
            transport: flow::ReliableTransport::Ws | flow::ReliableTransport::Wss,
            id: flow_id,
        } = endpoint
        else {
            return vec![];
        };
        if peer.port() == 0
            || peer == self.config.advertised
            || Some(peer) == self.config.trusted_ingress
            || self.config.alternate.is_some()
            || self
                .reliable_endpoints
                .iter()
                .any(|e| (e.peer() == peer || e.flow() == Some(flow_id)) && *e != endpoint)
            || (!self.reliable_endpoints.contains(&endpoint)
                && (self.reliable_endpoints.len() >= 128 || self.references_peer(peer)))
        {
            return vec![];
        }
        let Some(index) = self.transactions.iter().position(|tx| tx.id == id) else {
            return vec![];
        };
        let tx = &self.transactions[index];
        let Some(next) = tx.revision.checked_add(1) else {
            return vec![];
        };
        let route = self.proxy_uri();
        let Ok(message) = tx.original.forward_request_on(
            &self.config.advertised.to_string(),
            &tx.branch,
            Some(contact),
            Some(&route),
            endpoint.via_transport(),
        ) else {
            return vec![];
        };
        if !self.reliable_endpoints.contains(&endpoint) {
            self.reliable_endpoints.push(endpoint);
        }
        let tx = &mut self.transactions[index];
        tx.destination = Some(peer);
        tx.destination_endpoint = Some(endpoint);
        tx.forwarded = Some(message.clone());
        tx.operation_deadline = None;
        tx.relay_attempted = true;
        tx.revision = next;
        // A locally generated 180 is not a downstream provisional response.
        // Preserve it in the replay cache but wait for the actual branch before CANCEL.
        tx.last_status = None;
        tx.retransmit = None;
        vec![send(peer, &message)]
    }

    /// Abort an unpublished wait after local staging fails. No ringing action
    /// from `park_invite` may have been sent before this outcome is committed.
    pub fn abort_parked_invite(
        &mut self,
        id: TransactionId,
        revision: u64,
        now: u64,
    ) -> Vec<Action> {
        if !self.parked_invite_pending(id, revision, now) {
            return vec![];
        }
        let tx = self
            .transactions
            .iter_mut()
            .find(|tx| tx.id == id)
            .expect("checked transaction");
        let Some(next) = tx.revision.checked_add(1) else {
            return vec![];
        };
        let Some(Action::Send { peer, bytes }) =
            local(&tx.original, tx.source, 503, "Service Unavailable")
        else {
            return vec![];
        };
        tx.operation_deadline = None;
        tx.last_status = Some(503);
        tx.cached = Some(bytes.clone());
        tx.deadline = now.saturating_add(LIFETIME);
        tx.server_retransmit = (!tx.source_reliable).then_some(now.saturating_add(T1));
        tx.revision = next;
        vec![Action::Send { peer, bytes }]
    }
    /// Commit local busy only if the original wait still owns the transaction.
    pub fn decline_parked_invite(
        &mut self,
        id: TransactionId,
        revision: u64,
        now: u64,
    ) -> Vec<Action> {
        if !self.parked_invite_pending(id, revision, now) {
            return vec![];
        }
        let tx = self
            .transactions
            .iter_mut()
            .find(|tx| tx.id == id)
            .expect("checked transaction");
        let Some(next) = tx.revision.checked_add(1) else {
            return vec![];
        };
        let Some(Action::Send { peer, bytes }) = local(&tx.original, tx.source, 486, "Busy Here")
        else {
            return vec![];
        };
        tx.operation_deadline = None;
        tx.last_status = Some(486);
        tx.cached = Some(bytes.clone());
        tx.deadline = now.saturating_add(LIFETIME);
        tx.server_retransmit = (!tx.source_reliable).then_some(now.saturating_add(T1));
        tx.revision = next;
        vec![Action::Send { peer, bytes }]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;
    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }
    fn invite() -> Message {
        Message::parse_datagram(b"INVITE sip:100@sip.lab.invalid SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:5061;branch=z9hG4bK-client\r\nFrom: <sip:a@client.invalid>;tag=caller\r\nTo: <sip:100@sip.lab.invalid>\r\nCall-ID: park-test\r\nCSeq: 1 INVITE\r\nMax-Forwards: 70\r\nContact: <sip:a@client.invalid>\r\nContent-Length: 0\r\n\r\n", &ParseLimits::default()).unwrap()
    }
    fn engine() -> Engine {
        Engine::new(Config {
            advertised: addr("127.0.0.1:5060"),
            trusted_ingress: addr("127.0.0.1:5061"),
            upstream: addr("127.0.0.1:5070"),
            alternate: None,
            domain: "sip.lab.invalid".into(),
            target_domain: "asterisk-a.invalid".into(),
            max_transactions: 8,
        })
    }
    fn endpoint() -> flow::Endpoint {
        flow::Endpoint::Reliable {
            peer: addr("127.0.0.1:50000"),
            transport: flow::ReliableTransport::Ws,
            id: flow::FlowId::new(7).unwrap(),
        }
    }
    fn sent(action: &Action) -> Message {
        let Action::Send { bytes, .. } = action else {
            panic!("send")
        };
        Message::parse_datagram(bytes, &ParseLimits::default()).unwrap()
    }
    fn parked(engine: &mut Engine) -> (TransactionId, u64) {
        let initial = engine.receive(invite(), addr("127.0.0.1:5061"), 0);
        let (id, revision) = initial
            .actions
            .iter()
            .find_map(|a| {
                if let Action::Route { id, revision, .. } = a {
                    Some((*id, *revision))
                } else {
                    None
                }
            })
            .unwrap();
        let parked = engine.park_invite(id, revision, 1).unwrap();
        assert_eq!(parked.deadline, 30_001);
        let ringing = sent(&parked.actions[0]);
        assert!(ringing.transaction_fields().unwrap().to_tag.is_some());
        assert_eq!(
            sent(&engine.receive(invite(), addr("127.0.0.1:5061"), 2).actions[0]),
            ringing
        );
        (id, parked.revision)
    }
    #[test]
    fn one_branch_and_cancel_waits_for_remote_provisional() {
        let mut engine = engine();
        let (id, rev) = parked(&mut engine);
        let actions = engine.claim_parked_invite(
            id,
            rev,
            endpoint(),
            "sip:100@client.invalid;transport=ws",
            3,
        );
        assert_eq!(actions.len(), 1);
        let outbound = sent(&actions[0]);
        assert!(
            engine
                .claim_parked_invite(
                    id,
                    rev,
                    endpoint(),
                    "sip:100@client.invalid;transport=ws",
                    4
                )
                .is_empty()
        );
        let cancelled =
            engine.receive(invite().derive_cancel().unwrap(), addr("127.0.0.1:5061"), 4);
        assert_eq!(cancelled.actions.len(), 1); // only 200 to CANCEL until remote provisional
        let response = Message::parse_datagram(
            &outbound.local_response(180, "Ringing").unwrap(),
            &ParseLimits::default(),
        )
        .unwrap();
        let outcome = engine.receive_endpoint(response, endpoint(), 5);
        assert!(outcome.actions.iter().any(|a| matches!(sent(a).start_line(), StartLine::Request { method, .. } if method == "CANCEL")));
    }
    #[test]
    fn confirmed_branch_response_reaches_the_original_pbx() {
        let mut e = engine();
        let (id, rev) = parked(&mut e);
        let branch = e.claim_parked_invite(
            id,
            rev,
            endpoint(),
            "sip:100@client.invalid;transport=ws",
            3,
        );
        let request = sent(&branch[0]);
        let raw = String::from_utf8(request.local_response(200, "OK").unwrap()).unwrap();
        let raw = raw.replace(
            "Content-Length:",
            "Contact: <sip:100@client.invalid;transport=ws>\r\nContent-Length:",
        );
        let response = Message::parse_datagram(raw.as_bytes(), &ParseLimits::default()).unwrap();
        let result = e.receive_endpoint(response, endpoint(), 4);
        assert_eq!(result.actions.len(), 1);
        let Action::Send { peer, .. } = &result.actions[0] else {
            panic!("response")
        };
        assert_eq!(*peer, addr("127.0.0.1:5061"));
        assert!(matches!(
            sent(&result.actions[0]).start_line(),
            StartLine::Response { status: 200, .. }
        ));
        assert!(
            e.claim_parked_invite(
                id,
                rev,
                endpoint(),
                "sip:100@client.invalid;transport=ws",
                5
            )
            .is_empty()
        );
    }
    #[test]
    fn cancel_timeout_and_decline_prevent_late_branch() {
        let mut e = engine();
        let (id, rev) = parked(&mut e);
        let result = e.receive(
            invite().derive_cancel().unwrap(),
            addr("127.0.0.1:5061"),
            10,
        );
        assert_eq!(result.actions.len(), 2);
        assert!(
            e.claim_parked_invite(
                id,
                rev,
                endpoint(),
                "sip:100@client.invalid;transport=ws",
                11
            )
            .is_empty()
        );
        let mut e = engine();
        let (id, rev) = parked(&mut e);
        assert!(!e.tick(30_001).is_empty());
        assert!(
            e.claim_parked_invite(
                id,
                rev,
                endpoint(),
                "sip:100@client.invalid;transport=ws",
                30_001
            )
            .is_empty()
        );
        let mut e = engine();
        let (id, rev) = parked(&mut e);
        assert_eq!(e.decline_parked_invite(id, rev, 10).len(), 1);
        assert!(
            e.claim_parked_invite(
                id,
                rev,
                endpoint(),
                "sip:100@client.invalid;transport=ws",
                11
            )
            .is_empty()
        );
    }
}
