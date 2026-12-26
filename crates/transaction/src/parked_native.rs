//! Native parking of one not-yet-forwarded INVITE. All methods run under the
//! same exclusive Engine owner as receive, response and timer processing.
use super::*;

pub struct ParkedInvite {
    pub original: Message,
    pub revision: u64,
    pub deadline: u64,
    pub actions: Vec<Action>,
}

pub(super) fn mapped_parked_message(
    original: &Message,
    endpoint: flow::Endpoint,
    qualified_user: &str,
    mobile_user: &str,
    ws_advertised: SocketAddr,
    advertised: SocketAddr,
) -> Option<Message> {
    let flow::Endpoint::Reliable { transport, .. } = endpoint else {
        return None;
    };
    let transport_name = match transport {
        flow::ReliableTransport::Ws => "ws",
        flow::ReliableTransport::Wss => "wss",
        _ => return None,
    };
    if ws_advertised.port() == 0
        || mobile_user.is_empty()
        || mobile_user.len() > 128
        || !mobile_user
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.+".contains(&b))
        || !qualified_user
            .strip_prefix(mobile_user)
            .is_some_and(|suffix| suffix.starts_with('.') && suffix.len() > 1)
    {
        return None;
    }
    let StartLine::Request { method, uri } = original.start_line() else {
        return None;
    };
    if method != "INVITE" || !original.via_chain().is_ok_and(|v| v.len() == 2) {
        return None;
    }
    let mut wire = format!("{method} {uri} SIP/2.0\r\n").into_bytes();
    let mut to_count = 0;
    let mut contact_count = 0;
    let mut route_count = 0;
    for (name, value) in original.headers() {
        let replacement = if name.eq_ignore_ascii_case("to") || name.eq_ignore_ascii_case("t") {
            to_count += 1;
            let open = value.find('<')?;
            let close = value.find('>')?;
            if open >= close || value[close + 1..].contains(['<', '>']) {
                return None;
            }
            let old = &value[open + 1..close];
            let Ok(parsed) = ksip_sip::SipUri::parse(old) else {
                return None;
            };
            if parsed.scheme != "sip"
                || parsed.user != Some(qualified_user)
                || parsed.query.is_some()
                || parsed.parameters().next().is_some()
            {
                return None;
            }
            let (_, authority) = old.split_once('@')?;
            format!(
                "{}<sip:{mobile_user}@{authority}>{}",
                &value[..open],
                &value[close + 1..]
            )
        } else if name.eq_ignore_ascii_case("contact") || name.eq_ignore_ascii_case("m") {
            contact_count += 1;
            format!("<sip:{mobile_user}@{ws_advertised};transport={transport_name}>")
        } else if name.eq_ignore_ascii_case("record-route") {
            route_count += 1;
            if value.trim() != format!("<sip:{};lr>", advertised) {
                return None;
            }
            format!("<sip:{ws_advertised};transport={transport_name};lr>")
        } else {
            value.to_owned()
        };
        wire.extend_from_slice(name.as_bytes());
        wire.extend_from_slice(b": ");
        wire.extend_from_slice(replacement.as_bytes());
        wire.extend_from_slice(b"\r\n");
    }
    if to_count != 1 || contact_count != 1 || route_count != 1 {
        return None;
    }
    wire.extend_from_slice(b"\r\n");
    wire.extend_from_slice(original.body());
    let Ok(transformed) = Message::parse_datagram(&wire, &ParseLimits::default()) else {
        return None;
    };
    if transformed.via_chain().ok() != original.via_chain().ok() {
        return None;
    }
    Some(transformed)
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

    /// Before dispatching the newly committed WS branch, atomically replace only
    /// its host-owned To, Contact and local Record-Route. The caller supplies
    /// the exact configured mobile alias/WS listener, never guest-selected data.
    /// The original PBX request remains intact for native dialog target state.
    #[allow(clippy::too_many_arguments)]
    pub fn transform_parked_branch(
        &mut self,
        id: TransactionId,
        parked_revision: u64,
        endpoint: flow::Endpoint,
        qualified_user: &str,
        mobile_user: &str,
        ws_advertised: SocketAddr,
    ) -> Vec<Action> {
        let peer = endpoint.peer();
        let Some(next_revision) = parked_revision.checked_add(1) else {
            return vec![];
        };
        let Some(transformed_revision) = next_revision.checked_add(1) else {
            return vec![];
        };
        let Some(tx) = self.transactions.iter_mut().find(|tx| {
            tx.id == id
                && tx.revision == next_revision
                && tx.operation_attempted
                && tx.relay_attempted
                && tx.operation_deadline.is_none()
                && tx.destination_endpoint == Some(endpoint)
                && tx.last_status.is_none()
                && !tx.cancel_pending
        }) else {
            return vec![];
        };
        let Some(original) = tx.forwarded.as_ref() else {
            return vec![];
        };
        let Some(transformed) = mapped_parked_message(
            original,
            endpoint,
            qualified_user,
            mobile_user,
            ws_advertised,
            self.config.advertised,
        ) else {
            return vec![];
        };
        tx.forwarded = Some(transformed.clone());
        tx.revision = transformed_revision;
        vec![send(peer, &transformed)]
    }

    /// The branch was committed locally but no bytes were dispatched. On a
    /// boundary transformation failure, complete it locally without replay.
    pub fn abort_unsent_parked_branch(
        &mut self,
        id: TransactionId,
        parked_revision: u64,
        now: u64,
    ) -> Vec<Action> {
        let Some(next) = parked_revision.checked_add(1) else {
            return vec![];
        };
        let Some(tx) = self.transactions.iter_mut().find(|tx| {
            tx.id == id
                && tx.revision == next
                && tx.forwarded.is_some()
                && tx.last_status.is_none()
                && !tx.cancel_pending
                && tx.operation_attempted
        }) else {
            return vec![];
        };
        let Some(revision) = tx.revision.checked_add(1) else {
            return vec![];
        };
        let Some(Action::Send { peer, bytes }) =
            local(&tx.original, tx.source, 503, "Service Unavailable")
        else {
            return vec![];
        };
        tx.forwarded = None;
        tx.revision = revision;
        tx.cached = Some(bytes.clone());
        tx.last_status = Some(503);
        tx.deadline = now.saturating_add(LIFETIME);
        tx.server_retransmit = (!tx.source_reliable).then_some(now.saturating_add(T1));
        vec![Action::Send { peer, bytes }]
    }

    /// Read the native original while its transaction is retained.
    pub fn parked_original(&self, id: TransactionId) -> Option<Message> {
        self.transactions
            .iter()
            .find(|tx| tx.id == id && tx.operation_attempted)
            .map(|tx| tx.original.clone())
    }
    /// Abort an unpublished wait after local staging fails. No ringing action
    /// from `park_invite` may have been sent before this outcome is committed.
    pub fn abort_parked_invite(
        &mut self,
        id: TransactionId,
        revision: u64,
        now: u64,
    ) -> Vec<Action> {
        self.finish_parked_wait(id, revision, now, 503, "Service Unavailable")
    }
    /// Complete a published ringing wait when the wake attempt cannot proceed.
    /// The caller must have dispatched the parked 180 before invoking this.
    pub fn fail_parked_wake(
        &mut self,
        id: TransactionId,
        revision: u64,
        now: u64,
        no_targets: bool,
    ) -> Vec<Action> {
        let (status, reason) = if no_targets {
            (480, "Temporarily Unavailable")
        } else {
            (503, "Service Unavailable")
        };
        self.finish_parked_wait(id, revision, now, status, reason)
    }
    /// Commit local busy only if the original wait still owns the transaction.
    pub fn decline_parked_invite(
        &mut self,
        id: TransactionId,
        revision: u64,
        now: u64,
    ) -> Vec<Action> {
        self.finish_parked_wait(id, revision, now, 486, "Busy Here")
    }

    fn finish_parked_wait(
        &mut self,
        id: TransactionId,
        revision: u64,
        now: u64,
        status: u16,
        reason: &'static str,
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
        let Some(Action::Send { peer, bytes }) = local(&tx.original, tx.source, status, reason)
        else {
            return vec![];
        };
        tx.operation_deadline = None;
        tx.last_status = Some(status);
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
    fn transformed_parked(e: &mut Engine) -> TransactionId {
        let raw = String::from_utf8(invite().serialize())
            .unwrap()
            .replace("sip:100@sip.lab.invalid", "sip:m-test.t@sip.lab.invalid");
        let invite = Message::parse_datagram(raw.as_bytes(), &ParseLimits::default()).unwrap();
        assert!(e.authorize_uri_user("m-test.t"));
        let outcome = e.receive(invite, addr("127.0.0.1:5061"), 0);
        let (id, revision) = outcome
            .actions
            .iter()
            .find_map(|a| match a {
                Action::Route { id, revision, .. } => Some((*id, *revision)),
                _ => None,
            })
            .unwrap();
        let parked = e.park_invite(id, revision, 1).unwrap();
        assert_eq!(
            e.claim_parked_invite(
                id,
                parked.revision,
                endpoint(),
                "sip:m-test@first.invalid;transport=ws",
                2
            )
            .len(),
            1
        );
        assert_eq!(
            e.transform_parked_branch(
                id,
                parked.revision,
                endpoint(),
                "m-test.t",
                "m-test",
                addr("127.0.0.1:8080")
            )
            .len(),
            1
        );
        id
    }
    fn second_endpoint() -> flow::Endpoint {
        flow::Endpoint::Reliable {
            peer: addr("127.0.0.1:50001"),
            transport: flow::ReliableTransport::Wss,
            id: flow::FlowId::new(8).unwrap(),
        }
    }
    fn append(
        e: &mut Engine,
        id: TransactionId,
        endpoint: flow::Endpoint,
        contact: &str,
        qualified: &str,
        now: u64,
    ) -> Vec<Action> {
        e.append_parked_branch(
            id,
            endpoint,
            contact,
            qualified,
            "m-test",
            addr("127.0.0.1:8080"),
            addr("127.0.0.1:8080"),
            now,
        )
    }
    fn live_routing(e: &mut Engine) -> (TransactionId, u64) {
        let raw = String::from_utf8(invite().serialize())
            .unwrap()
            .replace("sip:100@sip.lab.invalid", "sip:m-test.t@sip.lab.invalid");
        assert!(e.authorize_uri_user("m-test.t"));
        e.receive(
            Message::parse_datagram(raw.as_bytes(), &ParseLimits::default()).unwrap(),
            addr("127.0.0.1:5061"),
            0,
        )
        .actions
        .iter()
        .find_map(|a| match a {
            Action::Route { id, revision, .. } => Some((*id, *revision)),
            _ => None,
        })
        .unwrap()
    }

    fn live_legs() -> [(flow::Endpoint, &'static str, SocketAddr); 2] {
        [
            (
                endpoint(),
                "sip:m-test@first.invalid;transport=ws",
                addr("127.0.0.1:8080"),
            ),
            (
                second_endpoint(),
                "sip:m-test@second.invalid;transport=wss",
                addr("127.0.0.1:8081"),
            ),
        ]
    }

    #[test]
    fn live_fork_commits_two_mapped_branches_in_order() {
        let mut e = engine();
        let (id, revision) = live_routing(&mut e);
        assert!(e.live_fork_original(id).is_none());
        let actions = e.fork_live_invite(id, revision, "m-test.t", "m-test", live_legs(), 1);
        assert!(e.live_fork_original(id).is_some());
        assert!(e.parked_original(id).is_none());
        assert_eq!(actions.len(), 2);
        let first = sent(&actions[0]);
        let second = sent(&actions[1]);
        assert!(matches!(&actions[0], Action::Send { peer, .. } if *peer == endpoint().peer()));
        assert!(
            matches!(&actions[1], Action::Send { peer, .. } if *peer == second_endpoint().peer())
        );
        assert!(
            matches!(first.start_line(), StartLine::Request { uri, .. } if uri == live_legs()[0].1)
        );
        assert!(
            matches!(second.start_line(), StartLine::Request { uri, .. } if uri == live_legs()[1].1)
        );
        assert_ne!(
            first.via_chain().unwrap()[0],
            second.via_chain().unwrap()[0]
        );
        assert_eq!(
            first.header_values("contact").next(),
            Some("<sip:m-test@127.0.0.1:8080;transport=ws>")
        );
        assert_eq!(
            second.header_values("contact").next(),
            Some("<sip:m-test@127.0.0.1:8081;transport=wss>")
        );
        assert_eq!(e.transactions.len(), 2);
        assert_eq!(e.transactions[0].revision, revision + 1);
        assert_eq!(e.transactions[0].generation, e.transactions[1].generation);
        assert_eq!(e.forks.len(), 1);
        assert!(e.forks[0].parallel && e.forks[0].alternate_started);
        assert!(
            e.fork_live_invite(id, revision, "m-test.t", "m-test", live_legs(), 2)
                .is_empty()
        );
    }

    #[test]
    fn live_fork_rejects_atomically_and_leaves_route_available() {
        let mut e = engine();
        let (id, revision) = live_routing(&mut e);
        let next_id = e.next_id;
        let deadline = e.transactions[0].deadline;
        let mut duplicate_flow = live_legs();
        duplicate_flow[1].0 = endpoint();
        let mut duplicate_contact = live_legs();
        duplicate_contact[1].1 = duplicate_contact[0].1;
        let mut invalid_listener = live_legs();
        invalid_listener[1].2 = addr("127.0.0.1:0");
        for (rev, qualified, legs, now) in [
            (revision + 1, "m-test.t", live_legs(), 1),
            (revision, "wrong.t", live_legs(), 1),
            (revision, "m-test.t", duplicate_flow, 1),
            (revision, "m-test.t", duplicate_contact, 1),
            (revision, "m-test.t", invalid_listener, 1),
            (revision, "m-test.t", live_legs(), deadline),
        ] {
            assert!(
                e.fork_live_invite(id, rev, qualified, "m-test", legs, now)
                    .is_empty()
            );
            assert_eq!(e.next_id, next_id);
            assert_eq!(e.transactions.len(), 1);
            assert_eq!(e.transactions[0].revision, revision);
            assert!(e.transactions[0].forwarded.is_none());
            assert!(e.forks.is_empty());
            assert!(!e.reliable_endpoints.contains(&endpoint()));
            assert!(!e.reliable_endpoints.contains(&second_endpoint()));
        }
        assert!(
            !e.complete_route(id, revision, RouteDecision::Failed, 1)
                .is_empty()
        );
    }

    #[test]
    fn append_stages_distinct_mapped_branch_and_preserves_primary() {
        let mut e = engine();
        let id = transformed_parked(&mut e);
        let primary = e.transactions.iter().find(|tx| tx.id == id).unwrap();
        let old_wire = primary.forwarded.clone().unwrap();
        let old_cache = primary.cached.clone();
        let old_deadline = primary.deadline;
        let actions = append(
            &mut e,
            id,
            second_endpoint(),
            "sip:m-test@second.invalid;transport=wss",
            "m-test.t",
            3,
        );
        assert_eq!(actions.len(), 1);
        let second = sent(&actions[0]);
        assert_ne!(
            second.via_chain().unwrap()[0],
            old_wire.via_chain().unwrap()[0]
        );
        assert_eq!(e.transactions.len(), 2);
        assert_eq!(e.transactions[0].forwarded.as_ref(), Some(&old_wire));
        assert_eq!(e.transactions[0].cached, old_cache);
        assert_eq!(e.transactions[0].deadline, old_deadline);
        assert_eq!(e.transactions[1].generation, e.transactions[0].generation);
        assert!(!e.parked_append_pending(id, 4));
    }
    #[test]
    fn append_rejects_invalid_admission_without_mutation() {
        let mut e = engine();
        let id = transformed_parked(&mut e);
        let revision = e.transactions[0].revision;
        let next_id = e.next_id;
        for (target, contact, qualified, now) in [
            (endpoint(), "sip:m-test@second.invalid", "m-test.t", 3),
            (
                second_endpoint(),
                "sip:m-test@first.invalid;transport=ws",
                "m-test.t",
                3,
            ),
            (second_endpoint(), "sip:m-test@second.invalid", "wrong.t", 3),
            (second_endpoint(), "bad\r\nvalue", "m-test.t", 3),
            (
                second_endpoint(),
                "sip:m-test@second.invalid",
                "m-test.t",
                e.transactions[0].deadline,
            ),
        ] {
            assert!(append(&mut e, id, target, contact, qualified, now).is_empty());
            assert_eq!(e.transactions.len(), 1);
            assert_eq!(e.forks.len(), 0);
            assert_eq!(e.next_id, next_id);
            assert_eq!(e.transactions[0].revision, revision);
            assert!(!e.reliable_endpoints.contains(&second_endpoint()));
        }
        e.transactions[0].cancel_pending = true;
        assert!(
            append(
                &mut e,
                id,
                second_endpoint(),
                "sip:m-test@second.invalid",
                "m-test.t",
                3
            )
            .is_empty()
        );
        assert_eq!(e.transactions[0].revision, revision);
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
    fn transformed_branch_is_native_cancel_source_and_preserves_vias() {
        let raw = String::from_utf8(invite().serialize())
            .unwrap()
            .replace("sip:100@sip.lab.invalid", "sip:m-test.t@sip.lab.invalid");
        let invite = Message::parse_datagram(raw.as_bytes(), &ParseLimits::default()).unwrap();
        let mut e = engine();
        assert!(e.authorize_uri_user("m-test.t"));
        let initial = e.receive(invite.clone(), addr("127.0.0.1:5061"), 0);
        let (id, rev) = initial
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
        let parked = e.park_invite(id, rev, 1).unwrap();
        assert_eq!(
            e.claim_parked_invite(
                id,
                parked.revision,
                endpoint(),
                "sip:m-test@client.invalid;transport=ws",
                2
            )
            .len(),
            1
        );
        let transformed = e.transform_parked_branch(
            id,
            parked.revision,
            endpoint(),
            "m-test.t",
            "m-test",
            addr("127.0.0.1:8080"),
        );
        assert_eq!(transformed.len(), 1);
        let sent_invite = sent(&transformed[0]);
        assert!(
            e.transform_parked_branch(
                id,
                parked.revision,
                endpoint(),
                "m-test.t",
                "m-test",
                addr("127.0.0.1:8080")
            )
            .is_empty()
        );
        assert!(
            e.abort_unsent_parked_branch(id, parked.revision, 2)
                .is_empty()
        );
        assert_eq!(sent_invite.via_chain().unwrap().len(), 2);
        assert!(
            sent_invite
                .header_values("to")
                .next()
                .unwrap()
                .contains("sip:m-test@sip.lab.invalid")
        );
        assert_eq!(
            sent_invite.header_values("contact").next().unwrap(),
            "<sip:m-test@127.0.0.1:8080;transport=ws>"
        );
        assert_eq!(e.parked_original(id).unwrap(), invite);
        let cancel_result = e.receive(invite.derive_cancel().unwrap(), addr("127.0.0.1:5061"), 3);
        assert_eq!(cancel_result.actions.len(), 1);
        let provisional = Message::parse_datagram(
            &sent_invite.local_response(180, "Ringing").unwrap(),
            &ParseLimits::default(),
        )
        .unwrap();
        let result = e.receive_endpoint(provisional, endpoint(), 4);
        let cancel = result
            .actions
            .iter()
            .map(sent)
            .find(
                |m| matches!(m.start_line(), StartLine::Request {method,..} if method == "CANCEL"),
            )
            .unwrap();
        assert_eq!(
            cancel.header_values("to").next(),
            sent_invite.header_values("to").next()
        );
        assert_eq!(
            cancel.via_chain().unwrap()[0],
            sent_invite.via_chain().unwrap()[0]
        );
        let final_response = Message::parse_datagram(
            &sent_invite
                .local_response(487, "Request Terminated")
                .unwrap(),
            &ParseLimits::default(),
        )
        .unwrap();
        let result = e.receive_endpoint(final_response, endpoint(), 5);
        let ack = result
            .actions
            .iter()
            .map(sent)
            .find(
                |m| matches!(m.start_line(), StartLine::Request { method, .. } if method == "ACK"),
            )
            .unwrap();
        assert!(
            ack.header_values("to")
                .next()
                .unwrap()
                .contains("<sip:m-test@sip.lab.invalid>")
        );
        assert_eq!(
            ack.via_chain().unwrap()[0],
            sent_invite.via_chain().unwrap()[0]
        );
    }
    fn established_parked() -> (Engine, Message, String) {
        let raw = String::from_utf8(invite().serialize())
            .unwrap()
            .replace("sip:100@sip.lab.invalid", "sip:m-test.t@sip.lab.invalid");
        let original = Message::parse_datagram(raw.as_bytes(), &ParseLimits::default()).unwrap();
        let mut e = engine();
        assert!(e.authorize_uri_user("m-test.t"));
        let incoming = e.receive(original.clone(), addr("127.0.0.1:5061"), 0);
        let (id, rev) = incoming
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
        let parked = e.park_invite(id, rev, 1).unwrap();
        assert_eq!(
            e.claim_parked_invite(
                id,
                parked.revision,
                endpoint(),
                "sip:m-test@client.invalid;transport=ws",
                2
            )
            .len(),
            1
        );
        let branch = e.transform_parked_branch(
            id,
            parked.revision,
            endpoint(),
            "m-test.t",
            "m-test",
            addr("127.0.0.1:8080"),
        );
        let branch = sent(&branch[0]);
        let raw = String::from_utf8(branch.local_response(200, "OK").unwrap())
            .unwrap()
            .replace(
                "Content-Length:",
                "Contact: <sip:m-test@client.invalid;transport=ws>\r\nContent-Length:",
            );
        let response = Message::parse_datagram(raw.as_bytes(), &ParseLimits::default()).unwrap();
        let tag = response
            .transaction_fields()
            .unwrap()
            .to_tag
            .unwrap()
            .to_owned();
        assert_eq!(e.receive_endpoint(response, endpoint(), 3).actions.len(), 1);
        (e, original, tag)
    }
    fn dialog_request(
        method: &str,
        uri: &str,
        from: &str,
        to: &str,
        seq: u32,
        transport: &str,
        branch: &str,
    ) -> Message {
        let text = format!(
            "{method} {uri} SIP/2.0\r\nVia: SIP/2.0/{transport} source.invalid;branch=z9hG4bK-{branch}\r\nFrom: {from}\r\nTo: {to}\r\nCall-ID: park-test\r\nCSeq: {seq} {method}\r\nRoute: <sip:127.0.0.1:5060;lr>\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n"
        );
        Message::parse_datagram(text.as_bytes(), &ParseLimits::default()).unwrap()
    }
    fn replace_uri(message: &Message, uri: &str) -> Message {
        let StartLine::Request { method, .. } = message.start_line() else {
            panic!("request")
        };
        let raw = message.serialize();
        let end = raw.windows(2).position(|x| x == b"\r\n").unwrap();
        let mut bytes = format!("{method} {uri} SIP/2.0\r\n").into_bytes();
        bytes.extend_from_slice(&raw[end + 2..]);
        Message::parse_datagram(&bytes, &ParseLimits::default()).unwrap()
    }
    #[test]
    fn parked_dialog_resolves_pbx_ack_and_bye_to_the_pinned_ws_target() {
        let (mut e, _, tag) = established_parked();
        let pbx = flow::Endpoint::Udp(addr("127.0.0.1:5061"));
        let alias = "sip:m-test.t@127.0.0.1:5060";
        let from = "<sip:a@client.invalid>;tag=caller";
        let to = format!("<sip:m-test@sip.lab.invalid>;tag={tag}");
        let ack = dialog_request("ACK", alias, from, &to, 1, "UDP", "ack");
        assert!(
            e.resolve_exposed_dialog_target(&ack, pbx, "sip:wrong@127.0.0.1:5060", 4)
                .is_none()
        );
        assert!(
            e.resolve_exposed_dialog_target(
                &ack,
                flow::Endpoint::Udp(addr("127.0.0.1:5099")),
                alias,
                4
            )
            .is_none()
        );
        let wrong_tag = dialog_request(
            "ACK",
            alias,
            from,
            "<sip:m-test@sip.lab.invalid>;tag=wrong",
            1,
            "UDP",
            "wrongtag",
        );
        assert!(
            e.resolve_exposed_dialog_target(&wrong_tag, pbx, alias, 4)
                .is_none()
        );
        let target = e
            .resolve_exposed_dialog_target(&ack, pbx, alias, 4)
            .unwrap();
        assert_eq!(target, "sip:m-test@client.invalid;transport=ws");
        assert_eq!(
            e.receive_endpoint(replace_uri(&ack, &target), pbx, 4)
                .actions
                .len(),
            1
        );
        let bye = dialog_request("BYE", alias, from, &to, 2, "UDP", "bye");
        let target = e
            .resolve_exposed_dialog_target(&bye, pbx, alias, 5)
            .unwrap();
        let out = e.receive_endpoint(replace_uri(&bye, &target), pbx, 5);
        assert_eq!(out.actions.len(), 1);
        let request = sent(&out.actions[0]);
        let response = Message::parse_datagram(
            &request.local_response(200, "OK").unwrap(),
            &ParseLimits::default(),
        )
        .unwrap();
        assert_eq!(e.receive_endpoint(response, endpoint(), 6).actions.len(), 1);
    }
    #[test]
    fn parked_dialog_resolves_ws_bye_to_original_pbx_contact() {
        let (mut e, _, tag) = established_parked();
        let alias = "sip:m-test@127.0.0.1:8080;transport=ws";
        let from = format!("<sip:m-test@sip.lab.invalid>;tag={tag}");
        let to = "<sip:a@client.invalid>;tag=caller";
        let bye = dialog_request("BYE", alias, &from, to, 2, "WS", "wsbye");
        let target = e
            .resolve_exposed_dialog_target(&bye, endpoint(), alias, 5)
            .unwrap();
        assert_eq!(target, "sip:a@client.invalid");
        let out = e.receive_endpoint(replace_uri(&bye, &target), endpoint(), 5);
        assert_eq!(out.actions.len(), 1);
        let request = sent(&out.actions[0]);
        let response = Message::parse_datagram(
            &request.local_response(200, "OK").unwrap(),
            &ParseLimits::default(),
        )
        .unwrap();
        assert_eq!(
            e.receive(response, addr("127.0.0.1:5061"), 6).actions.len(),
            1
        );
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
    fn failed_wake_is_cached_retransmitted_and_acknowledged() {
        for (no_targets, status) in [(true, 480), (false, 503)] {
            let mut e = engine();
            let (id, rev) = parked(&mut e);
            let ringing = sent(&e.receive(invite(), addr("127.0.0.1:5061"), 3).actions[0]);
            let result = e.fail_parked_wake(id, rev, 10, no_targets);
            assert_eq!(result.len(), 1);
            let final_response = sent(&result[0]);
            assert!(
                matches!(final_response.start_line(), StartLine::Response { status: s, .. } if *s == status)
            );
            assert_eq!(
                ringing.transaction_fields().unwrap().to_tag,
                final_response.transaction_fields().unwrap().to_tag
            );
            assert!(e.fail_parked_wake(id, rev, 11, no_targets).is_empty());
            assert_eq!(
                sent(&e.receive(invite(), addr("127.0.0.1:5061"), 12).actions[0]),
                final_response
            );
            assert_eq!(sent(&e.tick(10 + T1)[0]), final_response);
            let to = final_response.header_values("to").next().unwrap();
            let raw = String::from_utf8(invite().serialize())
                .unwrap()
                .replace("INVITE sip:", "ACK sip:")
                .replace("CSeq: 1 INVITE", "CSeq: 1 ACK")
                .replace("To: <sip:100@sip.lab.invalid>", &format!("To: {to}"));
            let ack = Message::parse_datagram(raw.as_bytes(), &ParseLimits::default()).unwrap();
            assert!(
                e.receive(ack, addr("127.0.0.1:5061"), 10 + T1 + 1)
                    .actions
                    .is_empty()
            );
            assert!(e.tick(10 + T1 + T2).is_empty());
        }
    }
    #[test]
    fn failed_wake_rejects_stale_cancelled_expired_and_claimed_waits() {
        let mut e = engine();
        let (id, rev) = parked(&mut e);
        assert!(e.fail_parked_wake(id, rev + 1, 3, true).is_empty());
        assert!(e.parked_invite_pending(id, rev, 3));
        e.receive(invite().derive_cancel().unwrap(), addr("127.0.0.1:5061"), 4);
        assert!(e.fail_parked_wake(id, rev, 5, true).is_empty());

        let mut e = engine();
        let (id, rev) = parked(&mut e);
        assert!(e.fail_parked_wake(id, rev, 30_001, true).is_empty());

        let mut e = engine();
        let (id, rev) = parked(&mut e);
        let branch = e.claim_parked_invite(
            id,
            rev,
            endpoint(),
            "sip:100@client.invalid;transport=ws",
            3,
        );
        assert_eq!(branch.len(), 1);
        let raw = String::from_utf8(sent(&branch[0]).local_response(200, "OK").unwrap())
            .unwrap()
            .replace(
                "Content-Length:",
                "Contact: <sip:100@client.invalid;transport=ws>\r\nContent-Length:",
            );
        let response = Message::parse_datagram(raw.as_bytes(), &ParseLimits::default()).unwrap();
        let success = e.receive_endpoint(response, endpoint(), 4);
        assert!(matches!(
            sent(&success.actions[0]).start_line(),
            StartLine::Response { status: 200, .. }
        ));
        assert!(e.fail_parked_wake(id, rev, 5, false).is_empty());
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
