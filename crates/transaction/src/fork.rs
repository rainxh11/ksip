//! Two-branch aggregation state for the isolated lab router.
use super::*;

pub(crate) struct ForkGroup {
    pub primary: TransactionId,
    pub alternate: TransactionId,
    pub parallel: bool,
    pub alternate_started: bool,
    pub redirect_user: Option<String>,
    consumed_primary: bool,
    pub cancelled: bool,
    pub accepted: bool,
    pub complete: bool,
    pub cached: Option<Vec<u8>>,
    provisional_owner: Option<TransactionId>,
    pub uri: String,
    pub candidates: Vec<(TransactionId, u16, Vec<u8>)>,
    pub expires: u64,
}
impl ForkGroup {
    pub fn contains(&self, id: TransactionId) -> bool {
        self.primary == id || self.alternate == id
    }
    pub fn terminal(&self, id: TransactionId) -> bool {
        (id == self.primary && self.consumed_primary)
            || self.candidates.iter().any(|(branch, _, _)| *branch == id)
    }
    // RFC 3261 §16.7 steps 6 and 7. Prefer a global refusal, then the
    // lowest class. Within 4xx prefer responses that guide resubmission;
    // within 5xx prefer an alternative to upstream 503.
    // Retain branch caches unchanged for downstream ACK matching.
    fn negative_final(&self) -> Option<Vec<u8>> {
        let (selected, status, bytes) = self.candidates.iter().min_by_key(|(_, status, _)| {
            let class = if *status >= 600 { 0 } else { status / 100 };
            let actionable = matches!(status, 401 | 407 | 415 | 420 | 484);
            (class, !actionable, *status == 503, *status)
        })?;
        if !matches!(status, 401 | 407) {
            return Some(bytes.clone());
        }
        let limits = ParseLimits::default();
        let mut response = Message::parse_datagram(bytes, &limits).ok()?;
        for (branch, code, other) in &self.candidates {
            if branch != selected && matches!(code, 401 | 407) {
                let other = Message::parse_datagram(other, &limits).ok()?;
                response = response.with_additional_challenges(&other, &limits).ok()?;
            }
        }
        Some(response.serialize())
    }
}

fn fence_unsent_offer(tx: &mut Transaction, now: u64, actions: &mut Vec<Action>) -> Option<Action> {
    if !tx
        .media_pending
        .as_ref()
        .is_some_and(|pending| pending.phase == MediaPhase::Offer)
    {
        return None;
    }
    tx.revision = tx.revision.saturating_add(1);
    tx.media_pending = None;
    tx.forwarded = None;
    if !tx.media_deleted
        && let Some(Action::Media(mut cleanup)) =
            media_work(tx, MediaPhase::Delete, &tx.original, tx.source)
    {
        tx.media_deleted = true;
        cleanup.seal_branch = true;
        actions.push(Action::Media(cleanup));
    }
    let Action::Send { peer, bytes } = local(&tx.original, tx.source, 487, "Request Terminated")?
    else {
        return None;
    };
    tx.cached = Some(bytes.clone());
    tx.last_status = Some(487);
    tx.deadline = now.saturating_add(LIFETIME);
    tx.retransmit = None;
    Some(Action::Send { peer, bytes })
}
impl Engine {
    /// Whether a claimed parked branch can still accept one additional branch.
    /// The owner must also check its own deferred deadline and registrar proof.
    pub fn parked_append_pending(&self, id: TransactionId, now: u64) -> bool {
        !self.media_enabled
            && self.config.alternate.is_none()
            && !self.forks.iter().any(|group| group.contains(id))
            && self.transactions.iter().any(|tx| {
                tx.id == id
                    && tx.key.method == "INVITE"
                    && tx.operation_attempted
                    && tx.relay_attempted
                    && tx.operation_deadline.is_none()
                    && tx.forwarded.is_some()
                    && tx.last_status.is_none_or(|status| status < 200)
                    && !tx.cancel_pending
                    && !tx.cancel_sent
                    && !tx.timed_out
                    && !tx.timer_c_cancelled
                    && !tx.reserved
                    && now < tx.deadline
                    && tx.destination_endpoint.is_some_and(|endpoint| {
                        matches!(
                            endpoint,
                            flow::Endpoint::Reliable {
                                transport: flow::ReliableTransport::Ws
                                    | flow::ReliableTransport::Wss,
                                ..
                            }
                        ) && self.reliable_endpoints.contains(&endpoint)
                            && !self.disconnected_endpoints.contains(&endpoint)
                    })
            })
    }

    /// Recover the original PBX headers for a committed direct WS fork.
    /// These transactions have no deferred operation or parked fingerprint.
    pub fn live_fork_original(&self, id: TransactionId) -> Option<Message> {
        self.transactions
            .iter()
            .find(|tx| {
                tx.id == id
                    && tx.key.method == "INVITE"
                    && tx.relay_attempted
                    && !tx.operation_attempted
                    && tx.forwarded.is_some()
                    && Some(tx.source) == self.config.trusted_ingress
                    && matches!(
                        tx.destination_endpoint,
                        Some(flow::Endpoint::Reliable {
                            transport: flow::ReliableTransport::Ws | flow::ReliableTransport::Wss,
                            ..
                        })
                    )
            })
            .map(|tx| tx.original.clone())
    }

    /// Atomically append one host-authorized registered WS contact. The owner
    /// must synchronously recheck the binding, flow and deferred wait deadline.
    #[allow(clippy::too_many_arguments)]
    pub fn append_parked_branch(
        &mut self,
        id: TransactionId,
        endpoint: flow::Endpoint,
        contact: &str,
        qualified_user: &str,
        mobile_user: &str,
        primary_advertised: SocketAddr,
        ws_advertised: SocketAddr,
        now: u64,
    ) -> Vec<Action> {
        if !self.parked_append_pending(id, now)
            || self.transactions.len() >= self.config.max_transactions
            || !ksip_sip::valid_uri(contact, "INVITE")
            || self.disconnected_endpoints.contains(&endpoint)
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
            || self
                .reliable_endpoints
                .iter()
                .any(|e| (e.peer() == peer || e.flow() == Some(flow_id)) && *e != endpoint)
            || (!self.reliable_endpoints.contains(&endpoint)
                && (self.reliable_endpoints.len() >= 128 || self.references_peer(peer)))
        {
            return vec![];
        }
        let Some(next_id) = self.next_id.checked_add(1) else {
            return vec![];
        };
        let Some(primary) = self.transactions.iter().find(|tx| tx.id == id) else {
            return vec![];
        };
        let Some(primary_endpoint) = primary.destination_endpoint else {
            return vec![];
        };
        if primary_endpoint.peer() == peer || primary_endpoint.flow() == Some(flow_id) {
            return vec![];
        }
        let Some(forwarded) = primary.forwarded.as_ref() else {
            return vec![];
        };
        let StartLine::Request {
            uri: first_contact, ..
        } = forwarded.start_line()
        else {
            return vec![];
        };
        if first_contact == contact {
            return vec![];
        }
        // Verify the stored primary against its own listener. A WSS sibling
        // can use a different address from an existing WS branch.
        let route = self.proxy_uri();
        let Ok(first_wire) = primary.original.forward_request_on(
            &self.config.advertised.to_string(),
            &primary.branch,
            Some(first_contact),
            Some(&route),
            primary_endpoint.via_transport(),
        ) else {
            return vec![];
        };
        if parked_native::mapped_parked_message(
            &first_wire,
            primary_endpoint,
            qualified_user,
            mobile_user,
            primary_advertised,
            self.config.advertised,
        )
        .as_ref()
            != Some(forwarded)
        {
            return vec![];
        }
        let Some(revision) = primary.revision.checked_add(1) else {
            return vec![];
        };
        let sibling_id = TransactionId(self.next_id);
        let branch = self.branch(sibling_id);
        let Ok(wire) = primary.original.forward_request_on(
            &self.config.advertised.to_string(),
            &branch,
            Some(contact),
            Some(&route),
            endpoint.via_transport(),
        ) else {
            return vec![];
        };
        let Some(message) = parked_native::mapped_parked_message(
            &wire,
            endpoint,
            qualified_user,
            mobile_user,
            ws_advertised,
            self.config.advertised,
        ) else {
            return vec![];
        };
        let (sibling, group) = Self::ws_sibling(
            primary, sibling_id, endpoint, contact, branch, &message, now,
        );
        // All fallible staging precedes this serialized state transition.
        self.next_id = next_id;
        if !self.reliable_endpoints.contains(&endpoint) {
            self.reliable_endpoints.push(endpoint);
        }
        self.transactions
            .iter_mut()
            .find(|tx| tx.id == id)
            .expect("staged primary")
            .revision = revision;
        self.transactions.push(super::slot::Slot::new(sibling));
        self.forks.push(group);
        vec![send(peer, &message)]
    }

    /// Commit two distinct, host-authorized live WS contacts as one fork.
    /// The caller must recheck authorization, registrar bindings and flow liveness
    /// synchronously before calling and dispatch actions only after this returns.
    #[allow(clippy::too_many_arguments)]
    pub fn fork_live_invite(
        &mut self,
        id: TransactionId,
        revision: u64,
        qualified_user: &str,
        mobile_user: &str,
        legs: [(flow::Endpoint, &str, SocketAddr); 2],
        now: u64,
    ) -> Vec<Action> {
        if self.media_enabled
            || self.config.alternate.is_some()
            || self.transactions.len() >= self.config.max_transactions
            || self.forks.iter().any(|group| group.contains(id))
            || legs[0].1 == legs[1].1
            || legs[0].0.peer() == legs[1].0.peer()
            || legs[0].0.flow() == legs[1].0.flow()
        {
            return vec![];
        }
        let Some(next_id) = self.next_id.checked_add(1) else {
            return vec![];
        };
        let Some(primary) = self.transactions.iter().find(|tx| {
            tx.id == id
                && tx.revision == revision
                && tx.key.method == "INVITE"
                && Some(tx.source) == self.config.trusted_ingress
                && tx.admission.is_none()
                && tx.forwarded.is_none()
                && tx.last_status.is_none()
                && tx.operation_deadline.is_none()
                && !tx.operation_attempted
                && !tx.relay_attempted
                && !tx.cancel_pending
                && !tx.cancel_sent
                && !tx.timed_out
                && !tx.timer_c_cancelled
                && !tx.reserved
                && now < tx.deadline
        }) else {
            return vec![];
        };
        let Some(next_revision) = revision.checked_add(1) else {
            return vec![];
        };
        let new_endpoints = legs
            .iter()
            .filter(|(endpoint, _, _)| !self.reliable_endpoints.contains(endpoint))
            .count();
        if self.reliable_endpoints.len().saturating_add(new_endpoints) > 128 {
            return vec![];
        }
        let sibling_id = TransactionId(self.next_id);
        let branch = self.branch(sibling_id);
        let route = self.proxy_uri();
        let mut messages = Vec::with_capacity(2);
        for (index, (endpoint, contact, advertised)) in legs.iter().enumerate() {
            let flow::Endpoint::Reliable {
                peer,
                transport: flow::ReliableTransport::Ws | flow::ReliableTransport::Wss,
                id: flow_id,
            } = *endpoint
            else {
                return vec![];
            };
            if !ksip_sip::valid_uri(contact, "INVITE")
                || peer.port() == 0
                || peer == self.config.advertised
                || Some(peer) == self.config.trusted_ingress
                || self.disconnected_endpoints.contains(endpoint)
                || self
                    .reliable_endpoints
                    .iter()
                    .any(|e| (e.peer() == peer || e.flow() == Some(flow_id)) && *e != *endpoint)
                || (!self.reliable_endpoints.contains(endpoint) && self.references_peer(peer))
            {
                return vec![];
            }
            let branch_name = if index == 0 { &primary.branch } else { &branch };
            let Ok(wire) = primary.original.forward_request_on(
                &self.config.advertised.to_string(),
                branch_name,
                Some(contact),
                Some(&route),
                endpoint.via_transport(),
            ) else {
                return vec![];
            };
            let Some(message) = parked_native::mapped_parked_message(
                &wire,
                *endpoint,
                qualified_user,
                mobile_user,
                *advertised,
                self.config.advertised,
            ) else {
                return vec![];
            };
            messages.push(message);
        }
        let (endpoint, contact, _) = legs[1];
        let (sibling, group) = Self::ws_sibling(
            primary,
            sibling_id,
            endpoint,
            contact,
            branch,
            &messages[1],
            now,
        );
        self.next_id = next_id;
        for (endpoint, _, _) in legs {
            if !self.reliable_endpoints.contains(&endpoint) {
                self.reliable_endpoints.push(endpoint);
            }
        }
        let primary = self
            .transactions
            .iter_mut()
            .find(|tx| tx.id == id)
            .expect("staged primary");
        primary.destination = Some(legs[0].0.peer());
        primary.destination_endpoint = Some(legs[0].0);
        primary.forwarded = Some(messages[0].clone());
        primary.relay_attempted = true;
        primary.revision = next_revision;
        primary.retransmit = None;
        self.transactions.push(super::slot::Slot::new(sibling));
        self.forks.push(group);
        vec![
            send(legs[0].0.peer(), &messages[0]),
            send(legs[1].0.peer(), &messages[1]),
        ]
    }

    // Immediate and registration-triggered forks share the same sibling
    // transaction, timers and response aggregation. A ringing primary keeps
    // ownership of its provisional response when the second branch joins.
    fn ws_sibling(
        primary: &Transaction,
        sibling_id: TransactionId,
        endpoint: flow::Endpoint,
        contact: &str,
        branch: String,
        message: &Message,
        now: u64,
    ) -> (Transaction, ForkGroup) {
        let id = primary.id;
        let peer = endpoint.peer();
        let sibling = Transaction {
            consultation: crate::consultation::Binding::Ordinary,
            id: sibling_id,
            generation: primary.generation,
            revision: 1,
            key: primary.key.clone(),
            original: primary.original.clone(),
            source: primary.source,
            source_endpoint: primary.source_endpoint,
            source_reliable: primary.source_reliable,
            destination: Some(peer),
            destination_endpoint: Some(endpoint),
            admission: None,
            received_proof: None,
            branch,
            forwarded: Some(message.clone()),
            digest: None,
            cached: None,
            downstream_503: None,
            last_status: None,
            deadline: primary.deadline,
            retransmit: None,
            interval: T1,
            cancel_pending: false,
            cancel_sent: false,
            cancel_message: None,
            cancel_retransmit: None,
            cancel_deadline: None,
            cancel_invite_deadline: None,
            cancel_interval: T1,
            server_retransmit: None,
            server_interval: T1,
            timed_out: false,
            timer_c_cancelled: false,
            reserved: false,
            refresh: None,
            access_update: None,
            early_access_update_cseq: 0,
            early_access_tag: None,
            early_access_ambiguous: false,
            recovery_attempted: false,
            relay_attempted: true,
            operation_attempted: false,
            operation_deadline: None,
            media_pending: None,
            media_offered: false,
            media_failed: false,
            media_cleanup_at: None,
            media_deleted: false,
            media_to_tag: None,
            delayed: None,
            fork_answers: Vec::new(),
        };
        let group = ForkGroup {
            primary: id,
            alternate: sibling_id,
            parallel: true,
            alternate_started: true,
            redirect_user: None,
            consumed_primary: false,
            cancelled: false,
            accepted: false,
            complete: false,
            cached: primary.cached.clone(),
            provisional_owner: primary.last_status.map(|_| id),
            uri: contact.to_owned(),
            candidates: Vec::new(),
            expires: now.saturating_add(2 * TIMER_C + 3 * LIFETIME),
        };
        (sibling, group)
    }

    pub(super) fn redirect_start(
        &mut self,
        id: TransactionId,
        revision: u64,
        uri: String,
        now: u64,
    ) -> Vec<Action> {
        if self.forks.iter().any(|group| group.contains(id)) {
            return vec![];
        }
        let user = self
            .transactions
            .iter()
            .find(|tx| tx.id == id && tx.key.method == "INVITE")
            .and_then(|tx| match tx.original.start_line() {
                StartLine::Request { uri, .. } => user_for(uri, &self.config.domain, &[]),
                _ => None,
            })
            .map(str::to_owned);
        let Some(user) = user else {
            return self.complete_route(
                id,
                revision,
                RouteDecision::Reply {
                    status: 403,
                    reason: "Forbidden".into(),
                },
                now,
            );
        };
        let alternate = self.config.alternate;
        let actions = self.fork_start(id, revision, uri, false, now);
        if let (Some(group), Some(alternate)) =
            (self.forks.iter_mut().find(|g| g.primary == id), alternate)
        {
            group.uri = format!("sip:{user}@{alternate}");
            group.redirect_user = Some(user);
        }
        actions
    }

    pub(super) fn fork_start(
        &mut self,
        id: TransactionId,
        revision: u64,
        uri: String,
        parallel: bool,
        now: u64,
    ) -> Vec<Action> {
        if self.media_enabled && !self.fork_media_enabled {
            return self.complete_route(
                id,
                revision,
                RouteDecision::Reply {
                    status: 403,
                    reason: "Forbidden".into(),
                },
                now,
            );
        }
        self.fork_start_admitted(id, revision, uri, parallel, now)
    }

    // Stage branch offers without exposing a partially reserved fork group.
    pub(super) fn fork_start_admitted(
        &mut self,
        id: TransactionId,
        revision: u64,
        uri: String,
        parallel: bool,
        now: u64,
    ) -> Vec<Action> {
        let Some(alternate) = self.config.alternate.filter(|p| {
            Some(*p) != self.config.upstream
                && Some(*p) != self.config.trusted_ingress
                && *p != self.config.advertised
                && p.port() != 0
        }) else {
            return self.complete_route(
                id,
                revision,
                RouteDecision::Reply {
                    status: 503,
                    reason: "Service Unavailable".into(),
                },
                now,
            );
        };
        if self.transactions.len() >= self.config.max_transactions || self.next_id == u64::MAX {
            return self.complete_route(
                id,
                revision,
                RouteDecision::Reply {
                    status: 503,
                    reason: "Service Unavailable".into(),
                },
                now,
            );
        }
        let id_count = if self.media_enabled {
            1 + fork_media_ownership::FORK_OPERATION_IDS
        } else {
            1
        };
        let Some(next_id) = self.next_id.checked_add(id_count) else {
            return self.complete_route(
                id,
                revision,
                RouteDecision::Reply {
                    status: 503,
                    reason: "Service Unavailable".into(),
                },
                now,
            );
        };
        let Some(primary) = self.transactions.iter().find(|t| {
            t.id == id
                && t.revision == revision
                && t.forwarded.is_none()
                && t.last_status.is_none()
                && t.operation_deadline.is_none()
                && now < t.deadline
        }) else {
            return vec![];
        };
        if self.media_enabled && primary.key.from_tag.is_none() {
            return self.complete_route(id, revision, RouteDecision::Failed, now);
        }
        let initial_user = match primary.original.start_line() {
            StartLine::Request { uri, .. } => {
                user_for(uri, &self.config.domain, &self.trusted_uri_users)
            }
            _ => None,
        };
        if primary.admission.is_some()
            || initial_user.is_none()
            || self
                .config
                .target_domain
                .as_ref()
                .and_then(|domain| user_for(&uri, domain, &self.trusted_uri_users))
                != initial_user
        {
            return self.complete_route(
                id,
                revision,
                RouteDecision::Reply {
                    status: 403,
                    reason: "Forbidden".into(),
                },
                now,
            );
        }
        let sibling_id = TransactionId(self.next_id);
        let branch = self.branch(sibling_id);
        let record_route = self.proxy_uri();
        let Ok(alternate_message) = primary.original.forward_request(
            &self.config.advertised.to_string(),
            &branch,
            Some(&uri),
            Some(&record_route),
        ) else {
            return self.complete_route(id, revision, RouteDecision::Failed, now);
        };
        let original = primary.original.clone();
        let key = primary.key.clone();
        let source = primary.source;
        let source_endpoint = primary.source_endpoint;
        let source_reliable = primary.source_reliable;
        let generation = primary.generation;
        let cached = primary.cached.clone();
        if self.media_enabled {
            let from_tag = key.from_tag.clone().expect("checked fork caller tag");
            let first = fork_media_ownership::Branch {
                parent: id,
                generation,
                call_id: key.call_id.clone(),
                from_tag: from_tag.clone(),
                relay_branch: primary.branch.clone(),
                source_ip: source.ip(),
            };
            let second = fork_media_ownership::Branch {
                parent: sibling_id,
                generation,
                call_id: key.call_id.clone(),
                from_tag,
                relay_branch: branch.clone(),
                source_ip: source.ip(),
            };
            if !self
                .fork_media_ownership
                .reserve_pair(first, second, sibling_id.0 + 1)
            {
                return self.complete_route(
                    id,
                    revision,
                    RouteDecision::Reply {
                        status: 503,
                        reason: "Service Unavailable".into(),
                    },
                    now,
                );
            }
            if !self.fork_media_ownership.mark_offer_started(id, generation)
                || (parallel
                    && !self
                        .fork_media_ownership
                        .mark_offer_started(sibling_id, generation))
            {
                self.fork_media_ownership
                    .rollback_pair(id, sibling_id, generation);
                return self.complete_route(id, revision, RouteDecision::Failed, now);
            }
        }
        let mut actions =
            self.complete_route(id, revision, RouteDecision::Relay { uri: uri.clone() }, now);
        if actions
            .iter()
            .all(|a| !matches!(a, Action::Send { peer, .. } if Some(*peer) == self.config.upstream)
                && !matches!(a, Action::Media(work) if self.media_enabled && work.phase == MediaPhase::Offer))
        {
            if self.media_enabled {
                self.fork_media_ownership.rollback_pair(id, sibling_id, generation);
            }
            return actions;
        }
        self.next_id = next_id;
        let sibling = Transaction {
            consultation: crate::consultation::Binding::Ordinary,
            id: sibling_id,
            generation,
            revision: 1,
            key,
            original,
            source,
            source_endpoint,
            source_reliable,
            destination: Some(alternate),
            destination_endpoint: Some(flow::Endpoint::Udp(alternate)),
            admission: None,
            received_proof: None,
            branch,
            forwarded: parallel.then_some(alternate_message.clone()),
            digest: None,
            cached: None,
            downstream_503: None,
            last_status: None,
            deadline: now.saturating_add(LIFETIME),
            retransmit: (parallel && !self.media_enabled).then_some(now.saturating_add(T1)),
            interval: T1,
            cancel_pending: false,
            cancel_sent: false,
            cancel_message: None,
            cancel_retransmit: None,
            cancel_deadline: None,
            cancel_invite_deadline: None,
            cancel_interval: T1,
            server_retransmit: None,
            server_interval: T1,
            timed_out: false,
            timer_c_cancelled: false,
            reserved: !parallel,
            refresh: None,
            access_update: None,
            early_access_update_cseq: 0,
            early_access_tag: None,
            early_access_ambiguous: false,
            recovery_attempted: false,
            relay_attempted: true,
            operation_attempted: false,
            operation_deadline: None,
            media_pending: (parallel && self.media_enabled).then_some(PendingMedia {
                phase: MediaPhase::Offer,
                message: alternate_message.clone(),
                peer: alternate,
                deadline: now.saturating_add(2000).min(now.saturating_add(LIFETIME)),
            }),
            media_offered: false,
            media_failed: false,
            media_cleanup_at: None,
            media_deleted: false,
            media_to_tag: None,
            delayed: None,
            fork_answers: Vec::new(),
        };
        let alternate_offer = if parallel && self.media_enabled {
            media_work(
                &sibling,
                MediaPhase::Offer,
                &sibling.original,
                sibling.source,
            )
        } else {
            None
        };
        self.transactions.push(super::slot::Slot::new(sibling));
        if parallel {
            if self.media_enabled {
                actions.push(alternate_offer.expect("validated fork offer identity"));
            } else {
                actions.push(send(alternate, &alternate_message));
            }
        }
        self.forks.push(ForkGroup {
            primary: id,
            alternate: sibling_id,
            parallel,
            alternate_started: parallel,
            redirect_user: None,
            consumed_primary: false,
            cancelled: false,
            accepted: false,
            complete: false,
            cached,
            provisional_owner: None,
            uri,
            candidates: vec![],
            expires: now.saturating_add(2 * TIMER_C + 3 * LIFETIME),
        });
        actions
    }
    fn fork_launch_alternate(&mut self, index: usize, now: u64, actions: &mut Vec<Action>) {
        let id = self.forks[index].alternate;
        if self.media_enabled {
            let Some(generation) = self
                .transactions
                .iter()
                .find(|tx| tx.id == id)
                .map(|tx| tx.generation)
            else {
                return;
            };
            if !self.fork_media_ownership.mark_offer_started(id, generation) {
                actions.push(Action::MediaFailure {
                    id,
                    revision: 0,
                    phase: MediaPhase::Offer,
                });
                return;
            }
        }
        let uri = self.forks[index].uri.clone();
        let route = self.proxy_uri();
        if let Some(tx) = self.transactions.iter_mut().find(|t| t.id == id)
            && let Ok(message) = tx.original.forward_request(
                &self.config.advertised.to_string(),
                &tx.branch,
                Some(&uri),
                Some(&route),
            )
        {
            tx.forwarded = Some(message.clone());
            tx.reserved = false;
            tx.deadline = now.saturating_add(LIFETIME);
            self.forks[index].alternate_started = true;
            if self.media_enabled {
                tx.revision = tx.revision.saturating_add(1);
                tx.media_pending = tx.destination.map(|peer| PendingMedia {
                    phase: MediaPhase::Offer,
                    message,
                    peer,
                    deadline: now.saturating_add(2000).min(tx.deadline),
                });
                if tx.media_pending.is_some() {
                    actions.push(
                        media_work(tx, MediaPhase::Offer, &tx.original, tx.source)
                            .expect("validated fork offer identity"),
                    );
                }
            } else if let Some(destination) = tx.destination {
                tx.retransmit = Some(now.saturating_add(T1));
                actions.push(send(destination, &message));
            }
        }
    }
    pub(super) fn fork_cancel(&mut self, id: TransactionId, now: u64, actions: &mut Vec<Action>) {
        let Some(index) = self.forks.iter().position(|g| g.primary == id) else {
            return;
        };
        self.forks[index].cancelled = true;
        if self.media_enabled {
            for action in actions.iter_mut() {
                if let Action::Media(work) = action
                    && work.id == id
                    && work.phase == MediaPhase::Delete
                {
                    work.seal_branch = true;
                }
            }
            // request() has prepared a local 487 for an unsent primary. Hold
            // it until all fork branches have reached their terminal state.
            if let Some(position) = actions.iter().position(|action| match action {
                Action::Send { bytes, .. } => {
                    Message::parse_datagram(bytes, &ksip_sip::ParseLimits::default())
                        .ok()
                        .is_some_and(|message| {
                            matches!(
                                message.start_line(),
                                StartLine::Response { status: 487, .. }
                            )
                        })
                }
                _ => false,
            }) {
                let response = actions.remove(position);
                actions.extend(
                    self.fork_response(id, 487, handled(vec![response]), now, false)
                        .actions,
                );
            }
        }
        let sibling = self.forks[index].alternate;
        let mut sibling_final = None;
        if self.forks[index].alternate_started
            && let Some(tx) = self
                .transactions
                .iter_mut()
                .find(|t| t.id == sibling && t.last_status.is_none_or(|s| s < 200))
        {
            tx.cancel_pending = true;
            if self.media_enabled
                && tx
                    .media_pending
                    .as_ref()
                    .is_some_and(|pending| pending.phase == MediaPhase::Offer)
            {
                sibling_final = fence_unsent_offer(tx, now, actions);
            } else if tx.last_status.is_some_and(|s| (100..200).contains(&s)) {
                start_cancel(tx, now, actions);
            }
        }
        if let Some(response) = sibling_final {
            actions.extend(
                self.fork_response(sibling, 487, handled(vec![response]), now, false)
                    .actions,
            );
        }
    }
    fn cancel_other(
        &mut self,
        index: usize,
        id: TransactionId,
        now: u64,
        actions: &mut Vec<Action>,
    ) {
        let group = &self.forks[index];
        let other = if id == group.primary {
            group.alternate
        } else {
            group.primary
        };
        if other == group.alternate && !group.alternate_started {
            return;
        }
        let mut other_final = None;
        if let Some(tx) = self
            .transactions
            .iter_mut()
            .find(|t| t.id == other && t.last_status.is_none_or(|s| s < 200))
        {
            tx.cancel_pending = true;
            if self.media_enabled
                && tx
                    .media_pending
                    .as_ref()
                    .is_some_and(|pending| pending.phase == MediaPhase::Offer)
            {
                other_final = fence_unsent_offer(tx, now, actions);
            } else if tx.last_status.is_some_and(|s| (100..200).contains(&s)) {
                start_cancel(tx, now, actions);
            }
        }
        if let Some(response) = other_final {
            actions.extend(
                self.fork_response(other, 487, handled(vec![response]), now, false)
                    .actions,
            );
        }
    }
    pub(super) fn fork_response(
        &mut self,
        id: TransactionId,
        status: u16,
        outcome: Outcome,
        now: u64,
        redirect_authorized: bool,
    ) -> Outcome {
        self.fork_response_inner(id, status, outcome, now, redirect_authorized, false)
    }
    pub(super) fn fork_response_matched(
        &mut self,
        id: TransactionId,
        status: u16,
        outcome: Outcome,
        now: u64,
        redirect_authorized: bool,
    ) -> Outcome {
        self.fork_response_inner(id, status, outcome, now, redirect_authorized, true)
    }
    fn fork_response_inner(
        &mut self,
        id: TransactionId,
        status: u16,
        mut outcome: Outcome,
        now: u64,
        redirect_authorized: bool,
        matched_response: bool,
    ) -> Outcome {
        let Some(index) = self.forks.iter().position(|g| g.contains(id)) else {
            return outcome;
        };
        let Some(tx) = self.transactions.iter().find(|t| t.id == id) else {
            return outcome;
        };
        let source = tx.source;
        if status < 200 {
            if self.forks[index].accepted || self.forks[index].complete {
                outcome
                    .actions
                    .retain(|a| !matches!(a, Action::Send { peer, .. } if *peer == source));
                return outcome;
            }
            if let Some(bytes) = outcome.actions.iter().find_map(|a| match a {
                Action::Send { peer, bytes } if *peer == source => Some(bytes.clone()),
                _ => None,
            }) {
                self.forks[index].cached = Some(bytes);
                self.forks[index].provisional_owner = Some(id);
            }
            return outcome;
        }
        // A sibling may still be ringing. Never replay a provisional SDP
        // for the branch whose relay address has just been torn down.
        if self.forks[index].provisional_owner == Some(id)
            && (status >= 300 || outcome.actions.iter().any(
                |action| matches!(action, Action::Media(work) if work.phase == MediaPhase::Delete)
            ))
        {
            self.forks[index].cached = None;
            self.forks[index].provisional_owner = None;
        }
        let Some(bytes) = outcome.actions.iter().find_map(|a| match a {
            Action::Send { peer, bytes } if *peer == source => Some(bytes.clone()),
            _ => None,
        }) else {
            return outcome;
        };
        if status < 300 {
            self.forks[index].accepted = true;
            self.forks[index].provisional_owner = None;
            self.forks[index].cached = Some(bytes.clone());
            if let Some(tx) = self
                .transactions
                .iter_mut()
                .find(|t| t.id == self.forks[index].primary)
            {
                tx.server_retransmit = None;
            }
            if !self.forks[index].terminal(id) {
                self.forks[index].candidates.push((id, status, bytes));
            }
            self.cancel_other(index, id, now, &mut outcome.actions);
            self.finish_fork_if_done(index, now, source, &mut outcome.actions);
            return outcome;
        }
        // Non-2xx final is ACKed by the branch logic, but is held until aggregation.
        outcome
            .actions
            .retain(|a| !matches!(a, Action::Send { peer, .. } if *peer == source));
        if self.forks[index].terminal(id) {
            return outcome;
        }
        let redirect_mode = self.forks[index].redirect_user.is_some();
        let consume_redirect = redirect_mode
            && id == self.forks[index].primary
            && status == 302
            && redirect_authorized
            && !self.forks[index].cancelled
            && !self.forks[index].accepted
            && !self.forks[index].complete
            && !self.forks[index].alternate_started;
        if consume_redirect {
            self.forks[index].consumed_primary = true;
        } else if redirect_mode && (300..400).contains(&status) {
            let (code, reason) = if self.forks[index].cancelled && id == self.forks[index].primary {
                (487, "Request Terminated")
            } else {
                (502, "Bad Gateway")
            };
            let Some(local) = self
                .transactions
                .iter()
                .find(|tx| tx.id == id)
                .and_then(|tx| tx.original.local_response(code, reason).ok())
            else {
                return outcome;
            };
            self.forks[index].candidates.push((id, code, local));
        } else {
            self.forks[index].candidates.push((id, status, bytes));
        }
        if let Some(tx) = self.transactions.iter_mut().find(|t| t.id == id) {
            tx.server_retransmit = None;
            tx.deadline = self.forks[index].expires;
        }
        if status >= 600 {
            self.cancel_other(index, id, now, &mut outcome.actions);
        }
        if consume_redirect
            || (!redirect_mode
                && !self.forks[index].parallel
                && id == self.forks[index].primary
                && (status == 503
                    || (self.serial_failure_retry
                        && matched_response
                        && matches!(status, 408 | 500)))
                && !self.forks[index].complete
                && !self.forks[index].alternate_started
                && !self.forks[index].cancelled
                && !self.forks[index].accepted)
        {
            self.fork_launch_alternate(index, now, &mut outcome.actions);
        }
        self.finish_fork_if_done(index, now, source, &mut outcome.actions);
        outcome
    }
    fn finish_fork_if_done(
        &mut self,
        index: usize,
        now: u64,
        source: SocketAddr,
        actions: &mut Vec<Action>,
    ) {
        if self.forks[index].complete {
            return;
        }
        let done = if self.forks[index].alternate_started {
            self.forks[index].terminal(self.forks[index].primary)
                && self.forks[index].terminal(self.forks[index].alternate)
        } else {
            self.forks[index].terminal(self.forks[index].primary)
        };
        if done {
            self.forks[index].complete = true;
            if !self.forks[index].accepted
                && let Some(response) = self.forks[index].negative_final().or_else(|| {
                    // A truncated challenge set can cause an incomplete credential
                    // retry. Generate one cacheable local failure instead.
                    self.transactions
                        .iter()
                        .find(|tx| tx.id == self.forks[index].primary)?
                        .original
                        .local_response(502, "Bad Gateway")
                        .ok()
                })
            {
                self.forks[index].cached = Some(response.clone());
                self.forks[index].provisional_owner = None;
                if let Some(tx) = self
                    .transactions
                    .iter_mut()
                    .find(|t| t.id == self.forks[index].primary)
                {
                    tx.server_retransmit = (!tx.source_reliable).then_some(now.saturating_add(T1));
                    tx.server_interval = T1;
                }
                actions.push(Action::Send {
                    peer: source,
                    bytes: response,
                });
            }
            for tx in self
                .transactions
                .iter_mut()
                .filter(|t| self.forks[index].contains(t.id))
            {
                tx.deadline = now.saturating_add(LIFETIME);
            }
            if !self.forks[index].alternate_started {
                let dormant = self.forks[index].alternate;
                if self.media_enabled
                    && let Some(generation) = self
                        .transactions
                        .iter()
                        .find(|tx| tx.id == dormant)
                        .map(|tx| tx.generation)
                {
                    self.fork_media_ownership
                        .discard_unstarted(dormant, generation);
                }
                self.transactions.retain(|t| t.id != dormant);
            }
        }
    }
}
