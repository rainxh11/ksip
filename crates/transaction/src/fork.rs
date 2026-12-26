//! Two-branch aggregation state for the isolated lab router.
use super::*;

pub(crate) struct ForkGroup {
    pub primary: TransactionId,
    pub alternate: TransactionId,
    pub parallel: bool,
    pub alternate_started: bool,
    pub cancelled: bool,
    pub accepted: bool,
    pub complete: bool,
    pub cached: Option<Vec<u8>>,
    pub uri: String,
    pub candidates: Vec<(TransactionId, u16, Vec<u8>)>,
    pub expires: u64,
}
impl ForkGroup {
    pub fn contains(&self, id: TransactionId) -> bool {
        self.primary == id || self.alternate == id
    }
    pub fn terminal(&self, id: TransactionId) -> bool {
        self.candidates.iter().any(|(branch, _, _)| *branch == id)
    }
    pub fn best(&self) -> Option<&(TransactionId, u16, Vec<u8>)> {
        self.candidates.iter().min_by_key(|(_, status, _)| {
            if *status >= 600 {
                (0, *status)
            } else {
                (status / 100, *status)
            }
        })
    }
}
impl Engine {
    pub(super) fn fork_start(
        &mut self,
        id: TransactionId,
        revision: u64,
        uri: String,
        parallel: bool,
        now: u64,
    ) -> Vec<Action> {
        if self.media_enabled {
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

    // Production admission currently excludes media. This implementation can
    // stage branch offers without exposing a partially reserved fork group.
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
        let mut actions =
            self.complete_route(id, revision, RouteDecision::Relay { uri: uri.clone() }, now);
        if actions
            .iter()
            .all(|a| !matches!(a, Action::Send { peer, .. } if Some(*peer) == self.config.upstream)
                && !matches!(a, Action::Media(work) if self.media_enabled && work.phase == MediaPhase::Offer))
        {
            return actions;
        }
        self.next_id += 1;
        let sibling = Transaction {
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
            last_status: None,
            deadline: now.saturating_add(LIFETIME),
            retransmit: (parallel && !self.media_enabled).then_some(now.saturating_add(T1)),
            interval: T1,
            cancel_pending: false,
            cancel_sent: false,
            cancel_message: None,
            cancel_retransmit: None,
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
        self.transactions.push(sibling);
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
            cancelled: false,
            accepted: false,
            complete: false,
            cached,
            uri,
            candidates: vec![],
            expires: now.saturating_add(2 * TIMER_C + 3 * LIFETIME),
        });
        actions
    }
    fn fork_launch_alternate(&mut self, index: usize, now: u64, actions: &mut Vec<Action>) {
        let id = self.forks[index].alternate;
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
        let sibling = self.forks[index].alternate;
        if self.forks[index].alternate_started
            && let Some(tx) = self
                .transactions
                .iter_mut()
                .find(|t| t.id == sibling && t.last_status.is_none_or(|s| s < 200))
        {
            tx.cancel_pending = true;
            if tx.last_status.is_some_and(|s| (100..200).contains(&s)) {
                start_cancel(tx, now, actions);
            }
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
        if let Some(tx) = self
            .transactions
            .iter_mut()
            .find(|t| t.id == other && t.last_status.is_none_or(|s| s < 200))
        {
            tx.cancel_pending = true;
            if tx.last_status.is_some_and(|s| (100..200).contains(&s)) {
                start_cancel(tx, now, actions);
            }
        }
    }
    pub(super) fn fork_response(
        &mut self,
        id: TransactionId,
        status: u16,
        mut outcome: Outcome,
        now: u64,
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
            }
            return outcome;
        }
        let Some(bytes) = outcome.actions.iter().find_map(|a| match a {
            Action::Send { peer, bytes } if *peer == source => Some(bytes.clone()),
            _ => None,
        }) else {
            return outcome;
        };
        if status < 300 {
            self.forks[index].accepted = true;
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
        self.forks[index].candidates.push((id, status, bytes));
        if let Some(tx) = self.transactions.iter_mut().find(|t| t.id == id) {
            tx.server_retransmit = None;
            tx.deadline = self.forks[index].expires;
        }
        if status >= 600 {
            self.cancel_other(index, id, now, &mut outcome.actions);
        }
        if !self.forks[index].parallel
            && id == self.forks[index].primary
            && status == 503
            && !self.forks[index].cancelled
            && !self.forks[index].accepted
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
                && let Some((_, _, response)) = self.forks[index].best().cloned()
            {
                self.forks[index].cached = Some(response.clone());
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
                self.transactions.retain(|t| t.id != dormant);
            }
        }
    }
}
