//! Single-peer offerless INVITE. Only the relay direction reverses.
use super::*;
#[derive(Default)]
pub(super) struct Exchange {
    pub offer: Option<Message>,
    ack: Option<Message>,
    forwarded_ack: Option<Vec<u8>>,
}

impl Engine {
    /// Permit delayed offers for a single trusted UDP peer.
    pub fn enable_delayed_media(&mut self) -> bool {
        if self.media_enabled
            || self.cluster_hop.is_some()
            || !self.reliable_endpoints.is_empty()
            || !self.enable_media()
        {
            return false;
        }
        self.delayed_enabled = true;
        true
    }

    pub(super) fn delayed_dialog(
        &self,
        key: &Key,
        message: &Message,
        peer: SocketAddr,
        uri: &str,
    ) -> Option<usize> {
        let tag = message.transaction_fields().ok()?.to_tag?;
        self.dialogs.iter().position(|d| {
            d.delayed_media
                && d.call_id == key.call_id
                && ((peer == d.caller
                    && key.from_tag.as_ref() == Some(&d.caller_tag)
                    && tag == d.callee_tag
                    && uri == d.callee_target)
                    || (peer == d.peer
                        && key.from_tag.as_ref() == Some(&d.callee_tag)
                        && tag == d.caller_tag
                        && uri == d.caller_target))
        })
    }

    pub(super) fn delayed_ack(
        &mut self,
        index: usize,
        message: Message,
        key: Key,
        peer: SocketAddr,
        now: u64,
    ) -> Outcome {
        let d = &self.dialogs[index];
        if d.caller != peer || d.terminating() || now >= d.expires {
            return handled(Vec::new());
        }
        let proxy = self.proxy_uri();
        let branch = self.branch(TransactionId(self.next_id));
        let Some(tx) = self.transactions.iter_mut().find(|t| {
            t.id == d.media_id
                && t.generation == d.generation
                && t.key.cseq == key.cseq
                && t.key.from_tag == key.from_tag
                && now < t.deadline
                && !t.media_failed
                && t.media_pending.is_none()
                && t.cached.is_some()
        }) else {
            return handled(Vec::new());
        };
        let Some(state) = &tx.delayed else {
            return handled(Vec::new());
        };
        if let Some(original) = &state.ack {
            return handled(if original == &message {
                state
                    .forwarded_ack
                    .as_ref()
                    .map(|bytes| Action::Send {
                        peer: d.peer,
                        bytes: bytes.clone(),
                    })
                    .into_iter()
                    .collect()
            } else {
                Vec::new()
            });
        }
        if self.next_id == u64::MAX || message.with_sdp_body(message.body()).is_err() {
            return handled(Vec::new());
        }
        let Ok(route) = message.consume_loose_route(&proxy) else {
            return handled(Vec::new());
        };
        if route.header_values("route").next().is_some() {
            return handled(Vec::new());
        }
        let Ok(forwarded) = route.forward_request_on(
            &self.config.advertised.to_string(),
            &branch,
            None,
            None,
            tx.egress_via(),
        ) else {
            return handled(Vec::new());
        };
        self.next_id += 1;
        tx.delayed.as_mut().expect("delayed exchange").ack = Some(message);
        tx.revision = tx.revision.saturating_add(1);
        stage(tx, MediaPhase::Answer, forwarded, d.peer, now)
    }
}

pub(super) fn work(tx: &Transaction, pending: &PendingMedia) -> MediaWork {
    let offer = pending.phase == MediaPhase::Offer;
    MediaWork {
        id: tx.id,
        revision: tx.revision,
        generation: tx.generation,
        phase: pending.phase,
        call_id: tx.key.call_id.clone(),
        from_tag: tx.media_to_tag.clone().expect("tagged 2xx"),
        to_tag: if offer { None } else { tx.key.from_tag.clone() },
        relay_branch: tx.branch.clone(),
        seal_branch: false,
        source_ip: if offer {
            tx.destination.expect("matched upstream")
        } else {
            tx.source
        }
        .ip(),
        sdp: pending.message.body().to_vec(),
    }
}

pub(super) fn stage(
    tx: &mut Transaction,
    phase: MediaPhase,
    message: Message,
    peer: SocketAddr,
    now: u64,
) -> Outcome {
    if phase == MediaPhase::Offer {
        tx.delayed.as_mut().expect("delayed exchange").offer = Some(message.clone());
    }
    let pending = PendingMedia {
        phase,
        message,
        peer,
        deadline: now.saturating_add(2000).min(tx.deadline),
    };
    let job = work(tx, &pending);
    tx.media_pending = Some(pending);
    handled(vec![Action::Media(job)])
}

pub(super) fn finish(
    tx: &mut Transaction,
    dialogs: &mut Vec<Dialog>,
    events: &mut Option<dialog_events::Stream>,
    result: Result<Vec<u8>, ()>,
    now: u64,
) -> Vec<Action> {
    let pending = tx.media_pending.take().expect("checked pending job");
    tx.revision = tx.revision.saturating_add(1);
    let index = dialogs
        .iter()
        .position(|d| d.media_id == tx.id && d.generation == tx.generation && d.delayed_media);
    if let Some(index) = index
        && now < tx.deadline
        && let Some(rewritten) = result
            .ok()
            .and_then(|sdp| pending.message.with_sdp_body(&sdp).ok())
    {
        let d = &mut dialogs[index];
        d.media_revision = tx.revision;
        if pending.phase == MediaPhase::Offer {
            tx.cached = Some(rewritten.serialize());
            tx.deadline = now.saturating_add(LIFETIME);
            // Limit an unanswered allocation to the INVITE retention window.
            d.expires = tx.deadline;
        } else {
            tx.delayed.as_mut().expect("delayed exchange").forwarded_ack =
                Some(rewritten.serialize());
            d.media_ready = true;
            d.expires = now.saturating_add(DIALOG_LIFETIME);
            if let Some(events) = events {
                d.event = events.confirm(
                    tx.id,
                    tx.generation,
                    now,
                    &d.call_id,
                    &d.caller_tag,
                    &d.callee_tag,
                );
            }
        }
        return vec![send(pending.peer, &rewritten)];
    }
    // The downstream 2xx already exists. Never reply to ACK or expose raw SDP.
    tx.media_failed = true;
    tx.cached = None;
    let mut actions = vec![Action::MediaFailure {
        id: tx.id,
        revision: tx.revision,
        phase: pending.phase,
    }];
    if let Some(index) = index {
        let mut d = dialogs.remove(index);
        d.media_revision = tx.revision;
        actions.push(dialog_delete(&d));
    }
    actions
}
