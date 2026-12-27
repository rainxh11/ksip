//! Bounded native early-dialog PRACK correlation for authorized UDP branches.
//! PRACK has its own ordinary non-INVITE transaction; no guest is invoked.
use super::{
    Action, Engine, EngineConfig, ForkGroup, Key, Transaction, TransactionId, access_update,
    contact_target, flow, refresh_authority,
};
use ksip_sip::{Message, StartLine};
use std::{
    collections::{HashMap, HashSet},
    net::SocketAddr,
};

struct Early {
    destination: SocketAddr,
    generation: u64,
    grouped: bool,
    tag: Option<String>,
    multiple_tags: bool,
    contact: Option<String>,
    rseq: Option<u32>,
    response: Option<Message>,
    prack_sent: bool,
    caller_cseq: u32,
    blocked: bool,
}

#[derive(Default)]
pub(super) struct State {
    early: HashMap<TransactionId, Early>,
}

pub(super) struct Route {
    pub(super) invite: TransactionId,
    pub(super) destination: SocketAddr,
    pub(super) generation: u64,
}

#[derive(Clone, Copy)]
pub(super) struct Authorization {
    sibling: Option<TransactionId>,
    pub(super) learn: bool,
}

/// Only an emitted native branch can create the proof retained in `Early`.
/// A learned obligation survives its group's removal without authorizing new ones.
pub(super) fn branch_authorization(
    config: &EngineConfig,
    groups: &[ForkGroup],
    tx: &Transaction,
    state: &State,
) -> Option<Authorization> {
    let destination = tx.destination?;
    if Some(tx.source) != config.trusted_ingress
        || tx.source_endpoint != flow::Endpoint::Udp(tx.source)
        || tx.destination_endpoint != Some(flow::Endpoint::Udp(destination))
        || tx.reserved
        || tx.forwarded.is_none()
    {
        return None;
    }
    match groups.iter().find(|group| group.contains(tx.id)) {
        Some(group) => {
            if (tx.id == group.primary && Some(destination) != config.upstream)
                || (tx.id == group.alternate
                    && (!group.alternate_started || Some(destination) != config.alternate))
            {
                return None;
            }
            Some(Authorization {
                sibling: Some(if tx.id == group.primary {
                    group.alternate
                } else {
                    group.primary
                }),
                learn: !group.accepted && !group.complete && !group.cancelled,
            })
        }
        None if Some(destination) == config.upstream => Some(Authorization {
            sibling: None,
            learn: true,
        }),
        None if state.early.get(&tx.id).is_some_and(|early| {
            early.grouped && early.destination == destination && early.generation == tx.generation
        }) =>
        {
            Some(Authorization {
                sibling: None,
                learn: false,
            })
        }
        None => None,
    }
}

impl State {
    pub(super) fn is_empty(&self) -> bool {
        self.early.is_empty()
    }

    pub(super) fn retain(&mut self, live: &HashSet<TransactionId>) {
        self.early.retain(|invite, _| live.contains(invite));
    }

    pub(super) fn high_water(&self, invite: TransactionId, tag: &str) -> Option<u32> {
        self.early
            .get(&invite)
            .filter(|early| early.tag.as_deref() == Some(tag))
            .map(|early| early.caller_cseq)
    }

    pub(super) fn commit(&mut self, invite: TransactionId, cseq: u32) {
        if let Some(early) = self.early.get_mut(&invite) {
            early.prack_sent = true;
            early.caller_cseq = cseq;
        }
    }

    pub(super) fn observe(
        &mut self,
        tx: &Transaction,
        response: &Message,
        status: u16,
        now: u64,
        limit: usize,
        authorization: Authorization,
    ) {
        if tx.key.method != "INVITE"
            || tx.key.transport != "UDP"
            || tx.key.from_tag.is_none()
            || tx.refresh.is_some()
            || tx.admission.is_some()
            || tx.received_proof.is_some()
            || tx.digest.is_some()
            || tx.source_endpoint != flow::Endpoint::Udp(tx.source)
            || tx.destination_endpoint != tx.destination.map(flow::Endpoint::Udp)
            || tx.cancel_pending
            || tx.cancel_sent
            || tx.timed_out
            || now >= tx.deadline
            || !(101..200).contains(&status)
            || !matches!(
                (tx.original.supports_100rel(), tx.original.requires_100rel()),
                (Ok(supported), Ok(required)) if supported || required
            )
        {
            return;
        }
        let Some(fields) = response.transaction_fields().ok() else {
            return;
        };
        let Some(destination) = tx.destination else {
            return;
        };
        if self.early.len() >= limit && !self.early.contains_key(&tx.id) {
            return;
        }
        // Two branch transactions can share their caller identity and RSeq.
        // Their early dialog tags must still distinguish the authorized peer.
        // After a tag switch we cannot prove that new sibling tags are
        // unique without unbounded history. Preserve an already distinct
        // sibling unless an observed tag actually collides with it.
        let new_tag = self
            .early
            .get(&tx.id)
            .is_none_or(|early| early.tag.is_none());
        let mut ambiguous = false;
        if let Some(tag) = fields.to_tag
            && let Some(other) = authorization.sibling.and_then(|id| self.early.get_mut(&id))
        {
            if other.tag.as_deref() == Some(tag) {
                other.blocked = true;
                ambiguous = true;
            } else if new_tag && other.multiple_tags {
                ambiguous = true;
            }
        }
        let early = self.early.entry(tx.id).or_insert_with(|| Early {
            destination,
            generation: tx.generation,
            grouped: authorization.sibling.is_some(),
            tag: fields.to_tag.map(str::to_owned),
            multiple_tags: false,
            contact: None,
            rseq: None,
            response: None,
            prack_sent: false,
            caller_cseq: tx.key.cseq,
            blocked: false,
        });
        early.blocked |= ambiguous;
        if let Some(tag) = fields.to_tag {
            if early.tag.as_deref().is_some_and(|known| known != tag) {
                early.multiple_tags = true;
                early.blocked = true;
                return;
            }
            if early.tag.is_none() {
                early.tag = Some(tag.to_owned());
            }
        }
        if early.blocked {
            return;
        }
        let (Ok(required), Ok(rseq)) = (response.requires_100rel(), response.rseq()) else {
            early.blocked = true;
            return;
        };
        if !required && rseq.is_none() {
            return;
        }
        let Some(rseq) = rseq.filter(|_| required && fields.to_tag.is_some()) else {
            early.blocked = true;
            return;
        };
        let Some(contact) = contact_target(response).filter(|contact| {
            refresh_authority(contact)
                .is_some_and(|(_, transport)| transport.eq_ignore_ascii_case("udp"))
        }) else {
            early.blocked = true;
            return;
        };
        if early
            .contact
            .as_deref()
            .is_some_and(|known| known != contact)
        {
            early.blocked = true;
            return;
        }
        // An earlier reliable response can cross a newer one in the network.
        // It cannot authorize a new PRACK or retire the current outstanding one.
        if early.rseq.is_some_and(|known| rseq < known) {
            return;
        }
        if early.rseq == Some(rseq) {
            if early.response.as_ref() != Some(response) {
                early.blocked = true;
            }
            return;
        }
        if match early.rseq {
            None => rseq > i32::MAX as u32,
            Some(previous) => !early.prack_sent || previous.checked_add(1) != Some(rseq),
        } {
            early.blocked = true;
            return;
        }
        early.contact = Some(contact);
        early.rseq = Some(rseq);
        early.response = Some(response.clone());
        early.prack_sent = false;
    }
}

pub(super) fn response_matches(tx: &Transaction, message: &Message, status: u16) -> bool {
    let expected = tx
        .original
        .transaction_fields()
        .ok()
        .and_then(|fields| fields.to_tag);
    let actual = message
        .transaction_fields()
        .ok()
        .and_then(|fields| fields.to_tag);
    expected.is_some() && (actual == expected || (status == 100 && actual.is_none()))
}

pub(super) fn media_invite(enabled: bool, owned: bool, tx: &Transaction) -> bool {
    enabled && owned && tx.media_offered && tx.delayed.is_none() && !tx.original.body().is_empty()
}

impl Engine {
    pub(super) fn prack_route(
        &self,
        message: &Message,
        key: &Key,
        peer: SocketAddr,
        now: u64,
    ) -> Option<Route> {
        let max_forwards = message.max_forwards().ok()?;
        if (self.media_enabled && !self.fork_media_enabled)
            || self.delayed_enabled
            || self.cluster_hop.is_some()
            || Some(peer) != self.config.trusted_ingress
            || self.endpoint_for_peer(peer) != flow::Endpoint::Udp(peer)
            || key.method != "PRACK"
            || key.transport != "UDP"
            || max_forwards == Some(0)
        {
            return None;
        }
        let rack = message.rack().ok()??;
        if rack.method != "INVITE" {
            return None;
        }
        // Signaling only. Preserve opaque bodies exactly, but require
        // unambiguous content metadata before admitting a new transaction.
        let mut types = message.header_values("content-type");
        let kind = types.next();
        if types.next().is_some()
            || (!message.body().is_empty() && kind.is_none_or(|s| s.trim().is_empty()))
        {
            return None;
        }
        let from_tag = key.from_tag.as_deref()?;
        let to_tag = message.transaction_fields().ok()?.to_tag?;
        let StartLine::Request { uri, .. } = message.start_line() else {
            return None;
        };
        let invite = self.transactions.iter().find(|invite| {
            invite.source == peer
                && invite.key.method == "INVITE"
                && invite.refresh.is_none()
                && invite.key.call_id == key.call_id
                && invite.key.from_tag.as_deref() == Some(from_tag)
                && invite.key.cseq == rack.cseq
                && self
                    .prack
                    .early
                    .get(&invite.id)
                    .is_some_and(|early| early.tag.as_deref() == Some(to_tag))
        })?;
        let early = self.prack.early.get(&invite.id)?;
        if self.media_enabled
            && (!media_invite(
                self.fork_media_enabled,
                self.fork_media_ownership
                    .contains(invite.id, invite.generation),
                invite,
            ) || !access_update::bodyless(message))
        {
            return None;
        }
        let destination = invite.destination?;
        branch_authorization(&self.config, &self.forks, invite, &self.prack)?;
        if early.blocked
            || early.prack_sent
            || early.rseq != Some(rack.rseq)
            || early.tag.as_deref() != Some(to_tag)
            || early.contact.as_deref() != Some(uri.as_str())
            || key.cseq <= early.caller_cseq
            || invite.timed_out
            || now >= invite.deadline
            || invite.digest.is_some()
            || invite.destination_endpoint != Some(flow::Endpoint::Udp(destination))
            || early.destination != destination
            || early.generation != invite.generation
            || self.endpoint_for_peer(destination) != flow::Endpoint::Udp(destination)
            || self.dialogs.iter().any(|dialog| {
                dialog.media_id == invite.id
                    && dialog.callee_tag == to_tag
                    && key.cseq <= dialog.caller_request_cseq
            })
        {
            return None;
        }
        self.consume_dialog_routes(
            message,
            (flow::Endpoint::Udp(peer), flow::Endpoint::Udp(destination)),
            None,
        )?;
        Some(Route {
            invite: invite.id,
            destination,
            generation: invite.generation,
        })
    }

    pub(super) fn observe_media_prack(
        &mut self,
        id: TransactionId,
        identity: &Message,
        bytes: &[u8],
        actions: &[Action],
        now: u64,
    ) {
        let Some(tx) = self.transactions.iter().find(|tx| tx.id == id) else {
            return;
        };
        if !self.media_enabled || self.delayed_enabled || self.cluster_hop.is_some()
            || !media_invite(self.fork_media_enabled, self.fork_media_ownership.contains(id, tx.generation), tx)
            || !actions.iter().any(|action| matches!(action, Action::Send { peer, bytes: emitted } if *peer == tx.source && emitted.as_slice() == bytes))
        { return; }
        let StartLine::Response {
            status: status @ 101..=199,
            ..
        } = identity.start_line()
        else {
            return;
        };
        let Some(authorization) = branch_authorization(&self.config, &self.forks, tx, &self.prack)
            .filter(|authorization| authorization.learn)
        else {
            return;
        };
        self.prack.observe(
            tx,
            identity,
            *status,
            now,
            self.config.max_transactions,
            authorization,
        );
    }
}
