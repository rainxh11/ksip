//! Narrow host-verified UDP cluster hop. This module performs no IPC or I/O.
//! The host authenticates the fixed IPC peer and serializes registrar rechecks.
use super::{
    Action, Engine, Key, Outcome, RegisteredAdmission, RouteDecision, TransactionId, flow, handled,
    send,
};
use ksip_sip::{Message, StartLine};
use std::net::{IpAddr, SocketAddr};

/// Opaque owner/scope/revision/flow identity copied from a verified host grant.
#[derive(Clone, PartialEq, Eq)]
pub struct Identity {
    owner_node: u64,
    owner_epoch: u64,
    tenant: String,
    aor: String,
    revision: u64,
    flow_id: u64,
}
impl Identity {
    pub fn new(
        owner_node: u64,
        owner_epoch: u64,
        tenant: &str,
        aor: &str,
        revision: u64,
        flow_id: u64,
    ) -> Option<Self> {
        if owner_node == 0
            || owner_epoch == 0
            || revision == 0
            || flow_id == 0
            || tenant.is_empty()
            || tenant.len() > 128
            || !tenant
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
            || aor.len() > 512
        {
            return None;
        }
        let uri = ksip_sip::SipUri::parse(aor).ok()?;
        if uri.scheme != "sip"
            || uri.user.is_none()
            || uri.port.is_some()
            || uri.query.is_some()
            || uri.parameters().next().is_some()
            || uri.host.bytes().any(|b| b.is_ascii_uppercase())
        {
            return None;
        }
        Some(Self {
            owner_node,
            owner_epoch,
            tenant: tenant.to_owned(),
            aor: aor.to_owned(),
            revision,
            flow_id,
        })
    }
    pub fn owner_node(&self) -> u64 {
        self.owner_node
    }
    pub fn owner_epoch(&self) -> u64 {
        self.owner_epoch
    }
    pub fn tenant(&self) -> &str {
        &self.tenant
    }
    pub fn aor(&self) -> &str {
        &self.aor
    }
    pub fn revision(&self) -> u64 {
        self.revision
    }
    pub fn flow_id(&self) -> u64 {
        self.flow_id
    }
}
struct Entry {
    call_id: String,
    identity: Identity,
}
pub(crate) struct State {
    owner: bool,
    peer: SocketAddr,
    entries: Vec<Entry>,
}
impl State {
    pub(crate) fn reject_raw(&self, peer: SocketAddr) -> bool {
        self.owner && self.peer == peer
    }
    pub(crate) fn allows_route(&self, message: &Message, destination: SocketAddr) -> bool {
        let mut routes = message.header_values("route");
        destination == self.peer
            && routes
                .next()
                .is_some_and(|r| r.trim() == format!("<sip:{};lr>", self.peer))
            && routes.next().is_none()
    }
}
fn unicast(peer: SocketAddr) -> bool {
    peer.port() != 0
        && match peer.ip() {
            IpAddr::V4(ip) => !ip.is_unspecified() && !ip.is_multicast() && !ip.is_broadcast(),
            IpAddr::V6(ip) => !ip.is_unspecified() && !ip.is_multicast(),
        }
}
fn contact_peer(contact: &str, identity: &Identity, domain: &str) -> Option<SocketAddr> {
    let (user, scope_domain) = identity.aor.strip_prefix("sip:")?.split_once('@')?;
    if scope_domain != domain || user.is_empty() {
        return None;
    }
    let (authority, parameter) = contact
        .strip_prefix("sip:")?
        .split_once(';')
        .map_or((contact.strip_prefix("sip:")?, None), |(a, p)| (a, Some(p)));
    if parameter.is_some_and(|p| !p.eq_ignore_ascii_case("transport=udp")) {
        return None;
    }
    let (contact_user, host) = authority.split_once('@')?;
    let peer = host.parse::<SocketAddr>().ok()?;
    (contact_user == user && unicast(peer)).then_some(peer)
}
fn collect(engine: &mut Engine) {
    let Some(mut state) = engine.cluster_hop.take() else {
        return;
    };
    state.entries.retain(|entry| {
        engine
            .transactions
            .iter()
            .any(|tx| tx.key.call_id == entry.call_id)
            || engine
                .dialogs
                .iter()
                .any(|dialog| dialog.call_id == entry.call_id)
    });
    engine.cluster_hop = Some(state);
}
impl Engine {
    fn enable_cluster(&mut self, peer: SocketAddr, owner: bool) -> bool {
        if !unicast(peer)
            || peer == self.config.advertised
            || self.cluster_hop.is_some()
            || self.config.trusted_ingress.is_some()
            || self.config.upstream.is_some()
            || self.config.alternate.is_some()
            || self.media_enabled
            || self.transfer_enabled
            || !self.transactions.is_empty()
            || !self.dialogs.is_empty()
            || !self.reliable_endpoints.is_empty()
        {
            return false;
        }
        self.cluster_hop = Some(State {
            owner,
            peer,
            entries: Vec::new(),
        });
        true
    }
    /// Fix the replica's SIP endpoint; raw UDP from it is never accepted.
    pub fn enable_cluster_owner(&mut self, replica: SocketAddr) -> bool {
        self.enable_cluster(replica, true)
    }
    /// Fix the destination owner SIP endpoint; all sends to it require verified IPC.
    pub fn enable_cluster_replica(&mut self, owner: SocketAddr) -> bool {
        self.enable_cluster(owner, false)
    }

    /// Obtain metadata for an Action::Send already produced by this engine.
    /// The host must send only to its fixed configured peer over authenticated IPC.
    pub fn cluster_identity_for_message(&self, message: &Message) -> Option<Identity> {
        let call_id = message.transaction_fields().ok()?.call_id;
        let state = self.cluster_hop.as_ref()?;
        if !self.transactions.iter().any(|tx| tx.key.call_id == call_id)
            && !self.dialogs.iter().any(|dialog| dialog.call_id == call_id)
        {
            return None;
        }
        state
            .entries
            .iter()
            .find(|entry| entry.call_id == call_id)
            .map(|entry| entry.identity.clone())
    }

    /// Complete a replica's already-admitted local transaction only after the
    /// host rechecks source admission and the exact current remote projection.
    #[allow(clippy::too_many_arguments)]
    pub fn complete_cluster_replica(
        &mut self,
        id: TransactionId,
        revision: u64,
        guest_uri: &str,
        current_admission: &RegisteredAdmission,
        identity: Identity,
        remote_contact: &str,
        now: u64,
    ) -> Vec<Action> {
        collect(self);
        let Some(state) = self.cluster_hop.as_ref().filter(|s| !s.owner) else {
            return vec![];
        };
        let owner = state.peer;
        let Some(i) = self.transactions.iter().position(|tx| {
            tx.id == id
                && tx.revision == revision
                && tx.admission.as_ref() == Some(current_admission)
                && tx.received_proof.is_none()
                && tx.forwarded.is_none()
                && tx.last_status.is_none()
        }) else {
            return vec![];
        };
        let tx = &self.transactions[i];
        if now >= tx.deadline {
            return self.complete_route(id, revision, RouteDecision::Failed, now);
        }
        let valid = tx
            .original
            .location_invite(&self.config.domain, tx.source)
            .ok()
            .is_some_and(|fields| {
                fields.source_aor == current_admission.source_aor
                    && fields.caller_contact_uri == current_admission.source_contact
                    && fields.recipient_aor == current_admission.recipient_aor
                    && fields.recipient_aor == identity.aor
                    && ksip_sip::valid_location_target(guest_uri, fields.recipient_user)
            })
            && contact_peer(remote_contact, &identity, &self.config.domain).is_some()
            && tx.original.header_values("record-route").next().is_none()
            && tx.original.header_values("via").count() == 1
            && tx
                .original
                .header_values("via")
                .all(|via| !via.contains(','))
            && tx.source != owner
            && state.entries.len() < self.config.max_transactions
            && !state
                .entries
                .iter()
                .any(|entry| entry.call_id == tx.key.call_id);
        if !valid {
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
        let route = self.proxy_uri();
        let Ok(forwarded) = tx.original.forward_request(
            &self.config.advertised.to_string(),
            &tx.branch,
            Some(remote_contact),
            Some(&route),
        ) else {
            return self.complete_route(id, revision, RouteDecision::Failed, now);
        };
        let call_id = tx.key.call_id.clone();
        let tx = &mut self.transactions[i];
        tx.destination = Some(owner);
        tx.destination_endpoint = Some(flow::Endpoint::Udp(owner));
        tx.forwarded = Some(forwarded.clone());
        tx.revision = tx.revision.saturating_add(1);
        tx.retransmit = Some(now.saturating_add(super::T1));
        self.cluster_hop
            .as_mut()
            .expect("configured cluster")
            .entries
            .push(Entry { call_id, identity });
        vec![send(owner, &forwarded)]
    }

    /// Admit only a correlated packet received through the authenticated IPC
    /// channel. The identity must equal the original immutable host grant.
    pub fn receive_cluster_existing(
        &mut self,
        message: Message,
        identity: &Identity,
        now: u64,
    ) -> Option<Outcome> {
        collect(self);
        let state = self.cluster_hop.as_ref().filter(|s| s.owner)?;
        let peer = state.peer;
        let fields = message.transaction_fields().ok()?;
        if !state
            .entries
            .iter()
            .any(|entry| entry.call_id == fields.call_id && &entry.identity == identity)
            || !self.is_correlated(&message, peer)
        {
            return None;
        }
        let mut due = self.expire_dialogs(now);
        let mut result = self.receive_inner(message, peer, now);
        due.append(&mut result.actions);
        result.actions = due;
        Some(result)
    }

    /// Called only on the serialized owner loop after authenticating IPC and
    /// rechecking the exact owner, scope, revision, flow, contact and callee.
    pub fn receive_cluster_initial(
        &mut self,
        message: Message,
        identity: Identity,
        contact: &str,
        callee: SocketAddr,
        now: u64,
    ) -> Outcome {
        collect(self);
        let Some(state) = self.cluster_hop.as_ref().filter(|s| s.owner) else {
            return handled(vec![]);
        };
        let replica = state.peer;
        let Some(key) = Key::from(&message) else {
            return handled(vec![]);
        };
        let valid = matches!(message.start_line(), StartLine::Request { method, uri } if method == "INVITE" && uri == contact)
            && message.transaction_fields().ok().is_some_and(|fields| {
                fields.via.transport.eq_ignore_ascii_case("UDP")
                    && fields.via.sent_by.parse::<SocketAddr>().ok() == Some(replica)
                    && fields.from_tag.is_some()
                    && fields.to_tag.is_none()
            })
            && message.header_values("to").collect::<Vec<_>>() == [format!("<{}>", identity.aor)]
            && message.header_values("via").count() == 2
            && message.header_values("via").all(|via| !via.contains(','))
            && message.header_values("record-route").collect::<Vec<_>>()
                == [format!("<sip:{};lr>", replica)]
            && message.header_values("route").next().is_none()
            && super::contact_target(&message).is_some()
            && contact_peer(contact, &identity, &self.config.domain) == Some(callee)
            && callee != replica
            && callee != self.config.advertised
            && state.entries.len() < self.config.max_transactions
            && !state
                .entries
                .iter()
                .any(|entry| entry.call_id == key.call_id);
        if !valid {
            return handled(vec![]);
        }
        let call_id = key.call_id.clone();
        let uri = contact.to_owned();
        let admission = RegisteredAdmission {
            source_aor: String::new(),
            source_contact: String::new(),
            recipient_aor: identity.aor.clone(),
        };
        let mut result = self.request(
            message,
            key,
            replica,
            now,
            "INVITE",
            &uri,
            Some(admission),
            None,
        );
        let Some((id, revision)) = result.actions.iter().find_map(|action| match action {
            Action::Route { id, revision, .. } => Some((*id, *revision)),
            _ => None,
        }) else {
            return result;
        };
        result
            .actions
            .retain(|action| !matches!(action, Action::Route { .. }));
        let Some(i) = self
            .transactions
            .iter()
            .position(|tx| tx.id == id && tx.revision == revision)
        else {
            return handled(vec![]);
        };
        let route = self.proxy_uri();
        let Ok(forwarded) = self.transactions[i].original.forward_request(
            &self.config.advertised.to_string(),
            &self.transactions[i].branch,
            Some(contact),
            Some(&route),
        ) else {
            result
                .actions
                .extend(self.complete_route(id, revision, RouteDecision::Failed, now));
            return result;
        };
        let tx = &mut self.transactions[i];
        tx.destination = Some(callee);
        tx.destination_endpoint = Some(flow::Endpoint::Udp(callee));
        tx.forwarded = Some(forwarded.clone());
        tx.revision = tx.revision.saturating_add(1);
        tx.retransmit = Some(now.saturating_add(super::T1));
        self.cluster_hop
            .as_mut()
            .expect("configured cluster")
            .entries
            .push(Entry { call_id, identity });
        result.actions.push(send(callee, &forwarded));
        result
    }
}
