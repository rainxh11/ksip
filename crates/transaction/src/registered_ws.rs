//! Host-admitted registered WebSocket calls. Contacts identify SIP targets;
//! only native, live connection leases select the transport destination.
use super::{
    Action, Engine, Message, Outcome, RegisteredAdmission, RouteDecision, StartLine, Transaction,
    TransactionId, flow, handled, send, stream_routes,
};
use std::net::{IpAddr, SocketAddr};

#[derive(Clone, Copy)]
pub(super) struct Listeners {
    ws: Option<u16>,
    wss: Option<u16>,
}

pub(super) fn secure(endpoint: flow::Endpoint) -> Option<bool> {
    match endpoint {
        flow::Endpoint::Reliable {
            transport: flow::ReliableTransport::Ws,
            ..
        } => Some(false),
        flow::Endpoint::Reliable {
            transport: flow::ReliableTransport::Wss,
            ..
        } => Some(true),
        _ => None,
    }
}

impl Listeners {
    fn address(self, advertised: SocketAddr, secure: bool) -> Option<SocketAddr> {
        Some(SocketAddr::new(
            advertised.ip(),
            if secure { self.wss? } else { self.ws? },
        ))
    }
    pub(super) fn owns(self, advertised: SocketAddr, sent_by: &str) -> bool {
        [false, true].into_iter().any(|secure| {
            self.address(advertised, secure)
                .is_some_and(|address| sent_by.eq_ignore_ascii_case(&address.to_string()))
        })
    }
}

pub(super) fn via_address(
    listeners: Option<Listeners>,
    advertised: SocketAddr,
    endpoint: Option<flow::Endpoint>,
) -> SocketAddr {
    listeners
        .and_then(|listeners| listeners.address(advertised, secure(endpoint?)?))
        .unwrap_or(advertised)
}

fn unicast(peer: SocketAddr) -> bool {
    peer.port() != 0
        && match peer.ip() {
            IpAddr::V4(ip) => !ip.is_unspecified() && !ip.is_multicast() && !ip.is_broadcast(),
            IpAddr::V6(ip) => !ip.is_unspecified() && !ip.is_multicast(),
        }
}

impl Engine {
    fn registered_profile(&self) -> bool {
        self.config.trusted_ingress.is_none()
            && self.config.upstream.is_none()
            && self.config.alternate.is_none()
            && self.config.target_domain.is_none()
            && self.cluster_hop.is_none()
            && !self.media_enabled
            && !self.delayed_enabled
    }

    /// Fix the actual WebSocket listener ports before admitting native work.
    pub fn configure_registered_web(
        &mut self,
        ws_port: Option<u16>,
        wss_port: Option<u16>,
    ) -> bool {
        if !self.registered_profile()
            || self.registered_web.is_some()
            || (ws_port.is_none() && wss_port.is_none())
            || ws_port == Some(0)
            || wss_port == Some(0)
            || !unicast(SocketAddr::new(
                self.config.advertised.ip(),
                ws_port.or(wss_port).unwrap_or_default(),
            ))
            || !self.quiescence_snapshot().is_quiescent()
        {
            return false;
        }
        self.registered_web = Some(Listeners {
            ws: ws_port,
            wss: wss_port,
        });
        true
    }

    fn live_registered_web(&self, endpoint: flow::Endpoint) -> Option<bool> {
        let secure = secure(endpoint)?;
        self.registered_web?
            .address(self.config.advertised, secure)?;
        (self.registered_profile()
            && self.endpoint_for_peer(endpoint.peer()) == endpoint
            && self.reliable_endpoints.contains(&endpoint)
            && !self.disconnected_endpoints.contains(&endpoint))
        .then_some(secure)
    }

    /// Bind one already authorized WS/WSS connection incarnation. No connection is opened.
    pub fn bind_registered_web(&mut self, endpoint: flow::Endpoint) -> bool {
        let Some(secure) = secure(endpoint) else {
            return false;
        };
        let flow::Endpoint::Reliable { peer, id, .. } = endpoint else {
            return false;
        };
        if !self.registered_profile()
            || !unicast(peer)
            || peer == self.config.advertised
            || self
                .registered_web
                .is_some_and(|listeners| listeners.owns(self.config.advertised, &peer.to_string()))
            || self
                .registered_web
                .and_then(|listeners| listeners.address(self.config.advertised, secure))
                .is_none()
            || self.disconnected_endpoints.contains(&endpoint)
        {
            return false;
        }
        if let Some(existing) = self
            .reliable_endpoints
            .iter()
            .find(|existing| existing.peer() == peer)
        {
            return *existing == endpoint;
        }
        if self.references_peer(peer)
            || self.reliable_endpoints.len() >= 128
            || self
                .reliable_endpoints
                .iter()
                .any(|existing| existing.flow() == Some(id))
            || self
                .disconnected_endpoints
                .iter()
                .any(|existing| existing.flow() == Some(id))
            || self.reliable_endpoints.try_reserve(1).is_err()
        {
            return false;
        }
        self.reliable_endpoints.push(endpoint);
        true
    }

    /// The immutable registered source of this initial transaction, including a closed lease.
    pub fn registered_web_source(&self, id: TransactionId) -> Option<flow::Endpoint> {
        self.registered_web?;
        self.transactions
            .iter()
            .find(|tx| {
                tx.id == id
                    && tx.admission.is_some()
                    && tx.received_proof.is_none()
                    && secure(tx.source_endpoint).is_some()
            })
            .map(|tx| tx.source_endpoint)
    }

    pub fn receive_registered_web(
        &mut self,
        message: Message,
        source: flow::Endpoint,
        admission: RegisteredAdmission,
        now: u64,
    ) -> Outcome {
        let Some(secure) = self.live_registered_web(source) else {
            return handled(vec![]);
        };
        let valid = message
            .location_invite_websocket(&self.config.domain, secure)
            .ok()
            .is_some_and(|fields| {
                fields.source_aor == admission.source_aor
                    && fields.caller_contact_uri == admission.source_contact
                    && fields.recipient_aor == admission.recipient_aor
            });
        if !valid
            || !message
                .transaction_fields()
                .is_ok_and(|fields| source.accepts_via(fields.via.transport))
        {
            return handled(vec![]);
        }
        let Some(key) = super::Key::from(&message) else {
            return handled(vec![]);
        };
        let StartLine::Request { uri, .. } = message.start_line() else {
            return handled(vec![]);
        };
        let uri = uri.clone();
        self.request(
            message,
            key,
            source.peer(),
            now,
            "INVITE",
            &uri,
            Some(admission),
            None,
        )
    }

    /// Revalidate host admission and resolve only to one already bound same-mode WebSocket flow.
    #[allow(clippy::too_many_arguments)]
    pub fn complete_registered_web(
        &mut self,
        id: TransactionId,
        revision: u64,
        guest_uri: &str,
        current_admission: &RegisteredAdmission,
        destination_uri: &str,
        destination: flow::Endpoint,
        now: u64,
    ) -> Vec<Action> {
        let Some(index) = self.transactions.iter().position(|tx| {
            tx.id == id
                && tx.revision == revision
                && tx.admission.is_some()
                && tx.received_proof.is_none()
                && tx.forwarded.is_none()
                && tx.last_status.is_none()
                && secure(tx.source_endpoint).is_some()
        }) else {
            return vec![];
        };
        let source = self.transactions[index].source_endpoint;
        let Some(secure) = self.live_registered_web(source) else {
            self.transactions.remove(index);
            return vec![];
        };
        if self.transactions[index].admission.as_ref() != Some(current_admission) {
            self.transactions.remove(index);
            return vec![];
        }
        let valid = self.transactions[index]
            .original
            .location_invite_websocket(&self.config.domain, secure)
            .ok()
            .is_some_and(|fields| {
                fields.source_aor == current_admission.source_aor
                    && fields.caller_contact_uri == current_admission.source_contact
                    && fields.recipient_aor == current_admission.recipient_aor
                    && ksip_sip::valid_location_target(guest_uri, fields.recipient_user)
            });
        if !valid
            || self.live_registered_web(destination) != Some(secure)
            || source == destination
            || !ksip_sip::valid_websocket_location_contact(destination_uri, secure)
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
        if now >= self.transactions[index].deadline {
            return self.complete_route(id, revision, RouteDecision::Failed, now);
        }
        let route = self
            .registered_web_proxy_uri(secure)
            .expect("configured live mode");
        let via = via_address(
            self.registered_web,
            self.config.advertised,
            Some(destination),
        );
        let tx = &mut self.transactions[index];
        let Ok(forwarded) = tx.original.forward_request_on(
            &via.to_string(),
            &tx.branch,
            Some(destination_uri),
            Some(&route),
            destination.via_transport(),
        ) else {
            return self.complete_route(id, revision, RouteDecision::Failed, now);
        };
        tx.destination = Some(destination.peer());
        tx.destination_endpoint = Some(destination);
        tx.forwarded = Some(forwarded.clone());
        tx.revision = tx.revision.saturating_add(1);
        tx.retransmit = None;
        vec![send(destination.peer(), &forwarded)]
    }

    fn registered_web_proxy_uri(&self, secure: bool) -> Option<String> {
        let address = self
            .registered_web?
            .address(self.config.advertised, secure)?;
        Some(format!(
            "{}:{address};transport=ws;lr",
            if secure { "sips" } else { "sip" }
        ))
    }

    pub(super) fn registered_web_dialog(
        &self,
        endpoints: (flow::Endpoint, flow::Endpoint),
    ) -> bool {
        self.registered_web.is_some()
            && (secure(endpoints.0).is_some() || secure(endpoints.1).is_some())
    }

    pub(super) fn consume_native_dialog_routes(
        &self,
        message: &Message,
        endpoints: (flow::Endpoint, flow::Endpoint),
        routes: Option<stream_routes::Routes>,
    ) -> Option<Message> {
        if !self.registered_web_dialog(endpoints) {
            return self.consume_dialog_routes(message, endpoints, routes);
        }
        let secure = self.live_registered_web(endpoints.0)?;
        if self.live_registered_web(endpoints.1) != Some(secure)
            || !message
                .transaction_fields()
                .is_ok_and(|fields| endpoints.0.accepts_via(fields.via.transport))
        {
            return None;
        }
        let message = message
            .consume_loose_route(&self.registered_web_proxy_uri(secure)?)
            .ok()?;
        if message.header_values("route").next().is_some() {
            None
        } else {
            Some(message)
        }
    }
}

pub(super) fn response_allowed(
    listeners: Option<Listeners>,
    tx: &Transaction,
    message: &Message,
    status: u16,
) -> bool {
    if listeners.is_none() || secure(tx.source_endpoint).is_none() {
        return true;
    }
    let mode = secure(tx.source_endpoint).expect("checked mode");
    if tx.destination_endpoint.and_then(secure) != Some(mode) {
        return false;
    }
    if tx.key.method != "INVITE" || !(200..300).contains(&status) {
        return true;
    }
    super::contact_target(message).is_some_and(|contact| ksip_sip::valid_websocket_location_contact(&contact, mode)
        && (tx.refresh.is_some() || matches!(tx.forwarded.as_ref().map(Message::start_line), Some(StartLine::Request { uri, .. }) if uri == &contact)))
}
