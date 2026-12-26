//! Fixed-proxy RFC 5658 route identities. No resolution or transport I/O occurs here.
use super::{Engine, flow};
use ksip_sip::Message;
use std::net::SocketAddr;

#[derive(Clone, Copy)]
pub(super) struct Config {
    advertised: SocketAddr,
    tcp_port: u16,
    tls_port: u16,
}

pub(super) struct Routes {
    pub(super) ingress: String,
    pub(super) egress: Option<String>,
}

impl Config {
    fn uri(self, endpoint: flow::Endpoint) -> Option<String> {
        let (scheme, port, transport) = match endpoint {
            flow::Endpoint::Udp(_) => ("sip", self.advertised.port(), "udp"),
            flow::Endpoint::Reliable {
                transport: flow::ReliableTransport::Tcp,
                ..
            } => ("sip", self.tcp_port, "tcp"),
            flow::Endpoint::Reliable {
                transport: flow::ReliableTransport::Tls,
                ..
            } => ("sips", self.tls_port, "tcp"),
            _ => return None,
        };
        let address = SocketAddr::new(self.advertised.ip(), port);
        Some(format!("{scheme}:{address};transport={transport};lr"))
    }

    pub(super) fn for_endpoints(
        self,
        ingress: flow::Endpoint,
        egress: flow::Endpoint,
    ) -> Option<Routes> {
        if matches!(
            (ingress, egress),
            (flow::Endpoint::Udp(_), flow::Endpoint::Udp(_))
        ) {
            return None;
        }
        let ingress = self.uri(ingress)?;
        let egress = self.uri(egress)?;
        Some(Routes {
            egress: (egress != ingress).then_some(egress),
            ingress,
        })
    }
}

impl Engine {
    /// Configure fixed TCP/TLS listener identities once, before native state exists.
    /// Advertised IP and the UDP port remain those of the engine configuration.
    pub fn configure_stream_routes(&mut self, tcp_port: u16, tls_port: u16) -> bool {
        if tcp_port == 0
            || tls_port == 0
            || self.config.advertised.port() == 0
            || self.stream_routes.is_some()
            || self.config.trusted_ingress.is_none()
            || self.config.upstream.is_none()
            || self.config.alternate.is_some()
            || self.cluster_hop.is_some()
            || !self.quiescence_snapshot().is_quiescent()
        {
            return false;
        }
        self.stream_routes = Some(Config {
            advertised: self.config.advertised,
            tcp_port,
            tls_port,
        });
        true
    }

    pub(super) fn consume_dialog_routes(
        &self,
        message: &Message,
        endpoints: (flow::Endpoint, flow::Endpoint),
        routes: Option<Routes>,
    ) -> Option<Message> {
        let (ingress, egress) = endpoints;
        let route = if let Some(routes) = routes {
            if self.endpoint_for_peer(ingress.peer()) != ingress
                || self.endpoint_for_peer(egress.peer()) != egress
                || self.disconnected_endpoints.contains(&ingress)
                || self.disconnected_endpoints.contains(&egress)
                || !message
                    .transaction_fields()
                    .is_ok_and(|fields| ingress.accepts_via(fields.via.transport))
            {
                return None;
            }
            let route = message.consume_loose_route(&routes.ingress).ok()?;
            match routes.egress {
                Some(egress) => route.consume_loose_route(&egress).ok()?,
                None => route,
            }
        } else {
            message.consume_loose_route(&self.proxy_uri()).ok()?
        };
        if route.header_values("route").next().is_some()
            && !self
                .cluster_hop
                .as_ref()
                .is_some_and(|state| state.allows_route(&route, egress.peer()))
        {
            return None;
        }
        Some(route)
    }
}
