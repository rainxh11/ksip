//! Native transport identity carried by transaction and dialog state.
//!
//! Reliable IDs identify one connection incarnation. Hosts allocate them in a
//! shared nonzero namespace and never reuse an ID when a connection closes.
use std::{net::SocketAddr, num::NonZeroU64};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FlowId(NonZeroU64);
impl FlowId {
    pub fn new(value: u64) -> Option<Self> {
        NonZeroU64::new(value).map(Self)
    }
    pub fn get(self) -> u64 {
        self.0.get()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ReliableTransport {
    Tcp,
    Tls,
    Ws,
    Wss,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Endpoint {
    Udp(SocketAddr),
    Reliable {
        peer: SocketAddr,
        transport: ReliableTransport,
        id: FlowId,
    },
}

/// A native send resolved to either a datagram or one exact connection.
pub enum Send {
    Datagram { peer: SocketAddr, bytes: Vec<u8> },
    Reliable { endpoint: Endpoint, bytes: Vec<u8> },
}

impl Endpoint {
    pub fn peer(self) -> SocketAddr {
        match self {
            Self::Udp(peer) | Self::Reliable { peer, .. } => peer,
        }
    }
    pub fn flow(self) -> Option<FlowId> {
        match self {
            Self::Udp(_) => None,
            Self::Reliable { id, .. } => Some(id),
        }
    }

    /// WSS peers may legitimately use the SIP WS Via token; the secure
    /// connection identity remains the pinned WSS endpoint, never the header.
    pub fn accepts_via(self, transport: &str) -> bool {
        let expected = match self.via_transport() {
            ksip_sip::ViaTransport::Udp => "UDP",
            ksip_sip::ViaTransport::Tcp => "TCP",
            ksip_sip::ViaTransport::Tls => "TLS",
            ksip_sip::ViaTransport::Ws => "WS",
            ksip_sip::ViaTransport::Wss => "WSS",
        };
        transport.eq_ignore_ascii_case(expected)
            || matches!(
                self,
                Self::Reliable {
                    transport: ReliableTransport::Wss,
                    ..
                }
            ) && transport.eq_ignore_ascii_case("WS")
    }
    pub fn via_transport(self) -> ksip_sip::ViaTransport {
        match self {
            Self::Udp(_) => ksip_sip::ViaTransport::Udp,
            Self::Reliable { transport, .. } => match transport {
                ReliableTransport::Tcp => ksip_sip::ViaTransport::Tcp,
                ReliableTransport::Tls => ksip_sip::ViaTransport::Tls,
                ReliableTransport::Ws => ksip_sip::ViaTransport::Ws,
                ReliableTransport::Wss => ksip_sip::ViaTransport::Wss,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connection_incarnations_and_transports_remain_distinct() {
        let peer = "127.0.0.1:5060".parse().unwrap();
        assert!(FlowId::new(0).is_none());
        let id = FlowId::new(1).unwrap();
        let tcp = Endpoint::Reliable {
            peer,
            transport: ReliableTransport::Tcp,
            id,
        };
        let replacement = Endpoint::Reliable {
            peer,
            transport: ReliableTransport::Tcp,
            id: FlowId::new(2).unwrap(),
        };
        let tls = Endpoint::Reliable {
            peer,
            transport: ReliableTransport::Tls,
            id,
        };
        let udp = Endpoint::Udp(peer);
        assert_ne!(tcp, replacement);
        assert_ne!(tcp, tls);
        assert_ne!(tcp, udp);
        assert_eq!(tcp.peer(), peer);
        assert_eq!(tcp.flow(), Some(id));
        assert_eq!(udp.flow(), None);
    }
}
