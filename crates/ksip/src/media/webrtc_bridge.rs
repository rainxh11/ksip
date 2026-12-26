//! Fixed, host-approved bridge policy for one trusted standalone UDP proxy.
use ksip_media::{
    Action, Error, Request,
    negotiation::{Codec, Policy, Transport},
};
use std::net::IpAddr;

#[derive(Clone, Copy)]
pub(super) struct Bridge {
    ingress: IpAddr,
    browser: IpAddr,
    pbx: IpAddr,
}

impl Bridge {
    pub(super) fn new(ingress: IpAddr, browser: IpAddr, pbx: IpAddr) -> Result<Self, Error> {
        let private = |ip: IpAddr| matches!(ip, IpAddr::V4(v4) if v4.is_private() && !matches!(v4.octets()[3], 0 | 255));
        if !private(ingress)
            || !private(browser)
            || !private(pbx)
            || ingress == pbx
            || browser == pbx
        {
            return Err(Error::Invalid);
        }
        Ok(Self {
            ingress,
            browser,
            pbx,
        })
    }

    /// The native engine has already authenticated the exact signaling socket.
    /// IP checks here are an additional fence; SDP addresses are checked separately.
    pub(super) fn policy(&self, request: &Request) -> Result<Option<Policy>, Error> {
        let (input, output, trusted_input_addresses) = match request.action {
            Action::Offer if request.source_ip == self.ingress => {
                (Transport::WebRtc, Transport::PlainRtp, vec![self.browser])
            }
            Action::Answer if request.source_ip == self.pbx => {
                (Transport::PlainRtp, Transport::WebRtc, vec![self.pbx])
            }
            Action::Delete
                if request.source_ip == self.ingress || request.source_ip == self.pbx =>
            {
                return Ok(None);
            }
            _ => return Err(Error::Invalid),
        };
        Ok(Some(Policy {
            input,
            output,
            codecs: vec![Codec::Pcmu, Codec::Pcma],
            trusted_input_addresses,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn request(action: Action, source: &str) -> Request {
        Request {
            id: 1,
            revision: 1,
            generation: 1,
            action,
            call_id: "synthetic".into(),
            from_tag: "caller".into(),
            to_tag: None,
            sdp: Vec::new(),
            source_ip: source.parse().unwrap(),
        }
    }
    #[test]
    fn direction_and_approved_addresses_are_pinned() {
        let bridge = Bridge::new(
            "172.30.97.21".parse().unwrap(),
            "172.30.97.20".parse().unwrap(),
            "172.30.97.11".parse().unwrap(),
        )
        .unwrap();
        let offer = bridge
            .policy(&request(Action::Offer, "172.30.97.21"))
            .unwrap()
            .unwrap();
        assert_eq!(
            (offer.input, offer.output),
            (Transport::WebRtc, Transport::PlainRtp)
        );
        assert_eq!(offer.codecs, vec![Codec::Pcmu, Codec::Pcma]);
        assert_eq!(
            offer.trusted_input_addresses,
            vec!["172.30.97.20".parse::<IpAddr>().unwrap()]
        );
        let answer = bridge
            .policy(&request(Action::Answer, "172.30.97.11"))
            .unwrap()
            .unwrap();
        assert_eq!(
            (answer.input, answer.output),
            (Transport::PlainRtp, Transport::WebRtc)
        );
        assert_eq!(
            answer.trusted_input_addresses,
            vec!["172.30.97.11".parse::<IpAddr>().unwrap()]
        );
        for (action, source) in [
            (Action::Offer, "172.30.97.11"),
            (Action::Answer, "172.30.97.21"),
            (Action::Delete, "172.30.97.20"),
        ] {
            assert!(bridge.policy(&request(action, source)).is_err());
        }
        assert!(
            bridge
                .policy(&request(Action::Delete, "172.30.97.21"))
                .unwrap()
                .is_none()
        );
        assert!(
            bridge
                .policy(&request(Action::Delete, "172.30.97.11"))
                .unwrap()
                .is_none()
        );
    }
    #[test]
    fn invalid_or_ambiguous_addresses_fail_closed() {
        for (ingress, browser, pbx) in [
            ("127.0.0.1", "172.30.97.20", "172.30.97.11"),
            ("172.30.97.21", "8.8.8.8", "172.30.97.11"),
            ("172.30.97.11", "172.30.97.20", "172.30.97.11"),
            ("172.30.97.21", "172.30.97.11", "172.30.97.11"),
        ] {
            assert!(
                Bridge::new(
                    ingress.parse().unwrap(),
                    browser.parse().unwrap(),
                    pbx.parse().unwrap()
                )
                .is_err()
            );
        }
    }
}
