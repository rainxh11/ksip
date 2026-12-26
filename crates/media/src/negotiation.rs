//! Explicit, bounded SDP and RTPengine policy for one audio stream.
use crate::Error;
use serde::Serialize;
use std::net::{IpAddr, Ipv4Addr};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transport {
    PlainRtp,
    WebRtc,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Codec {
    Pcmu,
    Pcma,
}
impl Codec {
    fn name(self) -> &'static str {
        match self {
            Self::Pcmu => "PCMU",
            Self::Pcma => "PCMA",
        }
    }
    fn payload(self) -> &'static str {
        match self {
            Self::Pcmu => "0",
            Self::Pcma => "8",
        }
    }
}
/// Input addresses are explicitly approved by the host, including NAT candidates.
/// This is a per-operation policy, not automatic trust of the SDP or signaling peer.
#[derive(Clone, PartialEq, Eq)]
pub struct Policy {
    pub input: Transport,
    pub output: Transport,
    pub codecs: Vec<Codec>,
    pub trusted_input_addresses: Vec<IpAddr>,
}
#[derive(Serialize)]
pub(crate) struct NgCodec<'a> {
    strip: [&'a str; 1],
    except: Vec<&'a str>,
}
impl Policy {
    pub(crate) fn valid(&self) -> bool {
        !self.codecs.is_empty() && self.codecs.len() <= 2
            && !(self.codecs.len() == 2 && self.codecs[0] == self.codecs[1])
            && !self.trusted_input_addresses.is_empty() && self.trusted_input_addresses.len() <= 8
            && self.trusted_input_addresses.iter().all(|ip| matches!(ip, IpAddr::V4(v) if !v.is_unspecified() && !v.is_multicast() && !v.is_loopback() && !v.is_broadcast()))
    }
    pub(crate) fn codec(&self) -> NgCodec<'_> {
        NgCodec {
            strip: ["all"],
            except: self.codecs.iter().map(|c| c.name()).collect(),
        }
    }
    pub(crate) fn protocol(&self) -> &'static str {
        match self.output {
            Transport::PlainRtp => "RTP/AVP",
            Transport::WebRtc => "UDP/TLS/RTP/SAVPF",
        }
    }
    pub(crate) fn ice(&self) -> &'static str {
        match self.output {
            Transport::PlainRtp => "remove",
            Transport::WebRtc => "force",
        }
    }
}

/// Payloads exposed to the answerer by the completed offer.
pub(crate) fn payloads(bytes: &[u8]) -> Option<Vec<&str>> {
    let text = std::str::from_utf8(bytes).ok()?;
    let line = text
        .split_terminator("\r\n")
        .find_map(|line| line.strip_prefix("m=audio "))?;
    let fields: Vec<_> = line.split_ascii_whitespace().collect();
    (fields.len() >= 3).then(|| fields[2..].to_vec())
}
/// Validates the supported single-audio subset. No SDP body is returned in errors.
pub(crate) fn validate(
    bytes: &[u8],
    transport: Transport,
    allowed: &[IpAddr],
    ports: Option<(u16, u16)>,
    codecs: &[Codec],
    origin_extra: Option<IpAddr>,
) -> Result<(), Error> {
    validate_inner(
        bytes,
        transport,
        allowed,
        ports,
        codecs,
        origin_extra,
        RelayCompatibility::default(),
    )
}

#[derive(Default)]
struct RelayCompatibility {
    plain_webrtc_metadata: bool,
    browser_origin_placeholder: bool,
}

/// Validate the reply with narrowly scoped compatibility for metadata retained
/// by RTPengine while converting a validated browser offer to plain RTP.
pub(crate) fn validate_relay_output(
    bytes: &[u8],
    policy: &Policy,
    relay_ip: IpAddr,
    ports: (u16, u16),
    source_ip: IpAddr,
    original_sdp: &[u8],
) -> Result<(), Error> {
    let plain_webrtc_metadata =
        policy.input == Transport::WebRtc && policy.output == Transport::PlainRtp;
    let browser_origin_placeholder = plain_webrtc_metadata
        && std::str::from_utf8(original_sdp).ok().is_some_and(|text| {
            let origins: Vec<_> = text
                .split_terminator("\r\n")
                .filter_map(|line| line.strip_prefix("o="))
                .collect();
            origins.len() == 1 && {
                let fields: Vec<_> = origins[0].split_ascii_whitespace().collect();
                fields.len() == 6 && fields[3..] == ["IN", "IP4", "127.0.0.1"]
            }
        });
    validate_inner(
        bytes,
        policy.output,
        &[relay_ip],
        Some(ports),
        &policy.codecs,
        Some(source_ip),
        RelayCompatibility {
            plain_webrtc_metadata,
            browser_origin_placeholder,
        },
    )
}

fn validate_inner(
    bytes: &[u8],
    transport: Transport,
    allowed: &[IpAddr],
    ports: Option<(u16, u16)>,
    codecs: &[Codec],
    origin_extra: Option<IpAddr>,
    compatibility: RelayCompatibility,
) -> Result<(), Error> {
    if bytes.is_empty()
        || bytes.len() > 4096
        || !bytes.ends_with(b"\r\n")
        || bytes.iter().any(|b| *b == 0 || *b >= 127)
    {
        return Err(Error::Invalid);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| Error::Invalid)?;
    let mut v = false;
    let mut o = false;
    let mut s = false;
    let mut t = false;
    let mut c = false;
    let mut m = false;
    let mut ice_user = false;
    let mut ice_pwd = false;
    let mut fingerprint = false;
    let mut setup = false;
    let mut mux = false;
    let mut extmap_allow_mixed = false;
    let mut candidates = 0;
    let mut udp_candidates = 0;
    let mut extmap_ids = Vec::new();
    let mut extmap_uris = Vec::new();
    let mut payloads: Vec<&str> = Vec::new();
    let unspecified = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
    let address_ok = |value: &str, zero: bool| {
        value
            .parse::<IpAddr>()
            .ok()
            .is_some_and(|ip| allowed.contains(&ip) || (zero && ip == unspecified))
    };
    let port_ok = |value: &str, webrtc_discard: bool| {
        value.parse::<u16>().ok().is_some_and(|p| {
            (webrtc_discard && p == 9)
                || (p >= 1024 && ports.is_none_or(|(lo, hi)| p >= lo && p <= hi))
        })
    };
    for line in text.split_terminator("\r\n") {
        if line.len() > 512 || line.bytes().any(|b| b < 32 || b == 127) {
            return Err(Error::Invalid);
        }
        if line == "v=0" && !v {
            v = true;
        } else if let Some(x) = line.strip_prefix("o=") {
            if o {
                return Err(Error::Invalid);
            }
            o = true;
            let p: Vec<_> = x.split_ascii_whitespace().collect();
            if p.len() != 6
                || p[3] != "IN"
                || p[4] != "IP4"
                || !(address_ok(p[5], transport == Transport::WebRtc)
                    // Chromium uses this fixed session-origin placeholder; it is
                    // not an approved media address or an ICE candidate.
                    || (transport == Transport::WebRtc && p[5] == "127.0.0.1")
                    || (compatibility.browser_origin_placeholder && p[5] == "127.0.0.1")
                    || origin_extra.is_some_and(|ip| p[5].parse::<IpAddr>().ok() == Some(ip)))
            {
                return Err(Error::Invalid);
            }
        } else if line.starts_with("s=") && !s {
            s = true;
        } else if line == "t=0 0" && !t {
            t = true;
        } else if let Some(x) = line.strip_prefix("c=IN IP4 ") {
            if c || !address_ok(x, transport == Transport::WebRtc) {
                return Err(Error::Invalid);
            }
            c = true;
        } else if let Some(x) = line.strip_prefix("m=") {
            if m {
                return Err(Error::Invalid);
            }
            m = true;
            let p: Vec<_> = x.split_ascii_whitespace().collect();
            let proto = match transport {
                Transport::PlainRtp => "RTP/AVP",
                Transport::WebRtc => "UDP/TLS/RTP/SAVPF",
            };
            if p.len() < 4
                || p.len() > 5
                || p[0] != "audio"
                || p[2] != proto
                || !port_ok(p[1], transport == Transport::WebRtc)
            {
                return Err(Error::Invalid);
            }
            for value in &p[3..] {
                if !codecs.iter().any(|codec| codec.payload() == *value) || payloads.contains(value)
                {
                    return Err(Error::Invalid);
                }
                payloads.push(value);
            }
        } else if let Some(x) = line.strip_prefix("a=") {
            if compatibility.plain_webrtc_metadata
                && matches!(x, "end-of-candidates" | "ice-options:trickle")
            {
                return Err(Error::Invalid);
            }
            if let Some(rest) = x.strip_prefix("candidate:") {
                if transport != Transport::WebRtc || !m || candidates >= 8 {
                    return Err(Error::Invalid);
                }
                let p: Vec<_> = rest.split_ascii_whitespace().collect();
                if p.len() < 8
                    || p.len() > 16
                    || !(p.len() - 8).is_multiple_of(2)
                    || p[0].is_empty()
                    || p[0].len() > 32
                    || !p[0]
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
                    || p[1] != "1"
                    || p[3].parse::<u32>().is_err()
                    || !address_ok(p[4], false)
                    || p[6] != "typ"
                    || !["host", "srflx", "relay"].contains(&p[7])
                {
                    return Err(Error::Invalid);
                }
                let udp = p[2].eq_ignore_ascii_case("udp");
                let tcp = p[2].eq_ignore_ascii_case("tcp");
                if !(udp && port_ok(p[5], false) || tcp && p[5] == "9" && p[7] == "host") {
                    return Err(Error::Invalid);
                }
                let (mut generation, mut network_id, mut tcp_type) = (false, false, false);
                for pair in p[8..].as_chunks::<2>().0 {
                    match pair {
                        ["generation", value] if !generation && value.parse::<u32>().is_ok() => {
                            generation = true
                        }
                        ["network-id", value]
                            if !network_id && value.parse::<u16>().is_ok_and(|n| n > 0) =>
                        {
                            network_id = true
                        }
                        ["tcptype", "active"] if tcp && !tcp_type => tcp_type = true,
                        _ => return Err(Error::Invalid),
                    }
                }
                if tcp != tcp_type {
                    return Err(Error::Invalid);
                }
                candidates += 1;
                udp_candidates += usize::from(udp);
            } else if let Some(value) = x.strip_prefix("extmap:") {
                let p: Vec<_> = value.split_ascii_whitespace().collect();
                if (transport != Transport::WebRtc && !compatibility.plain_webrtc_metadata)
                    || !m
                    || p.len() != 2
                {
                    return Err(Error::Invalid);
                }
                let id = p[0]
                    .parse::<u8>()
                    .ok()
                    .filter(|id| (1..=14).contains(id))
                    .ok_or(Error::Invalid)?;
                if extmap_ids.contains(&id)
                    || extmap_uris.contains(&p[1])
                    || ![
                        "urn:ietf:params:rtp-hdrext:ssrc-audio-level",
                        "http://www.webrtc.org/experiments/rtp-hdrext/abs-send-time",
                        "http://www.ietf.org/id/draft-holmer-rmcat-transport-wide-cc-extensions-01",
                        "urn:ietf:params:rtp-hdrext:sdes:mid",
                    ]
                    .contains(&p[1])
                {
                    return Err(Error::Invalid);
                }
                extmap_ids.push(id);
                extmap_uris.push(p[1]);
            } else if let Some(value) = x.strip_prefix("rtpmap:") {
                let p: Vec<_> = value.split_ascii_whitespace().collect();
                if p.len() != 2
                    || !payloads.contains(&p[0])
                    || !(p[0] == "0" && p[1].eq_ignore_ascii_case("PCMU/8000")
                        || p[0] == "8" && p[1].eq_ignore_ascii_case("PCMA/8000"))
                {
                    return Err(Error::Invalid);
                }
            } else if let Some(value) = x.strip_prefix("ice-ufrag:") {
                if ice_user
                    || value.len() < 4
                    || value.len() > 256
                    || !value
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
                {
                    return Err(Error::Invalid);
                }
                ice_user = true;
            } else if let Some(value) = x.strip_prefix("ice-pwd:") {
                if ice_pwd
                    || value.len() < 22
                    || value.len() > 256
                    || !value
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
                {
                    return Err(Error::Invalid);
                }
                ice_pwd = true;
            } else if let Some(value) = x.strip_prefix("fingerprint:sha-256 ") {
                if fingerprint
                    || value.len() != 95
                    || !value
                        .split(':')
                        .all(|part| part.len() == 2 && part.bytes().all(|b| b.is_ascii_hexdigit()))
                {
                    return Err(Error::Invalid);
                }
                fingerprint = true;
            } else if let Some(value) = x.strip_prefix("tls-id:") {
                if value.is_empty()
                    || value.len() > 255
                    || !value
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                {
                    return Err(Error::Invalid);
                }
            } else if let Some(value) = x.strip_prefix("setup:") {
                if setup || !["actpass", "active", "passive"].contains(&value) {
                    return Err(Error::Invalid);
                }
                setup = true;
            } else if x == "rtcp-mux" {
                if mux {
                    return Err(Error::Invalid);
                }
                mux = true;
            } else if x == "extmap-allow-mixed" {
                if (transport != Transport::WebRtc && !compatibility.plain_webrtc_metadata)
                    || extmap_allow_mixed
                {
                    return Err(Error::Invalid);
                }
                extmap_allow_mixed = true;
            } else if let Some(value) = x.strip_prefix("rtcp:") {
                let p: Vec<_> = value.split_ascii_whitespace().collect();
                if p.is_empty()
                    || !(p[0] == "0" || port_ok(p[0], transport == Transport::WebRtc))
                    || (compatibility.plain_webrtc_metadata && !port_ok(p[0], false))
                    || !(p.len() == 1
                        || p.len() == 4
                            && p[1] == "IN"
                            && p[2] == "IP4"
                            && address_ok(p[3], transport == Transport::WebRtc))
                {
                    return Err(Error::Invalid);
                }
            } else if [
                "sendrecv",
                "sendonly",
                "recvonly",
                "inactive",
                "end-of-candidates",
                "ice-options:trickle",
                "rtcp-rsize",
            ]
            .contains(&x)
                || x.starts_with("mid:")
                || x.starts_with("group:BUNDLE ")
                || x.starts_with("msid-semantic:")
                || x.starts_with("msid:")
                || x.starts_with("ssrc:")
                || x.starts_with("ptime:")
                || x.starts_with("maxptime:")
            {
            } else {
                return Err(Error::Invalid);
            }
        } else {
            return Err(Error::Invalid);
        }
    }
    if !(v && o && s && t && c && m)
        || (transport == Transport::WebRtc
            && !(ice_user && ice_pwd && fingerprint && setup && mux && udp_candidates > 0))
        || (transport == Transport::PlainRtp
            && (ice_user || ice_pwd || fingerprint || setup || mux || candidates > 0))
    {
        return Err(Error::Invalid);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chromium_offer() -> String {
        let fingerprint = vec!["AB"; 32].join(":");
        format!(
            "v=0\r\no=- 123456789 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\na=group:BUNDLE 0\r\na=extmap-allow-mixed\r\na=msid-semantic: WMS\r\nm=audio 12000 UDP/TLS/RTP/SAVPF 0 8\r\nc=IN IP4 172.30.97.20\r\na=rtcp:9 IN IP4 0.0.0.0\r\na=candidate:123 1 udp 2122260223 172.30.97.20 12000 typ host generation 0 network-id 1\r\na=candidate:456 1 tcp 1518280447 172.30.97.20 9 typ host tcptype active generation 0 network-id 1\r\na=ice-ufrag:abcd\r\na=ice-pwd:abcdefghijklmnopqrstuvwx\r\na=ice-options:trickle\r\na=fingerprint:sha-256 {fingerprint}\r\na=setup:actpass\r\na=mid:0\r\na=extmap:1 urn:ietf:params:rtp-hdrext:ssrc-audio-level\r\na=extmap:2 http://www.webrtc.org/experiments/rtp-hdrext/abs-send-time\r\na=extmap:3 http://www.ietf.org/id/draft-holmer-rmcat-transport-wide-cc-extensions-01\r\na=extmap:4 urn:ietf:params:rtp-hdrext:sdes:mid\r\na=sendrecv\r\na=msid:synthetic synthetic\r\na=rtcp-mux\r\na=rtcp-rsize\r\na=rtpmap:0 PCMU/8000\r\na=rtpmap:8 PCMA/8000\r\na=ssrc:123 cname:synthetic\r\n"
        )
    }

    fn check(sdp: &str) -> Result<(), Error> {
        validate(
            sdp.as_bytes(),
            Transport::WebRtc,
            &["172.30.97.20".parse().unwrap()],
            Some((12000, 13000)),
            &[Codec::Pcmu, Codec::Pcma],
            None,
        )
    }

    fn relay_plain_offer() -> String {
        "v=0\r\no=- 123456789 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\na=msid-semantic: WMS\r\nm=audio 30022 RTP/AVP 0 8\r\nc=IN IP4 172.30.97.12\r\na=mid:0\r\na=rtpmap:0 PCMU/8000\r\na=rtpmap:8 PCMA/8000\r\na=extmap-allow-mixed\r\na=extmap:1 urn:ietf:params:rtp-hdrext:ssrc-audio-level\r\na=extmap:2 http://www.webrtc.org/experiments/rtp-hdrext/abs-send-time\r\na=extmap:3 http://www.ietf.org/id/draft-holmer-rmcat-transport-wide-cc-extensions-01\r\na=extmap:4 urn:ietf:params:rtp-hdrext:sdes:mid\r\na=msid:synthetic synthetic\r\na=rtcp-rsize\r\na=ssrc:1 cname:synthetic\r\na=ssrc:1 msid:synthetic synthetic\r\na=sendrecv\r\na=rtcp:30023\r\n".into()
    }

    fn check_relay(sdp: &str, original: &str, input: Transport) -> Result<(), Error> {
        let policy = Policy {
            input,
            output: Transport::PlainRtp,
            codecs: vec![Codec::Pcmu, Codec::Pcma],
            trusted_input_addresses: vec!["172.30.97.20".parse().unwrap()],
        };
        validate_relay_output(
            sdp.as_bytes(),
            &policy,
            "172.30.97.12".parse().unwrap(),
            (30000, 30100),
            "172.30.97.21".parse().unwrap(),
            original.as_bytes(),
        )
    }

    #[test]
    fn relay_plain_output_accepts_only_validated_browser_metadata() {
        let offer = chromium_offer();
        let relay = relay_plain_offer();
        assert!(check_relay(&relay, &offer, Transport::WebRtc).is_ok());
        assert!(check_relay(&relay, &offer, Transport::PlainRtp).is_err());
        assert!(
            check_relay(
                &relay,
                &offer.replace("IN IP4 127.0.0.1", "IN IP4 172.30.97.20"),
                Transport::WebRtc
            )
            .is_err()
        );
        assert!(
            validate(
                relay.as_bytes(),
                Transport::PlainRtp,
                &["172.30.97.12".parse().unwrap()],
                Some((30000, 30100)),
                &[Codec::Pcmu, Codec::Pcma],
                None
            )
            .is_err()
        );
    }

    #[test]
    fn relay_browser_metadata_does_not_relax_media_or_security_bounds() {
        let offer = chromium_offer();
        let relay = relay_plain_offer();
        for bad in [
            relay.replace("c=IN IP4 172.30.97.12", "c=IN IP4 172.30.97.21"),
            relay.replace("c=IN IP4 172.30.97.12", "c=IN IP4 0.0.0.0"),
            relay.replace("m=audio 30022", "m=audio 30101"),
            relay.replace("a=rtcp:30023", "a=rtcp:30101"),
            relay.replace("a=rtcp:30023", "a=rtcp:0"),
            relay.replace(
                "o=- 123456789 2 IN IP4 127.0.0.1",
                "o=- 123456789 2 IN IP4 127.0.0.2",
            ),
            relay.replace("RTP/AVP 0 8", "RTP/AVP 0 8 111"),
            relay.replace(
                "urn:ietf:params:rtp-hdrext:sdes:mid",
                "https://unapproved.invalid/ext",
            ),
            relay.replace("a=extmap:4 ", "a=extmap:1 "),
            format!("{relay}a=ice-ufrag:test\r\n"),
            format!("{relay}a=ice-options:trickle\r\n"),
            format!("{relay}a=candidate:1 1 udp 1 172.30.97.12 30022 typ host\r\n"),
            format!("{relay}a=setup:actpass\r\n"),
            format!("{relay}a=rtcp-mux\r\n"),
        ] {
            assert!(
                check_relay(&bad, &offer, Transport::WebRtc).is_err(),
                "unsafe relay mutation accepted"
            );
        }
    }

    #[test]
    fn chromium_audio_offer_accepts_observed_bounded_attributes() {
        assert!(check(&chromium_offer()).is_ok());
    }

    #[test]
    fn browser_extensions_never_authorize_other_addresses_ports_or_codecs() {
        let offer = chromium_offer();
        for bad in [
            offer.replace("c=IN IP4 172.30.97.20", "c=IN IP4 127.0.0.1"),
            offer.replace("udp 2122260223 172.30.97.20", "udp 2122260223 172.30.97.21"),
            offer.replace("tcp 1518280447 172.30.97.20", "tcp 1518280447 172.30.97.21"),
            offer.replace(
                "udp 2122260223 172.30.97.20 12000",
                "udp 2122260223 172.30.97.20 13001",
            ),
            offer.replace(
                "tcp 1518280447 172.30.97.20 9",
                "tcp 1518280447 172.30.97.20 12001",
            ),
            offer.replace("tcptype active", "tcptype passive"),
            offer.replace("tcptype active ", ""),
            offer.replace("generation 0 network-id 1", "generation 0 generation 1"),
            offer.replace("generation 0 network-id 1", "generation 0 network-id 0"),
            offer.replace(
                "generation 0 network-id 1",
                "generation 0 raddr 172.30.97.21",
            ),
            offer.replace(
                "a=extmap:4 urn:ietf:params:rtp-hdrext:sdes:mid",
                "a=extmap:1 urn:ietf:params:rtp-hdrext:sdes:mid",
            ),
            offer.replace(
                "urn:ietf:params:rtp-hdrext:sdes:mid",
                "https://unapproved.invalid/ext",
            ),
            offer.replace("RTP/SAVPF 0 8", "RTP/SAVPF 0 8 111"),
            offer
                .lines()
                .filter(|line| !line.starts_with("a=candidate:123"))
                .collect::<Vec<_>>()
                .join("\r\n")
                + "\r\n",
        ] {
            assert!(check(&bad).is_err(), "unsafe mutation accepted");
        }
    }

    #[test]
    fn loopback_origin_exception_does_not_apply_to_plain_rtp() {
        let plain = "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\nc=IN IP4 172.30.97.20\r\nm=audio 12000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n";
        assert!(
            validate(
                plain.as_bytes(),
                Transport::PlainRtp,
                &["172.30.97.20".parse().unwrap()],
                Some((12000, 13000)),
                &[Codec::Pcmu],
                None
            )
            .is_err()
        );
    }
}
