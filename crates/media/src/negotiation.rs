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
    let mut candidates = 0;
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
            if let Some(rest) = x.strip_prefix("candidate:") {
                if transport != Transport::WebRtc || !m || candidates >= 8 {
                    return Err(Error::Invalid);
                }
                let p: Vec<_> = rest.split_ascii_whitespace().collect();
                if p.len() != 8
                    || p[0].is_empty()
                    || p[1] != "1"
                    || !p[2].eq_ignore_ascii_case("udp")
                    || p[3].parse::<u32>().is_err()
                    || !address_ok(p[4], false)
                    || !port_ok(p[5], false)
                    || p[6] != "typ"
                    || !["host", "srflx", "relay"].contains(&p[7])
                {
                    return Err(Error::Invalid);
                }
                candidates += 1;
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
            } else if let Some(value) = x.strip_prefix("rtcp:") {
                let p: Vec<_> = value.split_ascii_whitespace().collect();
                if p.is_empty()
                    || !(p[0] == "0" || port_ok(p[0], transport == Transport::WebRtc))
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
            && !(ice_user && ice_pwd && fingerprint && setup && mux && candidates > 0))
        || (transport == Transport::PlainRtp
            && (ice_user || ice_pwd || fingerprint || setup || mux || candidates > 0))
    {
        return Err(Error::Invalid);
    }
    Ok(())
}
