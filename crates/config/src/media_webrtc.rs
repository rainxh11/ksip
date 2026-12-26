//! Host-only fixed media peers for the isolated WebRTC-to-RTP proxy profile.
use crate::{ConfigError, MediaConfig, Proxy};
use serde::Deserialize;
use std::net::IpAddr;

#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MediaWebRtc {
    pub browser_ip: IpAddr,
    pub pbx_ip: IpAddr,
}

pub(super) fn validate(
    value: MediaWebRtc,
    proxy: &Proxy,
    media: &MediaConfig,
) -> Result<MediaWebRtc, ConfigError> {
    let private = |ip: IpAddr| matches!(ip, IpAddr::V4(v4) if v4.is_private() && !matches!(v4.octets()[3], 0 | 255));
    if !private(value.browser_ip)
        || !private(value.pbx_ip)
        || !private(proxy.trusted_ingress.ip())
        || value.pbx_ip != proxy.upstream.ip()
        || proxy.trusted_ingress.ip() == proxy.upstream.ip()
        || value.browser_ip == value.pbx_ip
        || [proxy.advertised.ip(), media.endpoint.ip(), media.relay_ip]
            .contains(&proxy.trusted_ingress.ip())
        || [proxy.advertised.ip(), media.endpoint.ip(), media.relay_ip].contains(&value.browser_ip)
        || [proxy.advertised.ip(), media.endpoint.ip(), media.relay_ip].contains(&value.pbx_ip)
    {
        return Err(ConfigError("invalid WebRTC media peers"));
    }
    Ok(value)
}
