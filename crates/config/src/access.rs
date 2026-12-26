//! Host-only configuration for an upstream-confirmed registration profile.
//! Parsing this profile does not enable it; the server must explicitly wire it.
use crate::{ConfigError, valid_domain};
use serde::Deserialize;
use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, SocketAddr},
    path::{Component, Path},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccessConfig {
    pub advertised: SocketAddr,
    pub upstream: SocketAddr,
    pub allowed_sip_domain: String,
    pub upstream_realm: String,
    /// Relative sibling file containing short-lived upstream Digest credentials.
    pub credential_snapshot: String,
    pub credential_max_age_seconds: u64,
    pub pending_capacity: usize,
    pub registration_timeout_ms: u64,
    pub accounts: Vec<AccessAccount>,
    pub introspection: IntrospectionConfig,
    pub push: Option<PushConfig>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccessAccount {
    pub sip_user: String,
    pub identity_name: String,
    pub tenant_code: String,
    pub upstream_username: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IntrospectionConfig {
    pub endpoint: SocketAddr,
    pub path: String,
    pub tenant_header: String,
    pub basic_secret_ref: String,
    pub issuer: String,
    pub audience: String,
    pub timeout_ms: u64,
    /// Cleartext service traffic is permitted only on an explicitly isolated network.
    pub trusted_isolated_network: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PushConfig {
    pub endpoint: SocketAddr,
    pub hmac_secret_ref: String,
    pub timeout_ms: u64,
    pub trusted_isolated_network: bool,
}
fn atom(s: &str, max: usize) -> bool {
    !s.is_empty()
        && s.len() <= max
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.@".contains(&b))
}
fn private_endpoint(addr: SocketAddr) -> bool {
    matches!(addr.ip(), IpAddr::V4(ip) if (ip.is_private() || ip.is_loopback()) && !matches!(ip.octets()[3], 0 | 255))
        && addr.port() != 0
}
fn secret_reference(value: &str) -> bool {
    value.strip_prefix("env:").is_some_and(|name| {
        !name.is_empty()
            && name.len() <= 128
            && name
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_uppercase() || b == b'_')
            && name
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
    })
}
fn sibling_file(value: &str) -> bool {
    let mut components = Path::new(value).components();
    value.len() <= 128
        && !value.contains('\\')
        && matches!(components.next(), Some(Component::Normal(_)))
        && components.next().is_none()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        && value.ends_with(".json")
}
fn valid_issuer(value: &str) -> bool {
    let Some(rest) = value
        .strip_prefix("https://")
        .or_else(|| value.strip_prefix("http://"))
    else {
        return false;
    };
    if value.len() > 512
        || rest.is_empty()
        || !rest
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~:/".contains(&b))
    {
        return false;
    }
    let authority = rest.split('/').next().unwrap_or("");
    let mut parts = authority.split(':');
    let Some(host) = parts.next() else {
        return false;
    };
    valid_domain(host)
        && parts
            .next()
            .is_none_or(|port| !port.is_empty() && port.parse::<u16>().is_ok_and(|p| p != 0))
        && parts.next().is_none()
}
fn overlaps(listener: SocketAddr, endpoint: SocketAddr) -> bool {
    listener.port() == endpoint.port()
        && (listener.ip().is_unspecified()
            || listener.ip() == endpoint.ip()
            || matches!(listener.ip(), IpAddr::V6(ip) if ip.to_ipv4_mapped().is_some_and(|v| IpAddr::V4(v) == endpoint.ip())))
}
impl AccessConfig {
    pub(crate) fn validate(
        &self,
        udp: SocketAddr,
        domain: &str,
        ws: Option<SocketAddr>,
        wss: Option<SocketAddr>,
    ) -> Result<(), ConfigError> {
        if self.allowed_sip_domain != domain
            || !valid_domain(&self.allowed_sip_domain)
            || !valid_domain(&self.upstream_realm)
            || !private_endpoint(self.upstream)
            || !private_endpoint(self.advertised)
            || self.upstream == self.advertised
            || overlaps(udp, self.upstream)
            || ws.is_none() && wss.is_none()
            || wss.is_some_and(|a| a.port() == 0)
            || !(1..=4096).contains(&self.pending_capacity)
            || !(100..=120_000).contains(&self.registration_timeout_ms)
            || !(1..=300).contains(&self.credential_max_age_seconds)
            || !sibling_file(&self.credential_snapshot)
        {
            return Err(ConfigError("invalid access configuration"));
        }
        if ws.is_some_and(|a| !private_endpoint(a)) {
            return Err(ConfigError(
                "cleartext websocket requires an isolated listener",
            ));
        }
        let i = &self.introspection;
        if !private_endpoint(i.endpoint)
            || !i.trusted_isolated_network
            || !i.path.starts_with('/')
            || i.path.len() > 256
            || !i
                .path
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"/-_.".contains(&b))
            || !atom(&i.tenant_header, 128)
            || !secret_reference(&i.basic_secret_ref)
            || !valid_issuer(&i.issuer)
            || !atom(&i.audience, 128)
            || !(1..=10_000).contains(&i.timeout_ms)
        {
            return Err(ConfigError("invalid access introspection configuration"));
        }
        let mut endpoints = vec![self.upstream, self.advertised, i.endpoint];
        if let Some(p) = &self.push {
            if !private_endpoint(p.endpoint)
                || !p.trusted_isolated_network
                || !secret_reference(&p.hmac_secret_ref)
                || !(1..=5_000).contains(&p.timeout_ms)
            {
                return Err(ConfigError("invalid access push configuration"));
            }
            endpoints.push(p.endpoint);
        }
        for (index, endpoint) in endpoints.iter().enumerate() {
            if endpoints[..index].contains(endpoint)
                || (index != 1 && overlaps(udp, *endpoint))
                || ws.is_some_and(|a| overlaps(a, *endpoint))
                || wss.is_some_and(|a| overlaps(a, *endpoint))
            {
                return Err(ConfigError("access endpoints overlap"));
            }
        }
        if self.accounts.is_empty() || self.accounts.len() > 1024 {
            return Err(ConfigError("invalid access accounts"));
        }
        let mut sip = HashSet::new();
        let mut identity = HashMap::new();
        let mut upstream = HashSet::new();
        for account in &self.accounts {
            if !atom(&account.sip_user, 128)
                || !atom(&account.identity_name, 128)
                || !atom(&account.tenant_code, 128)
                || !atom(&account.upstream_username, 128)
                || !sip.insert(account.sip_user.to_ascii_lowercase())
                || !(account
                    .sip_user
                    .eq_ignore_ascii_case(&account.identity_name)
                    || account
                        .sip_user
                        .strip_prefix("m-")
                        .is_some_and(|alias| alias.eq_ignore_ascii_case(&account.identity_name)))
                || account.upstream_username
                    != format!("{}.{}", account.sip_user, account.tenant_code)
                || identity
                    .insert(
                        (
                            account.identity_name.to_ascii_lowercase(),
                            account.tenant_code.clone(),
                        ),
                        account.identity_name.as_str(),
                    )
                    .is_some_and(|old| old != account.identity_name)
                || !upstream.insert(account.upstream_username.to_ascii_lowercase())
            {
                return Err(ConfigError("invalid access account mapping"));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const GOOD: &str = r#"
advertised = '127.0.0.1:5060'
upstream = '127.0.0.1:5062'
allowed_sip_domain = 'sip.lab.invalid'
upstream_realm = 'pbx.lab.invalid'
credential_snapshot = 'digest.json'
credential_max_age_seconds = 60
pending_capacity = 64
registration_timeout_ms = 3000
[[accounts]]
sip_user = 'alice'
identity_name = 'alice'
tenant_code = 'tenant1'
upstream_username = 'alice.tenant1'
[introspection]
endpoint = '127.0.0.1:8081'
path = '/connect/introspect'
tenant_header = 'tenant1'
basic_secret_ref = 'env:KSIP_AUTH_KEY'
issuer = 'https://identity.lab.invalid'
audience = 'api-client'
timeout_ms = 2000
trusted_isolated_network = true
[push]
endpoint = '127.0.0.1:8082'
hmac_secret_ref = 'env:KSIP_PUSH_KEY'
timeout_ms = 2000
trusted_isolated_network = true
"#;
    fn parse(text: &str) -> AccessConfig {
        toml::from_str(text).unwrap()
    }
    fn check(text: &str) -> Result<(), ConfigError> {
        parse(text).validate(
            "127.0.0.1:5060".parse().unwrap(),
            "sip.lab.invalid",
            Some("127.0.0.1:8080".parse().unwrap()),
            None,
        )
    }
    #[test]
    fn accepts_scoped_synthetic_profile() {
        assert!(check(GOOD).is_ok());
    }
    #[test]
    fn rejects_unsafe_fields_and_untrusted_networks() {
        for bad in [
            GOOD.replace("127.0.0.1:5062", "8.8.8.8:5062"),
            GOOD.replace("127.0.0.1:8081", "127.0.0.1:5060"),
            GOOD.replace("127.0.0.1:8082", "127.0.0.1:8081"),
            GOOD.replace("digest.json", "../digest.json"),
            GOOD.replace("digest.json", "secrets\\digest.json"),
            GOOD.replace(
                "credential_max_age_seconds = 60",
                "credential_max_age_seconds = 301",
            ),
            GOOD.replace("pending_capacity = 64", "pending_capacity = 0"),
            GOOD.replace("env:KSIP_AUTH_KEY", "inline-secret"),
            GOOD.replace("env:KSIP_PUSH_KEY", "env:bad"),
            GOOD.replace(
                "trusted_isolated_network = true",
                "trusted_isolated_network = false",
            ),
            GOOD.replace("sip.lab.invalid", "other.lab.invalid"),
            GOOD.replace(
                "https://identity.lab.invalid",
                "https://user@identity.lab.invalid",
            ),
            GOOD.replace("/connect/introspect", "//evil?token=1"),
            GOOD.replace("tenant1", "tenant/1"),
        ] {
            assert!(check(&bad).is_err(), "invalid profile accepted");
        }
        assert!(
            parse(GOOD)
                .validate(
                    "127.0.0.1:5060".parse().unwrap(),
                    "sip.lab.invalid",
                    None,
                    None
                )
                .is_err()
        );
        assert!(
            parse(GOOD)
                .validate(
                    "127.0.0.1:5060".parse().unwrap(),
                    "sip.lab.invalid",
                    Some("0.0.0.0:8080".parse().unwrap()),
                    None
                )
                .is_err()
        );
    }
    #[test]
    fn rejects_unknown_fields_and_duplicate_accounts() {
        assert!(
            toml::from_str::<AccessConfig>(&GOOD.replacen(
                "pending_capacity = 64",
                "pending_capacity = 64\npassword = 'synthetic'",
                1
            ))
            .is_err()
        );
        let duplicated = GOOD.replace("[introspection]", "[[accounts]]\nsip_user='ALICE'\nidentity_name='alice'\ntenant_code='tenant1'\nupstream_username='ALICE.tenant1'\n[introspection]");
        assert!(check(&duplicated).is_err());
    }
    #[test]
    fn permits_only_exact_named_aliases_for_same_identity() {
        let with_mobile = GOOD.replace("[introspection]", "[[accounts]]\nsip_user='m-alice'\nidentity_name='alice'\ntenant_code='tenant1'\nupstream_username='m-alice.tenant1'\n[introspection]");
        assert!(check(&with_mobile).is_ok());
        assert!(
            check(&with_mobile.replace("identity_name='alice'", "identity_name='ALICE'")).is_err()
        );
        assert!(check(&with_mobile.replace("m-alice.tenant1", "m-alice.other")).is_err());
        assert!(check(&with_mobile.replace("sip_user='m-alice'", "sip_user='mallory'")).is_err());
    }
    #[test]
    fn startup_explicitly_rejects_valid_unwired_profile() {
        let path = std::env::temp_dir().join(format!("ksip-access-{}.toml", std::process::id()));
        let nested = GOOD
            .replace("[[accounts]]", "[[access.accounts]]")
            .replace("[introspection]", "[access.introspection]")
            .replace("[push]", "[access.push]");
        let text = format!(
            "[server]\nlisten='127.0.0.1:5060'\nworkers=1\nqueue_capacity=8\n[routing]\ncomponent='none.wasm'\n[application]\ndomain='sip.lab.invalid'\n[registrar]\ncredentials='none.ha1'\nnonce_ttl_seconds=30\nadvertised='127.0.0.1:5060'\n[websocket]\nws_listen='127.0.0.1:8080'\n[access]\n{nested}"
        );
        std::fs::write(&path, text).unwrap();
        let err = super::super::Config::load(&path).unwrap_err();
        std::fs::remove_file(path).unwrap();
        assert_eq!(err.to_string(), "access profile is not yet enabled");
    }
}
