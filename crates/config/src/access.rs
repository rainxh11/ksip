//! Host-only configuration for an upstream-confirmed registration profile.
//! Parsing this profile does not enable it; the server must explicitly wire it.
use crate::{ConfigError, valid_domain};
use serde::Deserialize;
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    net::{IpAddr, SocketAddr},
    path::{Component, Path},
};

fn default_transactions_per_flow() -> usize {
    64
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccessConfig {
    /// Explicitly dialable local extensions. Empty disables outbound calls.
    #[serde(default)]
    pub dial_users: Vec<String>,
    /// Tenant-specific subsets whose union is exactly `dial_users`.
    #[serde(default)]
    pub tenant_dial_users: BTreeMap<String, Vec<String>>,
    /// Hide lower Via hops at this access edge; requires bounded native mappings.
    #[serde(default)]
    pub hide_via_topology: bool,
    pub ws_advertised: Option<SocketAddr>,
    pub wss_advertised: Option<SocketAddr>,
    pub advertised: SocketAddr,
    pub upstream: SocketAddr,
    pub allowed_sip_domain: String,
    pub upstream_realm: String,
    /// Relative sibling file containing short-lived upstream Digest credentials.
    pub credential_snapshot: String,
    pub credential_max_age_seconds: u64,
    pub pending_capacity: usize,
    /// Active and retained transactions sharing one authenticated WS flow.
    #[serde(default = "default_transactions_per_flow")]
    pub max_transactions_per_flow: usize,
    pub registration_timeout_ms: u64,
    pub accounts: Vec<AccessAccount>,
    pub introspection: IntrospectionConfig,
    pub push: Option<PushConfig>,
    /// Opt-in host-owned feature-event relay. Never included in guest configuration.
    pub feature_events: Option<FeatureEventsConfig>,
}
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FeatureEventsConfig {
    pub listen: SocketAddr,
    pub notifier: SocketAddr,
    pub backup_notifier: Option<SocketAddr>,
    pub service_token_ref: String,
    pub command: Option<CommandConfig>,
    pub trusted_isolated_network: bool,
}
/// One local operator can request a fixed event for one configured account.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandConfig {
    pub listen: SocketAddr,
    pub token_ref: String,
    pub sip_user: String,
    pub tenant_code: String,
}
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccessAccount {
    pub sip_user: String,
    pub identity_name: String,
    pub tenant_code: String,
    pub upstream_username: String,
}
#[derive(Clone, Deserialize)]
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
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PushConfig {
    /// Exact SIP host of the PBX's permanent mobile parking contacts.
    pub parking_host: String,
    pub journal_path: std::path::PathBuf,
    /// Maximum number of retained push effect IDs in the journal.
    #[serde(default = "default_journal_max_ids")]
    pub journal_max_ids: usize,
    pub endpoint: SocketAddr,
    pub hmac_secret_ref: String,
    pub timeout_ms: u64,
    pub trusted_isolated_network: bool,
}
fn default_journal_max_ids() -> usize {
    4096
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
    /// INVITE and BYE can both remain in the retransmission window after teardown.
    pub const MAX_TRANSACTIONS_PER_FLOW: usize = 512;

    pub(crate) fn validate(
        &self,
        udp: SocketAddr,
        domain: &str,
        ws: Option<SocketAddr>,
        wss: Option<SocketAddr>,
    ) -> Result<(), ConfigError> {
        if (self.hide_via_topology && self.push.is_some())
            || self.allowed_sip_domain != domain
            || !valid_domain(&self.allowed_sip_domain)
            || !valid_domain(&self.upstream_realm)
            || !private_endpoint(self.upstream)
            || !private_endpoint(self.advertised)
            || self.upstream == self.advertised
            || overlaps(udp, self.upstream)
            || ws.is_none() && wss.is_none()
            || wss.is_some_and(|a| a.port() == 0)
            || self.advertised != udp
            || !(1..=256).contains(&self.pending_capacity)
            || !(1..=Self::MAX_TRANSACTIONS_PER_FLOW).contains(&self.max_transactions_per_flow)
            || !(1_000..=32_000).contains(&self.registration_timeout_ms)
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
        for (listener, advertised) in [(ws, self.ws_advertised), (wss, self.wss_advertised)] {
            if advertised.is_some_and(|a| listener.is_none() || !private_endpoint(a))
                || (!self.dial_users.is_empty() && listener.is_some() && advertised.is_none())
            {
                return Err(ConfigError("invalid access call route"));
            }
        }
        let mut dial = HashSet::new();
        if self.dial_users.len() > 256
            || self.dial_users.iter().any(|user| {
                user.is_empty()
                    || user.len() > 32
                    || !user.bytes().all(|b| b.is_ascii_digit())
                    || !dial.insert(user)
            })
        {
            return Err(ConfigError("invalid access dial users"));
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
        if let Some(f) = &self.feature_events {
            if !private_endpoint(f.notifier)
                || f.backup_notifier
                    .is_some_and(|peer| !private_endpoint(peer))
                || !private_endpoint(f.listen)
                || f.listen == f.notifier
                || !f.trusted_isolated_network
                || !secret_reference(&f.service_token_ref)
                || f.service_token_ref == i.basic_secret_ref
                || self
                    .push
                    .as_ref()
                    .is_some_and(|p| p.hmac_secret_ref == f.service_token_ref)
            {
                return Err(ConfigError("invalid access feature events configuration"));
            }
            endpoints.push(f.notifier);
            endpoints.extend(f.backup_notifier);
            endpoints.push(f.listen);
            if let Some(c) = &f.command {
                if c.listen.ip() != std::net::Ipv4Addr::LOCALHOST
                    || c.listen.port() == 0
                    || !secret_reference(&c.token_ref)
                    || c.token_ref == f.service_token_ref
                    || c.token_ref == i.basic_secret_ref
                    || self
                        .push
                        .as_ref()
                        .is_some_and(|p| p.hmac_secret_ref == c.token_ref)
                    || !c
                        .sip_user
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
                    || !self
                        .accounts
                        .iter()
                        .any(|a| a.sip_user == c.sip_user && a.tenant_code == c.tenant_code)
                {
                    return Err(ConfigError("invalid local feature command"));
                }
                endpoints.push(c.listen);
            }
        }
        if let Some(p) = &self.push {
            if !private_endpoint(p.endpoint)
                || !valid_domain(&p.parking_host)
                || p.parking_host == domain
                || !p.journal_path.is_absolute()
                || p.journal_path.file_name().is_none()
                || p.journal_path
                    .components()
                    .any(|part| matches!(part, Component::ParentDir))
                || !(4096..=1_048_576).contains(&p.journal_max_ids)
                || (self.tenant_dial_users.is_empty()
                    && self
                        .accounts
                        .windows(2)
                        .any(|pair| pair[0].tenant_code != pair[1].tenant_code))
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
        if self.accounts.is_empty() || self.accounts.len() > 256 {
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
                        .or_else(|| account.sip_user.strip_prefix("d-"))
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
        let tenants: HashSet<_> = self
            .accounts
            .iter()
            .map(|a| a.tenant_code.as_str())
            .collect();
        if !self.tenant_dial_users.is_empty() {
            let mut union = HashSet::new();
            if self.tenant_dial_users.len() != tenants.len() {
                return Err(ConfigError("invalid tenant dial users"));
            }
            for (tenant, users) in &self.tenant_dial_users {
                let mut local = HashSet::new();
                if !tenants.contains(tenant.as_str()) || users.len() > 256 {
                    return Err(ConfigError("invalid tenant dial users"));
                }
                for user in users {
                    if !dial.contains(user) || !local.insert(user) {
                        return Err(ConfigError("invalid tenant dial users"));
                    }
                    union.insert(user);
                }
            }
            if union != dial {
                return Err(ConfigError("invalid tenant dial users"));
            }
        } else if tenants.len() > 1 && !self.dial_users.is_empty() {
            return Err(ConfigError("missing tenant dial users"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const GOOD: &str = r#"
dial_users = ['11', '12', '13']
ws_advertised = '127.0.0.1:8080'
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
parking_host = 'park.lab.invalid'
journal_path = '/var/lib/ksip/registration.log'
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
    fn transaction_budget_is_bounded_per_flow() {
        assert_eq!(parse(GOOD).max_transactions_per_flow, 64);
        for (size, allowed) in [
            (0, false),
            (1, true),
            (256, true),
            (512, true),
            (513, false),
        ] {
            let text = format!("max_transactions_per_flow = {size}\n{GOOD}");
            assert_eq!(check(&text).is_ok(), allowed);
        }
    }

    #[test]
    fn feature_events_are_opt_in_host_only_and_endpoints_cannot_overlap() {
        assert!(parse(GOOD).feature_events.is_none());
        let enabled = format!(
            "{GOOD}\n[feature_events]\nlisten='127.0.0.1:5070'\nnotifier='127.0.0.1:5071'\nservice_token_ref='env:KSIP_FEATURE_KEY'\ntrusted_isolated_network=true\n"
        );
        assert!(check(&enabled).is_ok());
        let command = format!(
            "{enabled}[feature_events.command]\nlisten='127.0.0.1:8090'\ntoken_ref='env:KSIP_COMMAND'\nsip_user='alice'\ntenant_code='tenant1'\n"
        );
        assert!(check(&command).is_ok());
        for bad in [
            command.replace("127.0.0.1:8090", "0.0.0.0:8090"),
            command.replace("127.0.0.1:8090", "10.1.2.3:8090"),
            command.replace("127.0.0.1:8090", "127.0.0.1:5070"),
            command.replace("env:KSIP_COMMAND", "env:KSIP_FEATURE_KEY"),
            command.replace("env:KSIP_COMMAND", "env:KSIP_AUTH_KEY"),
            command.replace("env:KSIP_COMMAND", "env:KSIP_PUSH_KEY"),
            command.replace("sip_user='alice'", "sip_user='bob'"),
            command.replace("tenant_code='tenant1'", "tenant_code='tenant2'"),
        ] {
            assert!(check(&bad).is_err());
        }
        let with_backup = |peer: &str| format!("{enabled}backup_notifier='{peer}'\n");
        assert!(check(&with_backup("127.0.0.1:5072")).is_ok());
        for invalid in [
            "127.0.0.1:5070",
            "127.0.0.1:5071",
            "127.0.0.1:5062",
            "127.0.0.1:0",
            "8.8.8.8:5072",
        ] {
            assert!(check(&with_backup(invalid)).is_err());
        }
        for bad in [
            enabled.replace("127.0.0.1:5070", "127.0.0.1:5060"),
            enabled.replace("127.0.0.1:5071", "127.0.0.1:5070"),
            enabled.replace("127.0.0.1:5071", "127.0.0.1:5062"),
            enabled.replace("127.0.0.1:5071", "8.8.8.8:5071"),
            enabled.replace("env:KSIP_FEATURE_KEY", "env:KSIP_AUTH_KEY"),
            enabled.replace("env:KSIP_FEATURE_KEY", "env:KSIP_PUSH_KEY"),
            enabled.replace("env:KSIP_FEATURE_KEY", "inline-secret"),
            enabled.replace(
                "trusted_isolated_network=true",
                "trusted_isolated_network=false",
            ),
        ] {
            assert!(check(&bad).is_err());
        }
    }
    #[test]
    fn push_journal_capacity_defaults_and_accepts_inclusive_bounds() {
        assert_eq!(parse(GOOD).push.unwrap().journal_max_ids, 4096);
        for value in [4096, 1_048_576] {
            let profile = GOOD.replace("[push]", &format!("[push]\njournal_max_ids = {value}"));
            assert_eq!(parse(&profile).push.unwrap().journal_max_ids, value);
            assert!(check(&profile).is_ok());
        }
    }
    #[test]
    fn push_journal_capacity_rejects_out_of_range_and_invalid_types() {
        for value in ["0", "4095", "1048577"] {
            let profile = GOOD.replace("[push]", &format!("[push]\njournal_max_ids = {value}"));
            assert!(check(&profile).is_err(), "accepted {value}");
        }
        for value in ["-1", "'4096'", "4096.0", "true", "[]"] {
            let profile = GOOD.replace("[push]", &format!("[push]\njournal_max_ids = {value}"));
            assert!(
                toml::from_str::<AccessConfig>(&profile).is_err(),
                "accepted {value}"
            );
        }
    }
    #[test]
    fn via_topology_is_explicit_and_disallows_push_parking() {
        assert!(!parse(GOOD).hide_via_topology);
        let enabled = GOOD.replace("dial_users =", "hide_via_topology = true\ndial_users =");
        assert!(check(&enabled).is_err());
        let no_push = enabled.split("[push]").next().unwrap();
        assert!(check(no_push).is_ok());
    }
    #[test]
    fn rejects_unsafe_fields_and_untrusted_networks() {
        for bad in [
            GOOD.replace("park.lab.invalid", "sip.lab.invalid"),
            GOOD.replace("park.lab.invalid", "bad/host"),
            GOOD.replace("ws_advertised = '127.0.0.1:8080'", ""),
            GOOD.replace("127.0.0.1:8080", "0.0.0.0:8080"),
            GOOD.replace("'11', '12'", "'11', '11'"),
            GOOD.replace("'11', '12'", "'11', '1@x'"),
            GOOD.replace("/var/lib/ksip/registration.log", "../journal.log"),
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
        let with_desktop = with_mobile.replace("m-alice", "d-alice");
        assert!(check(&with_desktop).is_ok());
        assert!(check(&with_desktop.replace("d-alice", "d-mallory")).is_err());
        assert!(check(&with_desktop.replace("d-alice.tenant1", "d-alice.other")).is_err());
        assert!(
            check(&with_mobile.replace("identity_name='alice'", "identity_name='ALICE'")).is_err()
        );
        assert!(check(&with_mobile.replace("m-alice.tenant1", "m-alice.other")).is_err());
        assert!(check(&with_mobile.replace("sip_user='m-alice'", "sip_user='mallory'")).is_err());
    }
    #[test]
    fn multi_tenant_dial_scopes_must_cover_accounts_and_union() {
        let multi = GOOD.replace("[introspection]", "[[accounts]]\nsip_user='bob'\nidentity_name='bob'\ntenant_code='tenant2'\nupstream_username='bob.tenant2'\n[introspection]");
        assert!(check(&multi).is_err());
        let scoped = multi.replace(
            "dial_users = ['11', '12', '13']",
            "dial_users = ['11', '12', '13']\ntenant_dial_users = { tenant1 = ['11', '12'], tenant2 = ['13'] }",
        );
        assert!(check(&scoped).is_ok());
        assert!(check(&scoped.replace("tenant2 = ['13']", "tenant3 = ['13']")).is_err());
        assert!(check(&scoped.replace("tenant2 = ['13']", "tenant2 = []")).is_err());
        assert!(check(&scoped.replace("tenant2 = ['13']", "tenant2 = ['13', '13']")).is_err());
    }
    #[test]
    fn startup_separates_local_and_upstream_registration_and_keeps_secrets_out_of_guest() {
        let path = std::env::temp_dir().join(format!("ksip-access-{}.toml", std::process::id()));
        let nested = GOOD
            .replace("[[accounts]]", "[[access.accounts]]")
            .replace("[introspection]", "[access.introspection]")
            .replace("[push]", "[access.push]");
        let text = format!(
            "[server]\nlisten='127.0.0.1:5060'\nworkers=1\nqueue_capacity=8\n[routing]\ncomponent='none.wasm'\n[application]\ndomain='sip.lab.invalid'\n[registrar]\ncredentials='none.ha1'\nnonce_ttl_seconds=30\nadvertised='127.0.0.1:5060'\n[websocket]\nws_listen='127.0.0.1:8080'\n[access]\n{nested}"
        );
        std::fs::write(&path, &text).unwrap();
        let err = super::super::Config::load(&path).unwrap_err();
        assert_eq!(err.to_string(), "incompatible access configuration");
        let component = path.with_extension("wasm");
        let (before, rest) = text.split_once("[registrar]").unwrap();
        let (_, after) = rest.split_once("[websocket]").unwrap();
        let profile = format!("{before}[websocket]{after}").replace(
            "none.wasm",
            component.file_name().unwrap().to_str().unwrap(),
        );
        std::fs::write(&component, b"component contents checked by runtime").unwrap();
        std::fs::write(&path, &profile).unwrap();
        let loaded = super::super::Config::load(&path).unwrap();
        assert!(loaded.access.is_some() && loaded.registrar.is_none());
        let proxied = profile
            .replace("ws_listen='127.0.0.1:8080'", "ws_listen='10.1.0.3:8080'")
            .replace("[websocket]", "[websocket]\ntrusted_wss_proxy='10.1.0.2'");
        std::fs::write(&path, &proxied).unwrap();
        assert_eq!(
            super::super::Config::load(&path).unwrap_err().to_string(),
            "invalid access call route"
        );
        let routed = proxied.replace("[access]", "[access]\nwss_advertised='10.1.0.2:443'");
        std::fs::write(&path, routed).unwrap();
        assert!(super::super::Config::load(&path).is_ok());
        assert_eq!(loaded.config_json, br#"{"domain":"sip.lab.invalid"}"#);
        for invalid in [
            profile.replace("workers=1", "workers=9"),
            profile.replace("pending_capacity = 64", "pending_capacity = 257"),
            profile.replace(
                "registration_timeout_ms = 3000",
                "registration_timeout_ms = 999",
            ),
            profile.replace("listen='127.0.0.1:5060'", "listen='0.0.0.0:5060'"),
        ] {
            std::fs::write(&path, invalid).unwrap();
            assert!(super::super::Config::load(&path).is_err());
        }
        std::fs::remove_file(path).unwrap();
        std::fs::remove_file(component).unwrap();
    }
}
