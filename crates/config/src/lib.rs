//! Strict, bounded configuration for the local routing fixture.
mod access;
pub mod external;
mod media_webrtc;
mod reload;
pub use access::{
    AccessAccount, AccessConfig, FeatureEventsConfig, IntrospectionConfig, PushConfig,
};
pub use media_webrtc::MediaWebRtc;
pub use reload::{Candidate, ReloadConfig, Startup as ReloadStartup};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fmt,
    fs::{File, OpenOptions},
    io::Read,
    net::{IpAddr, SocketAddr},
    path::{Component, Path, PathBuf},
};
use zeroize::Zeroizing;

const CONFIG_LIMIT: u64 = 64 * 1024;
const COMPONENT_LIMIT: u64 = 8 * 1024 * 1024;

/// A validated configuration and guest-only snapshot.
pub struct Config {
    pub external: Option<external::Profile>,
    /// Host-only upstream-confirmed access profile, isolated from guest configuration.
    pub access: Option<AccessConfig>,
    pub listen: SocketAddr,
    pub workers: usize,
    pub queue_capacity: usize,
    pub domain: String,
    pub component: Vec<u8>,
    pub config_json: Vec<u8>,
    pub config_digest: String,
    pub allow_edits: bool,
    /// Explicit typed 0.2 profile; absent means legacy routing.
    pub scoped_grants: Option<ScopedGrantsConfig>,
    /// Enables the restricted C# clock linker for an explicitly selected profile.
    pub csharp_clock: bool,
    /// Enables the restricted C# linker for the access profile only.
    pub csharp_access: bool,
    /// Opt in to read-only UDP routing for the desk-phone registrar.
    pub csharp_desk: bool,
    /// Trusted, explicitly configured forwarding fixture; absent means no proxy.
    pub proxy: Option<Proxy>,
    /// Host-only registrar configuration and precomputed credentials.
    pub registrar: Option<RegistrarConfig>,
    /// Optional stream listeners; TLS identity remains host-only.
    pub stream: Option<StreamConfig>,
    /// Explicit fixed reliable upstream settings.
    pub outbound: Option<OutboundConfig>,
    /// Optional native SIP WebSocket listeners and explicit browser origins.
    pub websocket: Option<WebSocketConfig>,
    /// Pinned local signed reload policy, limited to the single-proxy profile.
    pub reload: Option<ReloadConfig>,
    /// Opt-in fixed named service adapters, never exposed to guests as sockets.
    pub services: Option<Services>,
    /// Fixed RTPengine endpoint and approved relay address, unavailable to guests.
    pub media: Option<MediaConfig>,
    /// Existing private native recovery journal directory, unavailable to guests.
    pub media_recovery: Option<MediaRecoveryConfig>,
    /// Explicit private browser and PBX media addresses for the standalone UDP bridge.
    pub media_webrtc: Option<MediaWebRtc>,
    /// Optional strictly pinned two-member UDP dispatcher.
    pub dispatcher: Option<DispatcherConfig>,
    /// Optional single-tenant synthetic CDR profile for the standalone UDP proxy.
    pub cdr: Option<CdrConfig>,
    /// Opt-in standalone UDP maintenance drain.
    pub maintenance: Option<MaintenanceConfig>,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MaintenanceConfig {
    pub timeout_ms: u64,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CdrConfig {
    pub producer_dir: std::path::PathBuf,
    pub consumer_dir: std::path::PathBuf,
    pub records: usize,
    pub bytes: usize,
    pub retention_seconds: u64,
}

/// Operator-supplied capabilities. Missing fields grant nothing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ScopedGrantsConfig {
    pub read_request_uri: bool,
    pub rewrite_request_uri: bool,
    pub append_header: bool,
    pub relay: bool,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DispatcherConfig {
    /// Allow the trusted edge to bind a consultation to a live caller dialog.
    #[serde(default)]
    pub consultation_affinity: bool,
    pub interval_ms: u64,
    pub timeout_ms: u64,
    pub failures: u16,
    pub successes: u16,
    /// Optional existing private operator directory containing dispatcher.sock.
    pub control_dir: Option<std::path::PathBuf>,
    pub members: Vec<DispatcherMember>,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DispatcherMember {
    pub id: String,
    pub nameserver: SocketAddr,
    pub owner: String,
    pub target: String,
    pub expected: SocketAddr,
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MediaConfig {
    pub endpoint: SocketAddr,
    pub relay_ip: IpAddr,
    pub port_min: u16,
    pub port_max: u16,
    #[serde(default)]
    pub delayed_offer: bool,
}
impl fmt::Debug for MediaConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MediaConfig { [redacted] }")
    }
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MediaRecoveryConfig {
    pub directory: PathBuf,
}
impl fmt::Debug for MediaRecoveryConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MediaRecoveryConfig { [redacted] }")
    }
}

/// Operator-granted addresses for the three named service adapters.
#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Services {
    pub rest: SocketAddr,
    pub postgres: SocketAddr,
    pub mariadb: SocketAddr,
}
impl fmt::Debug for Services {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Services { [redacted] }")
    }
}

/// Bounded native TCP/TLS listener settings.
pub struct StreamConfig {
    pub tcp_listen: Option<SocketAddr>,
    pub tls: Option<StreamTls>,
}

/// Test-profile mutual TLS identity and client trust material.
pub struct StreamTls {
    pub listen: SocketAddr,
    pub certificate: Vec<u8>,
    pub private_key: Zeroizing<Vec<u8>>,
    pub client_ca: Vec<u8>,
}

pub enum OutboundConfig {
    Tcp,
    Tls(OutboundTls),
}

pub struct OutboundTls {
    pub server_name: String,
    pub certificate: Vec<u8>,
    pub private_key: Zeroizing<Vec<u8>>,
    pub server_ca: Vec<u8>,
}

pub struct WebSocketConfig {
    pub ws_listen: Option<SocketAddr>,
    /// Private TLS terminator that overwrites X-Forwarded-Proto on upgrade.
    pub trusted_wss_proxy: Option<IpAddr>,
    pub wss: Option<WebSocketTls>,
    pub allowed_origins: Vec<String>,
    /// Opt in to direct calls between locally registered WebSocket flows.
    pub registrar_calls: bool,
}

pub struct WebSocketTls {
    pub listen: SocketAddr,
    pub certificate: Vec<u8>,
    pub private_key: Zeroizing<Vec<u8>>,
}

/// Host-only registrar settings; deliberately has no Debug implementation.
pub struct RegistrarConfig {
    pub credentials: ksip_registrar::auth::Credentials,
    pub nonce_ttl_seconds: u32,
    pub advertised: SocketAddr,
    pub persistence: Option<RegistrarPersistence>,
    /// Direct authenticated UDP only; source flow is never persisted.
    pub received_udp: bool,
    /// Fixed host-only destination for registrar event packages, when enabled.
    pub event_peer: Option<SocketAddr>,
    /// Optional host-only alternate event peer for initial subscriptions.
    pub backup_event_peer: Option<SocketAddr>,
    pub cluster: Option<RegistrarCluster>,
}

/// Fixed same-host peer identities are supplied and fenced by the supervisor.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistrarCluster {
    pub role: String,
    /// Upper bound for resolving a guest-approved offline logical destination.
    /// Zero retains immediate 404 on an empty registration.
    #[serde(default)]
    pub registration_wait_ms: u64,
    pub node: u64,
    pub epoch: u64,
    pub peer_node: u64,
    pub peer_epoch: u64,
    pub peer_uid: u32,
    pub peer_pid: u32,
    pub peer_sip: SocketAddr,
    pub socket_dir: String,
    pub checkpoint_dir: Option<String>,
    pub tenant: String,
    pub aors: Vec<String>,
}

/// Host-only snapshot settings. Generation is an independent trusted boot fence.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistrarPersistence {
    pub directory: String,
    pub key_ref: String,
    pub expected_generation: u64,
    pub allowed: Vec<DurableContact>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DurableContact {
    pub aor: String,
    pub contact: String,
}
fn valid_durable_contact(value: &str) -> bool {
    let Some(rest) = value.strip_prefix("sip:") else {
        return false;
    };
    let mut parts = rest.split(';');
    let Some((user, host)) = parts.next().and_then(|v| v.rsplit_once('@')) else {
        return false;
    };
    if user.is_empty()
        || user.len() > 128
        || !user
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.!*+'~".contains(&b))
    {
        return false;
    }
    if let Some(param) = parts.next()
        && (!param.eq_ignore_ascii_case("transport=udp") || parts.next().is_some())
    {
        return false;
    }
    let Ok(address) = host.parse::<SocketAddr>() else {
        return false;
    };
    address.port() != 0
        && match address.ip() {
            IpAddr::V4(ip) => !ip.is_unspecified() && !ip.is_multicast() && !ip.is_broadcast(),
            IpAddr::V6(ip) => {
                !ip.is_unspecified() && !ip.is_multicast() && ip.to_ipv4_mapped().is_none()
            }
        }
}

/// Host-only endpoint configuration for the restricted forwarding fixture.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Proxy {
    pub advertised: SocketAddr,
    pub trusted_ingress: SocketAddr,
    pub upstream: SocketAddr,
    pub target_domain: String,
    /// Maximum live and retained transactions, including in-dialog requests.
    #[serde(default = "default_transaction_limit")]
    pub max_transactions: usize,
    /// Optional per-IP UDP request budget for the two configured proxy peers.
    pub peer_request_rate: Option<u64>,
    /// Route out-of-dialog health OPTIONS from the configured UDP ingress locally.
    #[serde(default)]
    pub trusted_health_options: bool,
    pub group: Option<Group>,
}

fn default_transaction_limit() -> usize {
    1024
}

/// Host-only, fixed alternate and logical names for the proxy lab.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Group {
    pub alternate: SocketAddr,
    pub serial_domain: String,
    /// Allow one alternate on a matched 408 or 500 as well as 503.
    #[serde(default)]
    pub serial_failure_retry: bool,
    pub parallel_domain: String,
    pub redirect_domain: Option<String>,
    /// Operator assertion: both direct peers create at most one dialog per branch.
    #[serde(default)]
    pub media_single_dialog: bool,
}

// Avoid accidentally logging deployment data or component bytes.
impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Config { [redacted] }")
    }
}

/// Sanitized configuration error; never contains supplied values or paths.
#[derive(Debug)]
pub struct ConfigError(&'static str);
impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for ConfigError {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    external: Option<external::Profile>,
    access: Option<AccessConfig>,
    server: Server,
    routing: Routing,
    application: Application,
    proxy: Option<Proxy>,
    registrar: Option<RawRegistrar>,
    stream: Option<RawStream>,
    outbound: Option<RawOutbound>,
    websocket: Option<RawWebSocket>,
    reload: Option<reload::RawReload>,
    services: Option<Services>,
    media: Option<MediaConfig>,
    media_recovery: Option<MediaRecoveryConfig>,
    media_webrtc: Option<MediaWebRtc>,
    dispatcher: Option<DispatcherConfig>,
    cdr: Option<CdrConfig>,
    maintenance: Option<MaintenanceConfig>,
}

fn valid_state_directory_path(path: &Path) -> bool {
    path.is_absolute()
        && path.as_os_str().len() <= 256
        && !path.as_os_str().as_encoded_bytes().contains(&0)
        && !path
            .as_os_str()
            .as_encoded_bytes()
            .split(|c| *c == b'/')
            .any(|part| part == b"." || part == b"..")
        && path.components().any(|c| matches!(c, Component::Normal(_)))
        && path
            .components()
            .all(|c| matches!(c, Component::RootDir | Component::Normal(_)))
}

fn private_endpoint(addr: SocketAddr) -> bool {
    matches!(addr.ip(), IpAddr::V4(ip) if ip.is_private() && !matches!(ip.octets()[3], 0 | 255))
        && addr.port() != 0
}

fn validate_dispatcher(
    config: &DispatcherConfig,
    proxy: &Proxy,
    listen: SocketAddr,
) -> Result<(), ConfigError> {
    if config.members.len() != 2
        || !(100..=60_000).contains(&config.interval_ms)
        || !(10..=5_000).contains(&config.timeout_ms)
        || config.timeout_ms > config.interval_ms
        || !(1..=10).contains(&config.failures)
        || !(1..=10).contains(&config.successes)
        || proxy.group.is_some()
        || config.members[0].expected != proxy.upstream
    {
        return Err(ConfigError("invalid dispatcher configuration"));
    }
    if config.control_dir.as_ref().is_some_and(|path| {
        !path.is_absolute()
            || path.as_os_str().len() > 256
            || path.as_os_str().as_encoded_bytes().contains(&0)
            || path
                .as_os_str()
                .as_encoded_bytes()
                .split(|c| *c == b'/')
                .any(|part| part == b"." || part == b"..")
            || path
                .components()
                .any(|component| !matches!(component, Component::RootDir | Component::Normal(_)))
    }) {
        return Err(ConfigError("invalid dispatcher control directory"));
    }
    for member in &config.members {
        if member.id.is_empty()
            || member.id.len() > 64
            || !member
                .id
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"-_".contains(&c))
            || !private_endpoint(member.nameserver)
            || !private_endpoint(member.expected)
            || member.nameserver == member.expected
            || !valid_domain(&member.owner)
            || !valid_domain(&member.target)
            || member.owner == member.target
            || member.expected == proxy.trusted_ingress
            || member.expected == proxy.advertised
            || (!listen.ip().is_unspecified() && member.expected == listen)
        {
            return Err(ConfigError("invalid dispatcher member"));
        }
    }
    if config.members[0].id == config.members[1].id
        || config.members[0].expected == config.members[1].expected
    {
        return Err(ConfigError("duplicate dispatcher member"));
    }
    Ok(())
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawStream {
    tcp_listen: Option<SocketAddr>,
    tls_listen: Option<SocketAddr>,
    certificate: Option<String>,
    private_key: Option<String>,
    client_ca: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawOutbound {
    transport: String,
    server_name: Option<String>,
    certificate: Option<String>,
    private_key: Option<String>,
    server_ca: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawWebSocket {
    ws_listen: Option<SocketAddr>,
    trusted_wss_proxy: Option<IpAddr>,
    wss_listen: Option<SocketAddr>,
    certificate: Option<String>,
    private_key: Option<String>,
    #[serde(default)]
    allowed_origins: Vec<String>,
    #[serde(default)]
    registrar_calls: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRegistrar {
    credentials: String,
    nonce_ttl_seconds: u32,
    advertised: SocketAddr,
    persistence: Option<RegistrarPersistence>,
    #[serde(default)]
    received_udp: bool,
    event_peer: Option<SocketAddr>,
    backup_event_peer: Option<SocketAddr>,
    cluster: Option<RegistrarCluster>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Server {
    listen: SocketAddr,
    workers: usize,
    queue_capacity: usize,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Routing {
    component: String,
    #[serde(default)]
    allow_edits: bool,
    #[serde(default)]
    profile: Profile,
    scoped_grants: Option<ScopedGrantsConfig>,
}
#[derive(Default, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Profile {
    #[default]
    Strict,
    CsharpClock,
    CsharpProxy,
    CsharpMedia,
    CsharpDispatch,
    CsharpAccess,
    CsharpDesk,
    ScopedV02,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Application {
    domain: String,
}

fn normalize_endpoint(addr: SocketAddr) -> Result<SocketAddr, ConfigError> {
    let addr = match addr {
        SocketAddr::V6(v6) if v6.scope_id() != 0 => {
            return Err(ConfigError("invalid proxy endpoint"));
        }
        SocketAddr::V6(v6) => v6.ip().to_ipv4_mapped().map_or(SocketAddr::V6(v6), |ip| {
            SocketAddr::new(IpAddr::V4(ip), v6.port())
        }),
        _ => addr,
    };
    let valid_ip = match addr.ip() {
        IpAddr::V4(ip) => {
            let first = ip.octets()[0];
            first != 0 && first < 224 && !ip.is_broadcast()
        }
        IpAddr::V6(ip) => !ip.is_unspecified() && !ip.is_multicast(),
    };
    if addr.port() == 0 || !valid_ip {
        return Err(ConfigError("invalid proxy endpoint"));
    }
    Ok(addr)
}

fn validate_services(
    services: Services,
    listen: SocketAddr,
    proxy: &Proxy,
    stream: Option<&StreamConfig>,
) -> Result<Services, ConfigError> {
    let endpoints = [services.rest, services.postgres, services.mariadb];
    for (index, endpoint) in endpoints.iter().enumerate() {
        let IpAddr::V4(ip) = endpoint.ip() else {
            return Err(ConfigError("service endpoints require private IPv4"));
        };
        if !ip.is_private() || matches!(ip.octets()[3], 0 | 255) || endpoint.port() == 0 {
            return Err(ConfigError("invalid service endpoint"));
        }
        if endpoints[..index].contains(endpoint)
            || [proxy.advertised, proxy.trusted_ingress, proxy.upstream].contains(endpoint)
        {
            return Err(ConfigError(
                "service endpoints must be distinct from SIP endpoints",
            ));
        }
        let overlaps = |listener: SocketAddr| {
            listener.port() == endpoint.port()
                && (listener.ip().is_unspecified() || listener.ip() == endpoint.ip())
        };
        if overlaps(listen)
            || stream.is_some_and(|s| {
                s.tcp_listen.is_some_and(overlaps)
                    || s.tls.as_ref().is_some_and(|tls| overlaps(tls.listen))
            })
        {
            return Err(ConfigError("service endpoint conflicts with listener"));
        }
    }
    Ok(services)
}

fn validate_media(
    media: MediaConfig,
    listen: SocketAddr,
    proxy: &Proxy,
    stream: Option<&StreamConfig>,
) -> Result<MediaConfig, ConfigError> {
    let private = |ip: IpAddr| matches!(ip, IpAddr::V4(v4) if v4.is_private() && !matches!(v4.octets()[3], 0 | 255));
    if !private(media.endpoint.ip())
        || !private(media.relay_ip)
        || media.endpoint.port() == 0
        || media.port_min < 1024
        || media.port_max < media.port_min
        || media.port_max - media.port_min > 2_048
    {
        return Err(ConfigError("invalid media endpoint or relay address"));
    }
    let overlaps = |listener: SocketAddr| {
        listener.port() == media.endpoint.port()
            && (listener.ip().is_unspecified()
                || listener.ip() == media.endpoint.ip()
                || matches!(listener.ip(), IpAddr::V6(ip) if ip.to_ipv4_mapped().is_some_and(|mapped| IpAddr::V4(mapped) == media.endpoint.ip())))
    };
    if [proxy.advertised, proxy.trusted_ingress, proxy.upstream].contains(&media.endpoint)
        || proxy
            .group
            .as_ref()
            .is_some_and(|group| group.alternate == media.endpoint)
        || overlaps(listen)
        || stream.is_some_and(|s| {
            s.tcp_listen.is_some_and(overlaps)
                || s.tls.as_ref().is_some_and(|tls| overlaps(tls.listen))
        })
    {
        return Err(ConfigError("media endpoint conflicts with SIP endpoint"));
    }
    Ok(media)
}

fn validate_proxy(
    mut proxy: Proxy,
    listen: SocketAddr,
    local_domain: &str,
) -> Result<Proxy, ConfigError> {
    proxy.advertised = normalize_endpoint(proxy.advertised)?;
    proxy.trusted_ingress = normalize_endpoint(proxy.trusted_ingress)?;
    proxy.upstream = normalize_endpoint(proxy.upstream)?;
    if !(1..=32768).contains(&proxy.max_transactions) {
        return Err(ConfigError("invalid proxy transaction capacity"));
    }
    if proxy
        .peer_request_rate
        .is_some_and(|rate| !(100..=1000).contains(&rate))
    {
        return Err(ConfigError("invalid proxy peer request rate"));
    }
    if !valid_domain(&proxy.target_domain)
        || proxy.target_domain.parse::<IpAddr>().is_ok()
        || proxy.target_domain == local_domain
    {
        return Err(ConfigError("invalid proxy target domain"));
    }
    if proxy.advertised == proxy.trusted_ingress
        || proxy.advertised == proxy.upstream
        || proxy.trusted_ingress == proxy.upstream
    {
        return Err(ConfigError("proxy endpoints must be distinct"));
    }
    let listen_ip = match listen.ip() {
        IpAddr::V6(ip) => ip.to_ipv4_mapped().map_or(IpAddr::V6(ip), IpAddr::V4),
        ip => ip,
    };
    if listen.port() == proxy.upstream.port()
        && !listen_ip.is_unspecified()
        && listen_ip == proxy.upstream.ip()
    {
        return Err(ConfigError("proxy upstream conflicts with listener"));
    }
    if let Some(group) = &mut proxy.group {
        group.alternate = normalize_endpoint(group.alternate)?;
        if group.serial_failure_retry && group.media_single_dialog {
            return Err(ConfigError(
                "serial failure retry requires a signaling-only group",
            ));
        }
        if [proxy.advertised, proxy.trusted_ingress, proxy.upstream].contains(&group.alternate)
            || (listen.port() == group.alternate.port()
                && !listen_ip.is_unspecified()
                && listen_ip == group.alternate.ip())
        {
            return Err(ConfigError("proxy alternate conflicts with an endpoint"));
        }
        for domain in [&group.serial_domain, &group.parallel_domain]
            .into_iter()
            .chain(group.redirect_domain.iter())
        {
            if !valid_domain(domain)
                || domain.parse::<IpAddr>().is_ok()
                || domain == local_domain
                || domain == &proxy.target_domain
            {
                return Err(ConfigError("invalid proxy group domain"));
            }
        }
        if group.serial_domain == group.parallel_domain
            || group.redirect_domain.as_ref().is_some_and(|domain| {
                domain == &group.serial_domain || domain == &group.parallel_domain
            })
        {
            return Err(ConfigError("proxy group domains must be distinct"));
        }
    }
    Ok(proxy)
}

fn load_registrar(
    path: &Path,
    setting: RawRegistrar,
    realm: &str,
) -> Result<RegistrarConfig, ConfigError> {
    if !(1..=300).contains(&setting.nonce_ttl_seconds) {
        return Err(ConfigError("invalid registrar nonce lifetime"));
    }
    let advertised = normalize_endpoint(setting.advertised)?;
    let name = &setting.credentials;
    let mut parts = Path::new(name).components();
    if !matches!(parts.next(), Some(Component::Normal(_)))
        || parts.next().is_some()
        || name.contains('\\')
        || !name.ends_with(".ha1")
    {
        return Err(ConfigError("credentials must be a relative HA1 filename"));
    }
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(not(target_os = "linux"))]
    return Err(ConfigError("credential loading requires Linux"));
    #[cfg(target_os = "linux")]
    {
        let credential_file = options
            .open(path.parent().unwrap_or_else(|| Path::new(".")).join(name))
            .map_err(|_| ConfigError("cannot open registrar credentials"))?;
        if !credential_file
            .metadata()
            .map_err(|_| ConfigError("cannot inspect registrar credentials"))?
            .is_file()
        {
            return Err(ConfigError("credentials must be a regular file"));
        }
        let bytes = read_bounded(
            credential_file,
            16 * 1024,
            "cannot read registrar credentials or size limit exceeded",
        )?;
        let credentials = ksip_registrar::auth::Credentials::parse(&bytes, realm)
            .map_err(|_| ConfigError("invalid registrar credentials"))?;
        if let Some(c) = &setting.cluster {
            let valid_path = |s: &str| {
                let p = Path::new(s);
                s.len() <= 1024
                    && p.is_absolute()
                    && !p
                        .components()
                        .any(|v| matches!(v, Component::CurDir | Component::ParentDir))
            };
            let aors = credentials.aors();
            let mut seen = std::collections::BTreeSet::new();
            if setting.received_udp
                || setting.persistence.is_some()
                || (c.registration_wait_ms != 0
                    && (c.role != "replica" || !(1000..=10_000).contains(&c.registration_wait_ms)))
                || !matches!(c.role.as_str(), "owner" | "replica")
                || c.node == 0
                || c.epoch == 0
                || c.peer_node == 0
                || c.peer_epoch == 0
                || c.node == c.peer_node
                || c.peer_pid == 0
                || c.peer_pid > i32::MAX as u32
                || c.peer_uid == u32::MAX
                || c.peer_sip.ip().is_unspecified()
                || c.peer_sip.ip().is_multicast()
                || c.peer_sip.port() == 0
                || matches!(c.peer_sip, SocketAddr::V6(v6) if v6.scope_id() != 0 || v6.ip().to_ipv4_mapped().is_some())
                || matches!(c.peer_sip.ip(), IpAddr::V4(ip) if ip.is_broadcast())
                || c.peer_sip == advertised
                || !valid_path(&c.socket_dir)
                || (c.role == "replica"
                    && c.checkpoint_dir.as_deref().is_none_or(|s| !valid_path(s)))
                || (c.role == "owner" && c.checkpoint_dir.is_some())
                || c.tenant.is_empty()
                || c.tenant.len() > 128
                || !c
                    .tenant
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
                || c.aors.is_empty()
                || c.aors.len() > 64
                || c.aors.iter().any(|a| {
                    let user = a
                        .strip_prefix("sip:")
                        .and_then(|s| s.strip_suffix(realm))
                        .and_then(|s| s.strip_suffix('@'));
                    !seen.insert(a)
                        || (c.role == "owner" && !aors.contains(a))
                        || (c.role == "replica" && aors.contains(a))
                        || a.len() > 512
                        || user.is_none_or(|u| {
                            u.is_empty()
                                || !u
                                    .bytes()
                                    .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
                        })
                })
            {
                return Err(ConfigError("invalid registrar cluster configuration"));
            }
        }
        if let Some(p) = &setting.persistence {
            let path = Path::new(&p.directory);
            let key = p
                .key_ref
                .strip_prefix("env:")
                .ok_or(ConfigError("invalid registrar persistence"))?;
            let aors = credentials.aors();
            let mut seen = std::collections::BTreeSet::new();
            if !path.is_absolute()
                || p.directory.len() > 1024
                || path
                    .components()
                    .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
                || key.is_empty()
                || key.len() > 128
                || !key
                    .bytes()
                    .next()
                    .is_some_and(|b| b.is_ascii_uppercase() || b == b'_')
                || !key
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
                || p.allowed.is_empty()
                || p.allowed.len() > 512
                || p.allowed.iter().any(|item| {
                    !aors.contains(&item.aor)
                        || item.contact.len() > 512
                        || !valid_durable_contact(&item.contact)
                        || !item.contact.is_ascii()
                        || item.contact.bytes().any(|b| b <= 32 || b == 127)
                        || !seen.insert((item.aor.as_str(), item.contact.as_str()))
                })
            {
                return Err(ConfigError("invalid registrar persistence"));
            }
        }
        Ok(RegistrarConfig {
            credentials,
            nonce_ttl_seconds: setting.nonce_ttl_seconds,
            advertised,
            persistence: setting.persistence,
            received_udp: setting.received_udp,
            event_peer: setting.event_peer,
            backup_event_peer: setting.backup_event_peer,
            cluster: setting.cluster,
        })
    }
}

fn read_bounded(file: File, limit: u64, error: &'static str) -> Result<Vec<u8>, ConfigError> {
    let mut bytes = Vec::new();
    file.take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| ConfigError(error))?;
    if bytes.len() as u64 > limit {
        return Err(ConfigError(error));
    }
    Ok(bytes)
}

fn stream_file(path: &Path, name: &str, extension: &str) -> Result<Vec<u8>, ConfigError> {
    let mut parts = Path::new(name).components();
    if !matches!(parts.next(), Some(Component::Normal(_)))
        || parts.next().is_some()
        || name.contains('\\')
        || !name.ends_with(extension)
        || name.len() > 255
    {
        return Err(ConfigError("stream material must be a sibling filename"));
    }
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(not(target_os = "linux"))]
    return Err(ConfigError("stream material loading requires Linux"));
    #[cfg(target_os = "linux")]
    {
        let file = options
            .open(path.parent().unwrap_or_else(|| Path::new(".")).join(name))
            .map_err(|_| ConfigError("cannot open stream material"))?;
        if !file
            .metadata()
            .map_err(|_| ConfigError("cannot inspect stream material"))?
            .is_file()
        {
            return Err(ConfigError("stream material must be a regular file"));
        }
        let bytes = read_bounded(
            file,
            64 * 1024,
            "cannot read stream material or size limit exceeded",
        )?;
        if bytes.is_empty() {
            return Err(ConfigError("empty stream material"));
        }
        Ok(bytes)
    }
}

fn load_stream(path: &Path, raw: RawStream) -> Result<StreamConfig, ConfigError> {
    if raw.tcp_listen.is_none() && raw.tls_listen.is_none() {
        return Err(ConfigError("stream requires a listener"));
    }
    if raw.tcp_listen.is_some_and(|a| a.port() == 0)
        || raw.tls_listen.is_some_and(|a| a.port() == 0)
    {
        return Err(ConfigError("stream listener port must be nonzero"));
    }
    if let (Some(tcp), Some(tls)) = (raw.tcp_listen, raw.tls_listen)
        && tcp.port() == tls.port()
        && (tcp.ip() == tls.ip() || tcp.ip().is_unspecified() || tls.ip().is_unspecified())
    {
        return Err(ConfigError("stream listeners overlap"));
    }
    let tls = match (
        raw.tls_listen,
        raw.certificate,
        raw.private_key,
        raw.client_ca,
    ) {
        (None, None, None, None) => None,
        (Some(listen), Some(certificate), Some(private_key), Some(client_ca)) => Some(StreamTls {
            listen,
            certificate: stream_file(path, &certificate, ".pem")?,
            private_key: Zeroizing::new(stream_file(path, &private_key, ".key")?),
            client_ca: stream_file(path, &client_ca, ".pem")?,
        }),
        _ => {
            return Err(ConfigError(
                "TLS requires listener, certificate, key and client CA",
            ));
        }
    };
    Ok(StreamConfig {
        tcp_listen: raw.tcp_listen,
        tls,
    })
}

fn load_outbound(path: &Path, raw: RawOutbound) -> Result<OutboundConfig, ConfigError> {
    match (
        raw.transport.as_str(),
        raw.server_name,
        raw.certificate,
        raw.private_key,
        raw.server_ca,
    ) {
        ("tcp", None, None, None, None) => Ok(OutboundConfig::Tcp),
        ("tls", Some(server_name), Some(certificate), Some(private_key), Some(server_ca))
            if valid_domain(&server_name) =>
        {
            Ok(OutboundConfig::Tls(OutboundTls {
                server_name,
                certificate: stream_file(path, &certificate, ".pem")?,
                private_key: Zeroizing::new(stream_file(path, &private_key, ".key")?),
                server_ca: stream_file(path, &server_ca, ".pem")?,
            }))
        }
        _ => Err(ConfigError("invalid outbound transport configuration")),
    }
}

fn load_websocket(
    path: &Path,
    raw: RawWebSocket,
    stream: Option<&StreamConfig>,
) -> Result<WebSocketConfig, ConfigError> {
    if let Some(proxy) = raw.trusted_wss_proxy
        && (!private_endpoint(SocketAddr::new(proxy, 1))
            || raw
                .ws_listen
                .is_none_or(|listen| !private_endpoint(listen) || listen.ip() == proxy))
    {
        return Err(ConfigError(
            "WSS proxy requires distinct private IPv4 endpoints",
        ));
    }
    let endpoints = [raw.ws_listen, raw.wss_listen];
    if endpoints.iter().all(Option::is_none) || endpoints.iter().flatten().any(|a| a.port() == 0) {
        return Err(ConfigError("websocket requires a nonzero listener"));
    }
    let overlaps = |a: SocketAddr, b: SocketAddr| {
        a.port() == b.port()
            && (a.ip() == b.ip() || a.ip().is_unspecified() || b.ip().is_unspecified())
    };
    if let (Some(a), Some(b)) = (raw.ws_listen, raw.wss_listen)
        && overlaps(a, b)
    {
        return Err(ConfigError("websocket listeners overlap"));
    }
    if let Some(stream) = stream {
        for a in endpoints.into_iter().flatten() {
            if stream.tcp_listen.is_some_and(|b| overlaps(a, b))
                || stream.tls.as_ref().is_some_and(|b| overlaps(a, b.listen))
            {
                return Err(ConfigError("websocket and stream listeners overlap"));
            }
        }
    }
    if raw.allowed_origins.len() > 16
        || raw.allowed_origins.iter().any(|origin| {
            let authority = origin
                .strip_prefix("https://")
                .or_else(|| origin.strip_prefix("http://"));
            origin.len() > 512
                || authority.is_none_or(|a| {
                    a.is_empty()
                        || !a
                            .bytes()
                            .all(|c| c.is_ascii_alphanumeric() || b".-:[]".contains(&c))
                })
        })
    {
        return Err(ConfigError("invalid websocket origins"));
    }
    let wss = match (raw.wss_listen, raw.certificate, raw.private_key) {
        (None, None, None) => None,
        (Some(listen), Some(certificate), Some(private_key)) => Some(WebSocketTls {
            listen,
            certificate: stream_file(path, &certificate, ".pem")?,
            private_key: Zeroizing::new(stream_file(path, &private_key, ".key")?),
        }),
        _ => return Err(ConfigError("WSS requires listener, certificate and key")),
    };
    Ok(WebSocketConfig {
        ws_listen: raw.ws_listen,
        trusted_wss_proxy: raw.trusted_wss_proxy,
        wss,
        allowed_origins: raw.allowed_origins,
        registrar_calls: raw.registrar_calls,
    })
}

fn valid_domain(domain: &str) -> bool {
    !domain.is_empty()
        && domain.len() <= 253
        && domain.split('.').all(|label| {
            let bytes = label.as_bytes();
            !bytes.is_empty()
                && bytes.len() <= 63
                && bytes[0].is_ascii_lowercase_or_digit()
                && bytes[bytes.len() - 1].is_ascii_lowercase_or_digit()
                && bytes
                    .iter()
                    .all(|b| b.is_ascii_lowercase_or_digit() || *b == b'-')
        })
}

trait LowerAsciiDigit {
    fn is_ascii_lowercase_or_digit(&self) -> bool;
}
impl LowerAsciiDigit for u8 {
    fn is_ascii_lowercase_or_digit(&self) -> bool {
        self.is_ascii_lowercase() || self.is_ascii_digit()
    }
}

impl Config {
    /// Load one local fixture without exposing host settings to the guest snapshot.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let mut config_options = OpenOptions::new();
        config_options.read(true);
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::OpenOptionsExt;
            config_options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        let file = config_options
            .open(path)
            .map_err(|_| ConfigError("cannot read configuration"))?;
        if !file
            .metadata()
            .map_err(|_| ConfigError("cannot inspect configuration"))?
            .is_file()
        {
            return Err(ConfigError("configuration must be a regular file"));
        }
        let bytes = read_bounded(
            file,
            CONFIG_LIMIT,
            "cannot read configuration or size limit exceeded",
        )?;
        let text =
            std::str::from_utf8(&bytes).map_err(|_| ConfigError("configuration is not UTF-8"))?;
        let raw: RawConfig = toml::from_str(text)
            .map_err(|_| ConfigError("invalid configuration format or fields"))?;
        let scoped_profile = matches!(raw.routing.profile, Profile::ScopedV02);
        if !scoped_profile && raw.routing.scoped_grants.is_some() {
            return Err(ConfigError("scoped grants require scoped-v02 profile"));
        }
        let scoped_grants = scoped_profile.then(|| raw.routing.scoped_grants.unwrap_or_default());
        if scoped_grants.is_some_and(|grants| {
            raw.proxy.as_ref().is_none_or(|p| p.group.is_some())
                || raw.access.is_some()
                || raw.registrar.is_some()
                || raw.stream.is_some()
                || raw.outbound.is_some()
                || raw.websocket.is_some()
                || raw
                    .reload
                    .as_ref()
                    .is_some_and(|reload| reload.fallback_on_trap)
                || raw.services.is_some()
                || raw.media.is_some()
                || raw.dispatcher.is_some()
                || ((grants.rewrite_request_uri || grants.append_header)
                    && !raw.routing.allow_edits)
        }) {
            return Err(ConfigError("incompatible scoped-v02 configuration"));
        }
        if let Some(access) = &raw.access {
            if raw.registrar.is_some()
                || raw.server.workers > 8
                || raw.server.queue_capacity > 1024
                || raw.websocket.is_none()
                || raw.proxy.is_some()
                || raw.stream.is_some()
                || raw.outbound.is_some()
                || raw
                    .reload
                    .as_ref()
                    .is_some_and(|reload| reload.fallback_on_trap)
                || raw.services.is_some()
                || raw.media.is_some()
                || raw.dispatcher.is_some()
                || raw.routing.allow_edits
                || matches!(raw.routing.profile, Profile::CsharpClock)
            {
                return Err(ConfigError("incompatible access configuration"));
            }
            let websocket = raw
                .websocket
                .as_ref()
                .ok_or(ConfigError("access requires websocket"))?;
            access.validate(
                raw.server.listen,
                &raw.application.domain,
                websocket.ws_listen,
                // A trusted proxy also delivers secure dialogs on the WS socket.
                // Require a WSS Record-Route address for those return legs.
                websocket.wss_listen.or(websocket
                    .ws_listen
                    .filter(|_| websocket.trusted_wss_proxy.is_some())),
            )?;
        }
        if raw.server.listen.port() == 0 {
            return Err(ConfigError("listener port must be nonzero"));
        }
        if !(1..=16).contains(&raw.server.workers) {
            return Err(ConfigError("workers outside allowed range"));
        }
        if !(1..=256).contains(&raw.server.queue_capacity) {
            return Err(ConfigError("queue capacity outside allowed range"));
        }
        if !valid_domain(&raw.application.domain) {
            return Err(ConfigError("invalid application domain"));
        }
        let csharp_clock = matches!(
            raw.routing.profile,
            Profile::CsharpClock
                | Profile::CsharpProxy
                | Profile::CsharpDispatch
                | Profile::CsharpMedia
        );
        if let Some(websocket) = raw.websocket.as_ref().filter(|ws| ws.registrar_calls) {
            let registrar = raw.registrar.as_ref().ok_or(ConfigError(
                "registrar websocket calls require a native registrar",
            ))?;
            let advertised = normalize_endpoint(registrar.advertised)?;
            if !advertised.is_ipv4()
                || [websocket.ws_listen, websocket.wss_listen]
                    .into_iter()
                    .flatten()
                    .any(|listener| listener.port() == 0 || listener.ip() != advertised.ip())
                || (websocket.ws_listen.is_none() && websocket.wss_listen.is_none())
                || registrar.persistence.is_some()
                || registrar.received_udp
                || registrar.cluster.is_some()
                || raw.access.is_some()
                || raw.proxy.is_some()
                || raw.stream.is_some()
                || raw.outbound.is_some()
                || raw.reload.is_some()
                || raw.services.is_some()
                || raw.media.is_some()
                || raw.media_recovery.is_some()
                || raw.media_webrtc.is_some()
                || raw.dispatcher.is_some()
                || raw.cdr.is_some()
                || raw.maintenance.is_some()
                || raw.routing.allow_edits
                || csharp_clock
                || scoped_profile
            {
                return Err(ConfigError(
                    "incompatible registrar websocket calls configuration",
                ));
            }
        }
        if matches!(raw.routing.profile, Profile::CsharpClock)
            && (raw.server.workers > 2 || raw.routing.allow_edits || raw.proxy.is_some())
        {
            return Err(ConfigError("incompatible C# clock profile configuration"));
        }
        let csharp_dispatch = matches!(raw.routing.profile, Profile::CsharpDispatch);
        let csharp_media = matches!(raw.routing.profile, Profile::CsharpMedia);
        if raw.proxy.as_ref().is_some_and(|p| p.trusted_health_options)
            && (!matches!(raw.routing.profile, Profile::Strict | Profile::CsharpProxy)
                || raw.external.is_some()
                || raw.reload.is_some()
                || raw.dispatcher.is_some())
        {
            return Err(ConfigError(
                "health OPTIONS require a fixed local routing component",
            ));
        }
        if (matches!(raw.routing.profile, Profile::CsharpProxy) || csharp_dispatch || csharp_media)
            && (raw.server.workers > 2
                || raw.server.queue_capacity > 16
                || raw.routing.allow_edits
                || raw.proxy.is_none()
                || raw
                    .proxy
                    .as_ref()
                    .and_then(|p| p.group.as_ref())
                    .is_some_and(|g| g.media_single_dialog)
                || raw.access.is_some()
                || raw.registrar.is_some()
                || raw.stream.is_some()
                || raw.outbound.is_some()
                || raw.websocket.is_some()
                || raw.reload.is_some()
                || raw.services.is_some()
                || raw.media.is_some() != csharp_media
                || raw.media_recovery.is_some()
                || raw.media.is_some_and(|media| media.delayed_offer)
                || (raw.media_webrtc.is_some() && !csharp_media)
                || raw.dispatcher.is_some() != csharp_dispatch
                || ((csharp_dispatch || csharp_media)
                    && raw.proxy.as_ref().is_some_and(|p| p.group.is_some()))
                || raw.cdr.is_some()
                || raw.maintenance.is_some())
        {
            return Err(ConfigError("incompatible C# proxy profile configuration"));
        }
        let csharp_access = matches!(raw.routing.profile, Profile::CsharpAccess);
        if csharp_access
            && (raw
                .access
                .as_ref()
                .is_none_or(|access| access.pending_capacity > 16)
                || raw.server.workers > 2
                || raw.server.queue_capacity > 16
                || raw.websocket.is_none()
                || raw.routing.allow_edits
                || raw.proxy.is_some()
                || raw.registrar.is_some()
                || raw.stream.is_some()
                || raw.outbound.is_some()
                || raw.reload.is_some()
                || raw.services.is_some()
                || raw.media.is_some()
                || raw.media_recovery.is_some()
                || raw.media_webrtc.is_some()
                || raw.dispatcher.is_some()
                || raw.cdr.is_some()
                || raw.maintenance.is_some())
        {
            return Err(ConfigError("incompatible C# access profile configuration"));
        }
        if let Some(cdr) = &raw.cdr
            && (raw.proxy.as_ref().is_none_or(|p| p.group.is_some())
                || raw.access.is_some()
                || raw.registrar.is_some()
                || raw.stream.is_some()
                || raw.outbound.is_some()
                || raw.websocket.is_some()
                || raw.reload.is_some()
                || raw.services.is_some()
                || raw.media.is_some()
                || raw.dispatcher.is_some()
                || raw.routing.allow_edits
                || csharp_clock
                || scoped_grants.is_some()
                || raw
                    .proxy
                    .as_ref()
                    .is_some_and(|p| p.max_transactions > 4096)
                || !valid_state_directory_path(&cdr.producer_dir)
                || !valid_state_directory_path(&cdr.consumer_dir)
                || cdr.producer_dir == cdr.consumer_dir
                || !(2..=4096).contains(&cdr.records)
                || !(2304..=4 * 1024 * 1024).contains(&cdr.bytes)
                || !(1..=31_536_000).contains(&cdr.retention_seconds))
        {
            return Err(ConfigError("invalid or incompatible CDR configuration"));
        }
        if let Some(maintenance) = &raw.maintenance
            && (raw.proxy.as_ref().is_none_or(|p| p.group.is_some())
                || raw.access.is_some()
                || raw.registrar.is_some()
                || raw.stream.is_some()
                || raw.outbound.is_some()
                || raw.websocket.is_some()
                || raw.reload.is_some()
                || raw.services.is_some()
                || raw.media.is_some()
                || raw.media_webrtc.is_some()
                || raw.dispatcher.is_some()
                || raw.cdr.is_some()
                || raw.routing.allow_edits
                || csharp_clock
                || scoped_grants.is_some()
                || !(100..=300_000).contains(&maintenance.timeout_ms))
        {
            return Err(ConfigError(
                "invalid or incompatible maintenance configuration",
            ));
        }
        if raw.registrar.is_some() && (raw.proxy.is_some() || csharp_clock) {
            return Err(ConfigError("incompatible registrar configuration"));
        }
        // The event-peer and received-UDP checks below additionally exclude
        // other transports, editing, persistence, reload and host services.
        let csharp_desk = matches!(raw.routing.profile, Profile::CsharpDesk);
        if csharp_desk
            && (raw.server.workers > 2
                || raw.server.queue_capacity > 16
                || raw
                    .registrar
                    .as_ref()
                    .is_none_or(|r| r.event_peer.is_none() || r.cluster.is_some())
                || raw.maintenance.is_some()
                || raw.media_recovery.is_some()
                || raw.media_webrtc.is_some()
                || raw.external.is_some())
        {
            return Err(ConfigError("incompatible C# desk profile configuration"));
        }
        if let Some(registrar) = raw.registrar.as_ref() {
            if registrar.backup_event_peer.is_some()
                && (registrar.event_peer.is_none()
                    || registrar.backup_event_peer == registrar.event_peer)
            {
                return Err(ConfigError("invalid backup registrar event peer"));
            }
            for peer in [registrar.event_peer, registrar.backup_event_peer]
                .into_iter()
                .flatten()
            {
                let valid_peer = match peer {
                    SocketAddr::V4(addr) => {
                        let ip = addr.ip();
                        (ip.is_loopback() || ip.is_private())
                        // The operator must also exclude directed broadcast addresses
                        // on the actual subnet. A host address alone cannot tell us its prefix.
                        && ip.octets()[3] != 255
                        && addr.port() != 0
                    }
                    SocketAddr::V6(_) => false,
                };
                let listener_ip = match raw.server.listen.ip() {
                    IpAddr::V6(ip) => ip
                        .to_ipv4_mapped()
                        .map(IpAddr::V4)
                        .unwrap_or(IpAddr::V6(ip)),
                    ip => ip,
                };
                if !valid_peer
                    || !registrar.received_udp
                    || registrar
                        .cluster
                        .as_ref()
                        .is_some_and(|cluster| cluster.peer_sip == peer)
                    || !matches!(raw.routing.profile, Profile::Strict | Profile::CsharpDesk)
                    || raw.reload.is_some()
                    || raw.routing.allow_edits
                    || peer == normalize_endpoint(registrar.advertised)?
                    || (peer.port() == raw.server.listen.port()
                        && (listener_ip.is_unspecified() || peer.ip() == listener_ip))
                {
                    return Err(ConfigError("invalid or incompatible registrar event peer"));
                }
            }
        }
        if let Some(cluster) = raw.registrar.as_ref().and_then(|r| r.cluster.as_ref())
            && ((cluster.peer_sip.port() == raw.server.listen.port()
                && (raw.server.listen.ip().is_unspecified()
                    || cluster.peer_sip.ip() == raw.server.listen.ip()))
                || raw.websocket.is_some()
                || raw.stream.is_some()
                || raw.outbound.is_some()
                || raw.access.is_some()
                || raw.reload.is_some()
                || raw.services.is_some()
                || raw.media.is_some()
                || raw.media_webrtc.is_some()
                || raw.dispatcher.is_some()
                || raw.cdr.is_some()
                || raw.maintenance.is_some()
                || raw.routing.allow_edits)
        {
            return Err(ConfigError("incompatible registrar cluster configuration"));
        }
        if raw.registrar.as_ref().is_some_and(|r| r.received_udp)
            && (raw
                .registrar
                .as_ref()
                .is_some_and(|r| r.persistence.is_some())
                || raw.websocket.is_some()
                || raw.stream.is_some()
                || raw.outbound.is_some()
                || raw.access.is_some()
                || raw.reload.is_some()
                || raw.services.is_some()
                || raw.media.is_some()
                || raw.dispatcher.is_some()
                || raw.cdr.is_some()
                || raw.routing.allow_edits)
        {
            return Err(ConfigError(
                "incompatible received UDP registrar configuration",
            ));
        }
        if raw
            .registrar
            .as_ref()
            .is_some_and(|r| r.persistence.is_some())
            && (raw.websocket.is_some()
                || raw.stream.is_some()
                || raw.outbound.is_some()
                || raw.access.is_some()
                || raw.reload.is_some()
                || raw.services.is_some()
                || raw.media.is_some()
                || raw.dispatcher.is_some())
        {
            return Err(ConfigError("incompatible registrar persistence"));
        }
        if raw.outbound.is_some()
            && (raw.proxy.as_ref().is_none_or(|proxy| proxy.group.is_some())
                || raw.registrar.is_some()
                || raw.websocket.is_some()
                || raw.dispatcher.is_some()
                || raw.reload.is_some()
                || raw.services.is_some()
                || raw.media.is_some()
                || raw.routing.allow_edits
                || csharp_clock)
        {
            return Err(ConfigError("incompatible outbound configuration"));
        }
        if raw.websocket.is_some()
            && (csharp_clock
                || (raw.registrar.is_none() && raw.access.is_none())
                || raw.proxy.is_some()
                || raw.dispatcher.is_some()
                || (raw.reload.is_some() && raw.access.is_none())
                || raw.services.is_some()
                || raw.media.is_some())
        {
            return Err(ConfigError("incompatible websocket configuration"));
        }
        if raw.dispatcher.is_some()
            && (raw.registrar.is_some()
                || raw.stream.is_some()
                || raw.reload.is_some()
                || raw.services.is_some()
                || raw.media.is_some()
                || raw.routing.allow_edits
                || (csharp_clock && !csharp_dispatch)
                || raw.proxy.is_none())
        {
            return Err(ConfigError("incompatible dispatcher configuration"));
        }
        if raw.reload.is_some()
            && (raw.registrar.is_some()
                || csharp_clock
                || (raw.routing.allow_edits && !scoped_profile)
                || (raw.access.is_none()
                    && raw.proxy.as_ref().is_none_or(|proxy| proxy.group.is_some())))
        {
            return Err(ConfigError("incompatible reload configuration"));
        }
        if ((raw.media.is_some() && raw.reload.is_some()) || raw.media_recovery.is_some())
            && (raw.media.is_none()
                || raw.proxy.as_ref().is_none_or(|proxy| proxy.group.is_some())
                || raw.media.is_some_and(|media| media.delayed_offer)
                || raw.media_webrtc.is_some()
                || raw.stream.is_some()
                || raw.outbound.is_some()
                || raw.websocket.is_some()
                || raw.access.is_some()
                || raw.registrar.is_some()
                || raw.services.is_some()
                || raw.dispatcher.is_some()
                || raw.cdr.is_some()
                || raw.maintenance.is_some()
                || scoped_profile
                || csharp_clock
                || raw.routing.allow_edits
                || raw
                    .reload
                    .as_ref()
                    .is_some_and(|reload| reload.fallback_on_trap))
        {
            return Err(ConfigError(
                "incompatible media recovery or reload configuration",
            ));
        }
        if let Some(recovery) = &raw.media_recovery {
            let path = &recovery.directory;
            let bytes = path.as_os_str().as_encoded_bytes();
            if !valid_state_directory_path(path)
                || bytes.ends_with(b"/")
                || bytes.windows(2).any(|part| part == b"//")
            {
                return Err(ConfigError("invalid media recovery directory"));
            }
        }
        if raw.external.is_some()
            && (raw.registrar.is_some()
                || raw.services.is_some()
                || raw.stream.is_some()
                || raw.media.is_some()
                || raw.access.is_some()
                || raw.websocket.is_some()
                || raw.outbound.is_some()
                || raw.dispatcher.is_some()
                || raw.routing.allow_edits
                || !matches!(raw.routing.profile, Profile::Strict)
                || raw.proxy.as_ref().is_none_or(|p| p.group.is_some()))
        {
            return Err(ConfigError(
                "external profile requires a trusted standalone proxy",
            ));
        }
        if raw.services.is_some()
            && (raw.registrar.is_some()
                || raw
                    .reload
                    .as_ref()
                    .is_some_and(|reload| reload.fallback_on_trap)
                || csharp_clock
                || raw.routing.allow_edits
                || raw.proxy.as_ref().is_none_or(|proxy| proxy.group.is_some()))
        {
            return Err(ConfigError("incompatible services configuration"));
        }
        if raw.media.is_some()
            && (raw.registrar.is_some()
                || raw.services.is_some()
                || (csharp_clock && !csharp_media)
                || raw.routing.allow_edits
                || raw.proxy.as_ref().is_none_or(|proxy| {
                    proxy
                        .group
                        .as_ref()
                        .is_some_and(|group| !group.media_single_dialog)
                }))
        {
            return Err(ConfigError("incompatible media configuration"));
        }
        if raw.media.is_some_and(|media| media.delayed_offer)
            && (raw.proxy.as_ref().is_none_or(|proxy| proxy.group.is_some())
                || raw.media_webrtc.is_some()
                || raw.stream.is_some()
                || raw.outbound.is_some()
                || raw.websocket.is_some()
                || raw.access.is_some())
        {
            return Err(ConfigError("incompatible delayed offer configuration"));
        }
        if raw.media_webrtc.is_some()
            && (raw.media.is_none()
                || raw.proxy.as_ref().is_none_or(|proxy| proxy.group.is_some())
                || raw.access.is_some()
                || raw.registrar.is_some()
                || raw.stream.is_some()
                || raw.outbound.is_some()
                || raw.websocket.is_some()
                || raw.reload.is_some()
                || raw.services.is_some()
                || raw.dispatcher.is_some()
                || raw.cdr.is_some()
                || scoped_profile)
        {
            return Err(ConfigError(
                "incompatible WebRTC media bridge configuration",
            ));
        }
        let registrar = raw
            .registrar
            .map(|setting| load_registrar(path, setting, &raw.application.domain))
            .transpose()?;
        let proxy = raw
            .proxy
            .map(|proxy| validate_proxy(proxy, raw.server.listen, &raw.application.domain))
            .transpose()?;
        if let Some(dispatcher) = &raw.dispatcher {
            validate_dispatcher(
                dispatcher,
                proxy
                    .as_ref()
                    .ok_or(ConfigError("dispatcher requires proxy"))?,
                raw.server.listen,
            )?;
        }
        let stream = raw
            .stream
            .map(|setting| load_stream(path, setting))
            .transpose()?;
        let outbound = raw
            .outbound
            .map(|setting| load_outbound(path, setting))
            .transpose()?;
        let websocket = raw
            .websocket
            .map(|setting| load_websocket(path, setting, stream.as_ref()))
            .transpose()?;
        let services = match raw.services {
            Some(services) => Some(validate_services(
                services,
                raw.server.listen,
                proxy
                    .as_ref()
                    .ok_or(ConfigError("services require a proxy"))?,
                stream.as_ref(),
            )?),
            None => None,
        };
        let media = raw
            .media
            .map(|media| {
                validate_media(
                    media,
                    raw.server.listen,
                    proxy
                        .as_ref()
                        .ok_or(ConfigError("media requires a proxy"))?,
                    stream.as_ref(),
                )
            })
            .transpose()?;
        let media_webrtc = raw
            .media_webrtc
            .map(|value| {
                media_webrtc::validate(
                    value,
                    proxy
                        .as_ref()
                        .ok_or(ConfigError("WebRTC media requires proxy"))?,
                    media
                        .as_ref()
                        .ok_or(ConfigError("WebRTC media requires relay"))?,
                )
            })
            .transpose()?;
        let name = &raw.routing.component;
        let mut parts = Path::new(name).components();
        if !matches!(parts.next(), Some(Component::Normal(_)))
            || parts.next().is_some()
            || name.contains('\\')
            || !name.ends_with(".wasm")
        {
            return Err(ConfigError("component must be a relative wasm filename"));
        }
        let component_path = path.parent().unwrap_or_else(|| Path::new(".")).join(name);
        let mut options = OpenOptions::new();
        options.read(true);
        // O_NOFOLLOW prevents a race between symlink checking and opening the component.
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        #[cfg(not(target_os = "linux"))]
        return Err(ConfigError("component loading requires Linux"));
        #[cfg(target_os = "linux")]
        let component_file = options
            .open(component_path)
            .map_err(|_| ConfigError("cannot open component"))?;
        #[cfg(target_os = "linux")]
        {
            if !component_file
                .metadata()
                .map_err(|_| ConfigError("cannot inspect component"))?
                .is_file()
            {
                return Err(ConfigError("component must be a regular file"));
            }
            let component = read_bounded(
                component_file,
                COMPONENT_LIMIT,
                "cannot read component or size limit exceeded",
            )?;
            if let Some(profile) = &raw.external {
                let proxy = proxy
                    .as_ref()
                    .ok_or(ConfigError("external proxy missing"))?;
                profile.validate(
                    &component,
                    &raw.application.domain,
                    &[
                        raw.server.listen,
                        proxy.advertised,
                        proxy.trusted_ingress,
                        proxy.upstream,
                    ],
                )?;
            }
            let reload = raw
                .reload
                .map(|setting| {
                    reload::load(
                        path,
                        setting,
                        &component,
                        services.is_some(),
                        media.is_some(),
                        scoped_grants,
                    )
                })
                .transpose()?;
            let config_json = serde_json::to_vec(&raw.application)
                .map_err(|_| ConfigError("cannot serialize application"))?;
            let config_digest = format!("{:x}", Sha256::digest(&config_json));
            Ok(Self {
                external: raw.external,
                access: raw.access,
                listen: raw.server.listen,
                workers: raw.server.workers,
                queue_capacity: raw.server.queue_capacity,
                domain: raw.application.domain,
                component,
                config_json,
                config_digest,
                allow_edits: raw.routing.allow_edits,
                scoped_grants,
                csharp_clock,
                csharp_access,
                csharp_desk,
                proxy,
                registrar,
                stream,
                outbound,
                websocket,
                reload,
                services,
                media,
                media_recovery: raw.media_recovery,
                media_webrtc,
                dispatcher: raw.dispatcher,
                cdr: raw.cdr,
                maintenance: raw.maintenance,
            })
        }
    }
}

#[cfg(test)]
mod outbound_tests {
    use super::*;

    #[test]
    fn validates_outbound_material_and_names_before_enablement() {
        let root =
            std::env::temp_dir().join(format!("ksip-outbound-config-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        for name in ["client.pem", "client.key", "ca.pem"] {
            std::fs::write(root.join(name), b"synthetic").unwrap();
        }
        let path = root.join("server.toml");
        let parse = |text: &str| toml::from_str::<RawOutbound>(text).unwrap();
        assert!(matches!(
            load_outbound(&path, parse("transport = 'tcp'")),
            Ok(OutboundConfig::Tcp)
        ));
        let tls = "transport = 'tls'\nserver_name = 'upstream.lab.invalid'\ncertificate = 'client.pem'\nprivate_key = 'client.key'\nserver_ca = 'ca.pem'";
        assert!(matches!(
            load_outbound(&path, parse(tls)),
            Ok(OutboundConfig::Tls(_))
        ));
        assert!(
            load_outbound(
                &path,
                parse(&tls.replace("upstream.lab.invalid", "-invalid"))
            )
            .is_err()
        );
        assert!(load_outbound(&path, parse(&tls.replace("ca.pem", "../ca.pem"))).is_err());
        assert!(
            load_outbound(
                &path,
                parse("transport = 'tcp'\nserver_name = 'unexpected'")
            )
            .is_err()
        );
        std::fs::remove_dir_all(root).unwrap();
    }
}

#[cfg(test)]
mod durable_config_tests {
    use super::*;
    #[test]
    fn cluster_requires_fenced_strict_isolated_udp() {
        let dir = std::env::temp_dir().join(format!("ksip-cluster-config-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("users.ha1"), "alice:sip.lab.invalid:3ebb10d34efb8026740b4762f71a19367e06e4a78bafc98ffe2db7a640aef5fc\n").unwrap();
        std::fs::write(dir.join("router.wasm"), b"synthetic component").unwrap();
        let base = "[server]\nlisten='127.0.0.1:5060'\nworkers=1\nqueue_capacity=8\n[routing]\ncomponent='router.wasm'\n[application]\ndomain='sip.lab.invalid'\n[registrar]\ncredentials='users.ha1'\nnonce_ttl_seconds=30\nadvertised='127.0.0.1:5060'\n[registrar.cluster]\nrole='replica'\nnode=1\nepoch=1\npeer_node=2\npeer_epoch=1\npeer_uid=1000\npeer_pid=42\npeer_sip='127.0.0.1:5061'\nsocket_dir='/tmp/socket'\ncheckpoint_dir='/tmp/checkpoint'\ntenant='test'\naors=['sip:bob@sip.lab.invalid']\n";
        let path = dir.join("server.toml");
        std::fs::write(&path, base).unwrap();
        let load_wait = || {
            Config::load(&path)
                .unwrap()
                .registrar
                .unwrap()
                .cluster
                .unwrap()
                .registration_wait_ms
        };
        assert_eq!(load_wait(), 0);
        for value in [1000, 10_000] {
            std::fs::write(&path, format!("{base}registration_wait_ms={value}\n")).unwrap();
            assert_eq!(load_wait(), value);
        }
        for bad in [
            format!("{base}registration_wait_ms=999\n"),
            format!("{base}registration_wait_ms=10001\n"),
            format!("{base}registration_wait_ms=-1\n"),
            format!("{base}registration_wait_ms=true\n"),
            base.replace("sip:bob@sip.lab.invalid", "sip:alice@sip.lab.invalid"),
            base.replace("sip:bob@sip.lab.invalid", "sip:bob@other.invalid"),
            base.replace("peer_pid=42", "peer_pid=0"),
            base.replace("peer_node=2", "peer_node=1"),
            base.replace("127.0.0.1:5061", "127.0.0.1:5060"),
            base.replace("127.0.0.1:5061", "224.0.0.1:5061"),
            base.replace("checkpoint_dir='/tmp/checkpoint'", ""),
            base.replace(
                "[registrar.cluster]",
                "received_udp=true\n[registrar.cluster]",
            ),
            format!("{base}\n[websocket]\nws_listen='127.0.0.1:8080'\n"),
        ] {
            std::fs::write(&path, bad).unwrap();
            assert!(Config::load(&path).is_err());
        }
        std::fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn received_udp_is_opt_in_and_rejects_mixed_profiles() {
        let dir = std::env::temp_dir().join(format!("ksip-received-config-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("users.ha1"), "alice:sip.lab.invalid:3ebb10d34efb8026740b4762f71a19367e06e4a78bafc98ffe2db7a640aef5fc\n").unwrap();
        std::fs::write(dir.join("router.wasm"), b"synthetic component").unwrap();
        let base = "[server]\nlisten='127.0.0.1:5060'\nworkers=1\nqueue_capacity=8\n[routing]\ncomponent='router.wasm'\n[application]\ndomain='sip.lab.invalid'\n[registrar]\ncredentials='users.ha1'\nnonce_ttl_seconds=30\nadvertised='127.0.0.1:5060'\n";
        let path = dir.join("server.toml");
        std::fs::write(&path, base).unwrap();
        assert!(!Config::load(&path).unwrap().registrar.unwrap().received_udp);
        let enabled = format!("{base}received_udp=true\n");
        std::fs::write(&path, &enabled).unwrap();
        let config = Config::load(&path).unwrap();
        assert!(config.registrar.unwrap().received_udp);
        assert!(
            !String::from_utf8(config.config_json)
                .unwrap()
                .contains("received_udp")
        );
        for extra in [
            "\n[websocket]\nws_listen='127.0.0.1:8080'\n",
            "\n[registrar.persistence]\ndirectory='/tmp/ksip-private'\nkey_ref='env:KSIP_STATE_KEY'\nexpected_generation=0\nallowed=[{aor='sip:alice@sip.lab.invalid',contact='sip:alice@127.0.0.1:5061'}]\n",
        ] {
            std::fs::write(&path, format!("{enabled}{extra}")).unwrap();
            assert!(Config::load(&path).is_err());
        }
        std::fs::write(
            &path,
            enabled.replace(
                "component='router.wasm'",
                "component='router.wasm'\nallow_edits=true",
            ),
        )
        .unwrap();
        assert!(Config::load(&path).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn csharp_dispatch_requires_pinned_members_and_read_only_proxy() {
        let dir = std::env::temp_dir().join(format!("ksip-dispatch-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("router.wasm"), b"fixture").unwrap();
        let path = dir.join("server.toml");
        let base = include_str!("../../../lab/dispatch-asterisk/server.toml")
            .replace("[routing]", "[routing]\nprofile='csharp-dispatch'");
        std::fs::write(&path, &base).unwrap();
        let config = Config::load(&path).unwrap();
        assert!(config.csharp_clock && config.dispatcher.is_some());
        for invalid in [
            base.replace("csharp-dispatch", "csharp-proxy"),
            base.split("[dispatcher]").next().unwrap().to_owned(),
            base.replace("workers = 2", "workers = 3"),
            base.replace("queue_capacity = 16", "queue_capacity = 17"),
            base.replace("[routing]", "[routing]\nallow_edits=true"),
            base.replace("172.29.95.12:5060", "172.29.95.11:5060"),
            base.replace("172.29.95.12:5060", "203.0.113.8:5060"),
        ] {
            std::fs::write(&path, invalid).unwrap();
            assert!(Config::load(&path).is_err());
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn registrar_event_peer_requires_isolated_received_udp_and_private_ipv4() {
        let dir =
            std::env::temp_dir().join(format!("ksip-event-peer-config-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("users.ha1"), "alice:sip.lab.invalid:3ebb10d34efb8026740b4762f71a19367e06e4a78bafc98ffe2db7a640aef5fc\n").unwrap();
        std::fs::write(dir.join("router.wasm"), b"synthetic component").unwrap();
        let base = "[server]\nlisten='127.0.0.1:5060'\nworkers=1\nqueue_capacity=8\n[routing]\ncomponent='router.wasm'\n[application]\ndomain='sip.lab.invalid'\n[registrar]\ncredentials='users.ha1'\nnonce_ttl_seconds=30\nadvertised='127.0.0.1:5060'\nreceived_udp=true\n";
        let path = dir.join("server.toml");
        std::fs::write(&path, base).unwrap();
        assert!(
            Config::load(&path)
                .unwrap()
                .registrar
                .unwrap()
                .event_peer
                .is_none()
        );
        for peer in [
            "127.0.0.1:5070",
            "10.1.2.3:5070",
            "172.16.0.1:5070",
            "192.168.1.2:5070",
        ] {
            std::fs::write(&path, format!("{base}event_peer='{peer}'\n")).unwrap();
            let config = Config::load(&path).unwrap();
            assert_eq!(
                config.registrar.unwrap().event_peer,
                Some(peer.parse().unwrap())
            );
            assert!(
                !String::from_utf8(config.config_json)
                    .unwrap()
                    .contains("event_peer")
            );
        }
        for peer in [
            "0.0.0.0:5070",
            "169.254.1.1:5070",
            "224.0.0.1:5070",
            "255.255.255.255:5070",
            "192.168.1.255:5070",
            "8.8.8.8:5070",
            "100.64.0.1:5070",
            "127.0.0.1:0",
            "127.0.0.1:5060",
            "[::1]:5070",
            "[::ffff:127.0.0.1]:5070",
        ] {
            std::fs::write(&path, format!("{base}event_peer='{peer}'\n")).unwrap();
            assert!(Config::load(&path).is_err(), "accepted {peer}");
        }
        let enabled = format!("{base}event_peer='127.0.0.1:5070'\n");
        std::fs::write(
            &path,
            format!("{enabled}backup_event_peer='127.0.0.1:5071'\n"),
        )
        .unwrap();
        assert_eq!(
            Config::load(&path)
                .unwrap()
                .registrar
                .unwrap()
                .backup_event_peer,
            Some("127.0.0.1:5071".parse().unwrap())
        );
        for bad in [
            format!("{enabled}backup_event_peer='127.0.0.1:5070'\n"),
            format!("{enabled}backup_event_peer='8.8.8.8:5071'\n"),
            format!("{base}backup_event_peer='127.0.0.1:5071'\n"),
        ] {
            std::fs::write(&path, bad).unwrap();
            assert!(Config::load(&path).is_err());
        }
        let desk = enabled.replace("[routing]", "[routing]\nprofile='csharp-desk'");
        std::fs::write(&path, &desk).unwrap();
        let config = Config::load(&path).unwrap();
        assert!(config.csharp_desk && !config.csharp_access && !config.csharp_clock);
        for bad in [
            desk.replace("workers=1", "workers=3"),
            desk.replace("queue_capacity=8", "queue_capacity=17"),
            desk.replace("received_udp=true", "received_udp=false"),
            desk.replace("event_peer='127.0.0.1:5070'", ""),
            desk.replace("[routing]", "[routing]\nallow_edits=true"),
            desk.replace("csharp-desk", "csharp-clock"),
            desk.replace("csharp-desk", "csharp-proxy"),
            desk.replace("csharp-desk", "csharp-access"),
        ] {
            std::fs::write(&path, bad).unwrap();
            assert!(Config::load(&path).is_err());
        }
        for bad in [
            enabled.replace("received_udp=true", "received_udp=false"),
            enabled.replace("listen='127.0.0.1:5060'", "listen='0.0.0.0:5070'"),
            enabled.replace("advertised='127.0.0.1:5060'", "advertised='127.0.0.1:5070'"),
            enabled.replace(
                "component='router.wasm'",
                "component='router.wasm'\nallow_edits=true",
            ),
            enabled.replace(
                "component='router.wasm'",
                "component='router.wasm'\nprofile='scoped-v02'",
            ),
            format!("{enabled}\n[reload]\n"),
            format!("{enabled}\n[websocket]\nws_listen='127.0.0.1:8080'\n"),
        ] {
            std::fs::write(&path, bad).unwrap();
            assert!(Config::load(&path).is_err());
        }
        std::fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn durable_profile_is_opt_in_and_requires_scoped_numeric_contacts() {
        let good = "credentials='users.ha1'\nnonce_ttl_seconds=30\nadvertised='127.0.0.1:5060'\n[persistence]\ndirectory='/tmp/ksip-private'\nkey_ref='env:KSIP_STATE_KEY'\nexpected_generation=0\nallowed=[{aor='sip:alice@sip.lab.invalid',contact='sip:alice@127.0.0.1:5061'}]";
        let dir = std::env::temp_dir().join(format!("ksip-durable-config-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("users.ha1"), "alice:sip.lab.invalid:3ebb10d34efb8026740b4762f71a19367e06e4a78bafc98ffe2db7a640aef5fc\n").unwrap();
        let parse = |s: &str| toml::from_str::<RawRegistrar>(s).unwrap();
        assert!(load_registrar(&dir.join("server.toml"), parse(good), "sip.lab.invalid").is_ok());
        std::fs::write(dir.join("router.wasm"), b"synthetic component").unwrap();
        let full = format!(
            "[server]\nlisten='127.0.0.1:5060'\nworkers=1\nqueue_capacity=8\n[routing]\ncomponent='router.wasm'\n[application]\ndomain='sip.lab.invalid'\n[registrar]\n{}",
            good.replace("[persistence]", "[registrar.persistence]")
        );
        std::fs::write(dir.join("server.toml"), &full).unwrap();
        let config = Config::load(&dir.join("server.toml")).unwrap();
        assert!(config.registrar.unwrap().persistence.is_some());
        let guest = String::from_utf8(config.config_json).unwrap();
        assert!(!guest.contains("KSIP_STATE_KEY") && !guest.contains("127.0.0.1:5061"));
        std::fs::write(
            dir.join("server.toml"),
            format!("{full}\n[websocket]\nws_listen='127.0.0.1:8080'\n"),
        )
        .unwrap();
        assert!(Config::load(&dir.join("server.toml")).is_err());
        for bad in [
            good.replace("/tmp/ksip-private", "relative"),
            good.replace("env:KSIP_STATE_KEY", "plaintext"),
            good.replace("alice@127.0.0.1:5061", "alice@pbx.invalid:5061"),
            good.replace("alice@sip.lab.invalid", "other@sip.lab.invalid"),
            good.replace("127.0.0.1:5061", "0.0.0.0:5061"),
        ] {
            assert!(
                load_registrar(&dir.join("server.toml"), parse(&bad), "sip.lab.invalid").is_err()
            );
        }
        std::fs::remove_dir_all(dir).unwrap();
    }
}
