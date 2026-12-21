//! Strict, bounded configuration for the local routing fixture.
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fmt,
    fs::{File, OpenOptions},
    io::Read,
    net::SocketAddr,
    path::{Component, Path},
};

const CONFIG_LIMIT: u64 = 64 * 1024;
const COMPONENT_LIMIT: u64 = 8 * 1024 * 1024;

/// A validated configuration and guest-only snapshot.
pub struct Config {
    pub listen: SocketAddr,
    pub workers: usize,
    pub queue_capacity: usize,
    pub domain: String,
    pub component: Vec<u8>,
    pub config_json: Vec<u8>,
    pub config_digest: String,
    pub allow_edits: bool,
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
    server: Server,
    routing: Routing,
    application: Application,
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
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Application {
    domain: String,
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
            let config_json = serde_json::to_vec(&raw.application)
                .map_err(|_| ConfigError("cannot serialize application"))?;
            let config_digest = format!("{:x}", Sha256::digest(&config_json));
            Ok(Self {
                listen: raw.server.listen,
                workers: raw.server.workers,
                queue_capacity: raw.server.queue_capacity,
                domain: raw.application.domain,
                component,
                config_json,
                config_digest,
                allow_edits: raw.routing.allow_edits,
            })
        }
    }
}
