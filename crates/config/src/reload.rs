//! Strict, signed, local routing-only candidate loading.
use crate::{COMPONENT_LIMIT, ConfigError, ScopedGrantsConfig};
use ring::signature::{ED25519, UnparsedPublicKey};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    fmt,
    fs::{File, OpenOptions},
    io::Read,
    path::{Component, Path, PathBuf},
};

const MANIFEST_LIMIT: u64 = 16 * 1024;
const LEGACY_WORLD: &str = "ksip:routing/router@0.1.0";
const SCOPED_WORLD: &str = "ksip:scoped/scoped-router@0.2.0";

/// Pinned verification policy. No private keys or host paths are exposed in Debug.
#[derive(Clone)]
pub struct ReloadConfig {
    directory: PathBuf,
    public_key: [u8; 32],
    manifest: String,
    bootstrap_sha256: String,
    services_enabled: bool,
    scoped_grants: Option<ScopedGrantsConfig>,
    pub fallback_on_trap: bool,
}
impl fmt::Debug for ReloadConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ReloadConfig { [redacted] }")
    }
}
/// Validated candidate bytes, ready for host compilation and activation checks.
pub struct Candidate {
    pub expected: u64,
    pub generation: u64,
    pub component: Vec<u8>,
    /// True only when this signed candidate explicitly authorizes the pinned bootstrap.
    pub allow_fallback: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawReload {
    public_key: String,
    manifest: String,
    #[serde(default)]
    pub(super) fallback_on_trap: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    expected: u64,
    generation: u64,
    component: String,
    sha256: String,
    config_digest: String,
    state_schema: u64,
    world: String,
    fallback_sha256: Option<String>,
    service_profile: Option<String>,
    scoped_grants: Option<ManifestGrants>,
}
/// No defaults: a signed typed manifest must explicitly enumerate every grant.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ManifestGrants {
    read_request_uri: bool,
    rewrite_request_uri: bool,
    append_header: bool,
    relay: bool,
}
impl ManifestGrants {
    fn matches(&self, grants: ScopedGrantsConfig) -> bool {
        self.read_request_uri == grants.read_request_uri
            && self.rewrite_request_uri == grants.rewrite_request_uri
            && self.append_header == grants.append_header
            && self.relay == grants.relay
    }
}
fn valid_name(name: &str, suffix: &str, max: usize) -> bool {
    let mut parts = Path::new(name).components();
    matches!(parts.next(), Some(Component::Normal(_)))
        && parts.next().is_none()
        && name.len() <= max
        && name.ends_with(suffix)
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}
fn valid_digest(digest: &str) -> bool {
    digest.len() == 64
        && digest
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn read_sibling(directory: &Path, name: &str, limit: u64) -> Result<Vec<u8>, ConfigError> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(not(target_os = "linux"))]
    return Err(ConfigError("reload file loading requires Linux"));
    #[cfg(target_os = "linux")]
    {
        let file: File = options
            .open(directory.join(name))
            .map_err(|_| ConfigError("cannot open reload file"))?;
        if !file
            .metadata()
            .map_err(|_| ConfigError("cannot inspect reload file"))?
            .is_file()
        {
            return Err(ConfigError("reload file must be regular"));
        }
        let mut bytes = Vec::new();
        file.take(limit + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| ConfigError("cannot read reload file"))?;
        if bytes.len() as u64 > limit {
            return Err(ConfigError("reload file size limit exceeded"));
        }
        Ok(bytes)
    }
}

pub(crate) fn load(
    path: &Path,
    raw: RawReload,
    bootstrap: &[u8],
    services_enabled: bool,
    scoped_grants: Option<ScopedGrantsConfig>,
) -> Result<ReloadConfig, ConfigError> {
    if scoped_grants.is_some() && (raw.fallback_on_trap || services_enabled) {
        return Err(ConfigError("incompatible scoped reload policy"));
    }
    if !valid_name(&raw.public_key, ".pub", 255) || !valid_name(&raw.manifest, ".toml", 251) {
        return Err(ConfigError("reload requires sibling filenames"));
    }
    let directory = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .canonicalize()
        .map_err(|_| ConfigError("cannot locate reload directory"))?;
    let key: [u8; 32] = read_sibling(&directory, &raw.public_key, 32)?
        .try_into()
        .map_err(|_| ConfigError("invalid reload public key"))?;
    Ok(ReloadConfig {
        directory,
        public_key: key,
        manifest: raw.manifest,
        bootstrap_sha256: format!("{:x}", Sha256::digest(bootstrap)),
        services_enabled,
        scoped_grants,
        fallback_on_trap: raw.fallback_on_trap,
    })
}

impl ReloadConfig {
    /// Immutable operator-scoped grants; `None` denotes the legacy ABI.
    pub fn scoped_grants(&self) -> Option<ScopedGrantsConfig> {
        self.scoped_grants
    }

    /// Read once, authenticate the exact manifest bytes, and return verified component bytes.
    /// Any failure is sanitized and must leave the current active generation unchanged.
    pub fn candidate(&self, config_digest: &str, active: u64) -> Result<Candidate, ConfigError> {
        if !valid_digest(config_digest) {
            return Err(ConfigError("invalid current config digest"));
        }
        let bytes = read_sibling(&self.directory, &self.manifest, MANIFEST_LIMIT)?;
        let signature = read_sibling(&self.directory, &format!("{}.sig", self.manifest), 64)?;
        if signature.len() != 64
            || UnparsedPublicKey::new(&ED25519, self.public_key)
                .verify(&bytes, &signature)
                .is_err()
        {
            return Err(ConfigError("invalid reload signature"));
        }
        let text =
            std::str::from_utf8(&bytes).map_err(|_| ConfigError("invalid reload manifest"))?;
        let manifest: Manifest =
            toml::from_str(text).map_err(|_| ConfigError("invalid reload manifest"))?;
        if manifest.expected != active || active.checked_add(1) != Some(manifest.generation) {
            return Err(ConfigError("stale reload generation"));
        }
        if manifest.state_schema != 1
            || manifest.world
                != if self.scoped_grants.is_some() {
                    SCOPED_WORLD
                } else {
                    LEGACY_WORLD
                }
            || manifest.config_digest != config_digest
            || !valid_digest(&manifest.config_digest)
        {
            return Err(ConfigError("incompatible reload manifest"));
        }
        match (self.scoped_grants, &manifest.scoped_grants) {
            (Some(expected), Some(actual)) if actual.matches(expected) => {}
            (None, None) => {}
            _ => return Err(ConfigError("incompatible signed scoped grants")),
        }
        if self.scoped_grants.is_some() && manifest.fallback_sha256.is_some() {
            return Err(ConfigError("scoped reload does not permit fallback"));
        }
        if !matches!(
            (self.services_enabled, manifest.service_profile.as_deref()),
            (true, Some("route-lookups-v1")) | (false, None)
        ) {
            return Err(ConfigError("incompatible signed service profile"));
        }
        if !valid_name(&manifest.component, ".wasm", 255) || !valid_digest(&manifest.sha256) {
            return Err(ConfigError("invalid reload component metadata"));
        }
        let allow_fallback = match &manifest.fallback_sha256 {
            None => false,
            Some(digest)
                if self.fallback_on_trap
                    && valid_digest(digest)
                    && digest == &self.bootstrap_sha256
                    && digest != &manifest.sha256 =>
            {
                true
            }
            Some(_) => return Err(ConfigError("invalid reload fallback authorization")),
        };
        let component = read_sibling(&self.directory, &manifest.component, COMPONENT_LIMIT)?;
        if component.is_empty() || format!("{:x}", Sha256::digest(&component)) != manifest.sha256 {
            return Err(ConfigError("reload component digest mismatch"));
        }
        Ok(Candidate {
            expected: manifest.expected,
            generation: manifest.generation,
            component,
            allow_fallback,
        })
    }
}
