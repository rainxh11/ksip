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
    sync::Arc,
};

const MANIFEST_LIMIT: u64 = 16 * 1024;
const FENCE_LIMIT: u64 = 1024;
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
    media_enabled: bool,
    scoped_grants: Option<ScopedGrantsConfig>,
    fence: Option<Fence>,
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
    // Retains the external publisher's shared lock through native activation.
    fence_lease: Option<FenceLease>,
}
/// A verified restart checkpoint. Keep this value alive through activation.
pub struct Startup {
    pub generation: u64,
    /// None means the configured bootstrap; Some is the verified signed artifact.
    pub component: Option<Vec<u8>>,
    _lease: FenceLease,
}
#[derive(Clone)]
struct Fence {
    name: String,
    lock_name: String,
    anchor: Arc<File>,
}
struct FenceLease {
    _lock: File,
    generation: u64,
    sha256: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FenceRecord {
    generation: u64,
    sha256: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawReload {
    public_key: String,
    manifest: String,
    /// Externally maintained, monotonic sibling checkpoint; optional and typed-only.
    fence: Option<String>,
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

// The fence is an externally trusted monotonic source, not a counter made
// trustworthy by file permissions. The parent directory, checkpoint and stable
// lock inode must be controlled by that provider; all writers cooperate with flock.
#[cfg(target_os = "linux")]
fn trusted_file(directory: &Path, name: &str) -> Result<File, ConfigError> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(directory.join(name))
        .map_err(|_| ConfigError("cannot open fence file"))?;
    let meta = file
        .metadata()
        .map_err(|_| ConfigError("cannot inspect fence file"))?;
    // geteuid has no arguments or side effects and returns the effective process owner.
    let uid = unsafe { libc::geteuid() };
    if !meta.is_file()
        || meta.nlink() != 1
        || (meta.uid() != uid && meta.uid() != 0)
        || meta.mode() & 0o022 != 0
    {
        return Err(ConfigError("untrusted fence file"));
    }
    Ok(file)
}
#[cfg(target_os = "linux")]
fn trusted_directory(directory: &Path) -> Result<(), ConfigError> {
    use std::os::unix::fs::MetadataExt;
    let meta =
        std::fs::metadata(directory).map_err(|_| ConfigError("cannot inspect fence directory"))?;
    // The directory is already canonicalized; only a trusted owner may modify it.
    let uid = unsafe { libc::geteuid() };
    if !meta.is_dir() || (meta.uid() != uid && meta.uid() != 0) || meta.mode() & 0o022 != 0 {
        return Err(ConfigError("untrusted fence directory"));
    }
    Ok(())
}
#[cfg(target_os = "linux")]
fn fence_policy(directory: &Path, name: String) -> Result<Fence, ConfigError> {
    if !valid_name(&name, ".toml", 245) {
        return Err(ConfigError("invalid fence name"));
    }
    trusted_directory(directory)?;
    let lock_name = format!("{name}.lock");
    let lock = trusted_file(directory, &lock_name)?;
    Ok(Fence {
        name,
        lock_name,
        anchor: Arc::new(lock),
    })
}
#[cfg(not(target_os = "linux"))]
fn fence_policy(_directory: &Path, _name: String) -> Result<Fence, ConfigError> {
    Err(ConfigError("fence requires Linux"))
}
#[cfg(target_os = "linux")]
fn acquire_fence(directory: &Path, fence: &Fence) -> Result<FenceLease, ConfigError> {
    use std::os::{fd::AsRawFd, unix::fs::MetadataExt};
    trusted_directory(directory)?;
    let lock = trusted_file(directory, &fence.lock_name)?;
    let meta = lock
        .metadata()
        .map_err(|_| ConfigError("cannot inspect fence lock"))?;
    let anchor = fence
        .anchor
        .metadata()
        .map_err(|_| ConfigError("cannot inspect fence lock"))?;
    if meta.dev() != anchor.dev() || meta.ino() != anchor.ino() {
        return Err(ConfigError("fence lock changed"));
    }
    // A nonblocking shared flock is released automatically when this File drops.
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) } != 0 {
        return Err(ConfigError("fence lock unavailable"));
    }
    let mut data = Vec::new();
    trusted_file(directory, &fence.name)?
        .take(FENCE_LIMIT + 1)
        .read_to_end(&mut data)
        .map_err(|_| ConfigError("cannot read fence"))?;
    if data.len() as u64 > FENCE_LIMIT {
        return Err(ConfigError("fence too large"));
    }
    let text = std::str::from_utf8(&data).map_err(|_| ConfigError("invalid fence"))?;
    let record: FenceRecord = toml::from_str(text).map_err(|_| ConfigError("invalid fence"))?;
    if record.generation == 0 || !valid_digest(&record.sha256) {
        return Err(ConfigError("invalid fence"));
    }
    Ok(FenceLease {
        _lock: lock,
        generation: record.generation,
        sha256: record.sha256,
    })
}
#[cfg(not(target_os = "linux"))]
fn acquire_fence(_directory: &Path, _fence: &Fence) -> Result<FenceLease, ConfigError> {
    Err(ConfigError("fence requires Linux"))
}

pub(crate) fn load(
    path: &Path,
    raw: RawReload,
    bootstrap: &[u8],
    services_enabled: bool,
    media_enabled: bool,
    scoped_grants: Option<ScopedGrantsConfig>,
) -> Result<ReloadConfig, ConfigError> {
    if raw.fence.is_some() && scoped_grants.is_none() {
        return Err(ConfigError("fence requires scoped-v02"));
    }
    if scoped_grants.is_some() && (raw.fallback_on_trap || services_enabled) {
        return Err(ConfigError("incompatible scoped reload policy"));
    }
    if media_enabled && (raw.fallback_on_trap || services_enabled || scoped_grants.is_some()) {
        return Err(ConfigError("incompatible media reload policy"));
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
    let fence = raw
        .fence
        .map(|name| fence_policy(&directory, name))
        .transpose()?;
    Ok(ReloadConfig {
        directory,
        public_key: key,
        manifest: raw.manifest,
        bootstrap_sha256: format!("{:x}", Sha256::digest(bootstrap)),
        services_enabled,
        media_enabled,
        scoped_grants,
        fence,
        fallback_on_trap: raw.fallback_on_trap,
    })
}

impl ReloadConfig {
    /// Immutable operator-scoped grants; `None` denotes the legacy ABI.
    pub fn scoped_grants(&self) -> Option<ScopedGrantsConfig> {
        self.scoped_grants
    }

    /// Reconcile a trusted restart fence before opening listeners. A returned
    /// lease must remain alive until the manager has installed this generation.
    pub fn startup(&self, config_digest: &str) -> Result<Option<Startup>, ConfigError> {
        let Some(fence) = &self.fence else {
            return Ok(None);
        };
        let lease = acquire_fence(&self.directory, fence)?;
        if lease.generation == 1 {
            if lease.sha256 != self.bootstrap_sha256 {
                return Err(ConfigError("bootstrap fence mismatch"));
            }
            return Ok(Some(Startup {
                generation: 1,
                component: None,
                _lease: lease,
            }));
        }
        let active = lease.generation - 1;
        let candidate = self.candidate_with_lease(config_digest, active, Some(lease))?;
        let Candidate {
            generation,
            component,
            fence_lease,
            ..
        } = candidate;
        Ok(Some(Startup {
            generation,
            component: Some(component),
            _lease: fence_lease.ok_or(ConfigError("missing fence lease"))?,
        }))
    }

    /// Read once, authenticate the exact manifest bytes, and return verified component bytes.
    /// Any failure is sanitized and must leave the current active generation unchanged.
    pub fn candidate(&self, config_digest: &str, active: u64) -> Result<Candidate, ConfigError> {
        let lease = self
            .fence
            .as_ref()
            .map(|fence| acquire_fence(&self.directory, fence))
            .transpose()?;
        self.candidate_with_lease(config_digest, active, lease)
    }
    fn candidate_with_lease(
        &self,
        config_digest: &str,
        active: u64,
        fence_lease: Option<FenceLease>,
    ) -> Result<Candidate, ConfigError> {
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
        if self.media_enabled && manifest.fallback_sha256.is_some() {
            return Err(ConfigError("media reload does not permit fallback"));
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
        if let Some(lease) = &fence_lease
            && (lease.generation != manifest.generation || lease.sha256 != manifest.sha256)
        {
            return Err(ConfigError("candidate does not match fence"));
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
            fence_lease,
        })
    }
}
