//! Host-only secret resolution and short-lived upstream credential snapshots.
//! No token, password, secret reference or snapshot content is logged or guest-visible.
use crate::introspection::{self, Identity};
use ksip_config::AccessConfig;
use serde::{Deserialize, Deserializer};
use std::{
    collections::{HashMap, HashSet},
    fs::OpenOptions,
    io::Read,
    path::{Component, Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
        mpsc::{self, Receiver, SyncSender, TryRecvError, TrySendError},
    },
    thread::{self, JoinHandle},
};
use zeroize::Zeroizing;

const MAX_SNAPSHOT: u64 = 64 * 1024;
const MAX_ACCOUNTS: usize = 1024;
const MAX_PASSWORD: usize = 4096;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Invalid,
    Unavailable,
    Stale,
    Denied,
    Busy,
}

/// Resolves only the explicit environment references from the validated profile.
/// The existing introspection trait returns an owned String; its adapter currently
/// retains that Basic credential without zeroization.
pub struct EnvSecrets {
    basic_ref: String,
    basic: Zeroizing<String>,
    push: Option<Zeroizing<String>>,
    feature: Option<Zeroizing<String>>,
    command: Option<Zeroizing<String>>,
}
fn valid_ref(value: &str) -> Option<&str> {
    value.strip_prefix("env:").filter(|name| {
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
fn env_secret(reference: &str) -> Result<Zeroizing<String>, Error> {
    let name = valid_ref(reference).ok_or(Error::Invalid)?;
    let value = Zeroizing::new(std::env::var(name).map_err(|_| Error::Unavailable)?);
    if value.is_empty() || value.len() > MAX_PASSWORD || value.bytes().any(|b| b < 32 || b == 127) {
        return Err(Error::Invalid);
    }
    Ok(value)
}
impl EnvSecrets {
    pub fn load(config: &AccessConfig) -> Result<Self, Error> {
        let basic = env_secret(&config.introspection.basic_secret_ref)?;
        if basic.len() > 1024
            || !basic
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b))
        {
            return Err(Error::Invalid);
        }
        let push = match &config.push {
            Some(p) => {
                if p.hmac_secret_ref == config.introspection.basic_secret_ref {
                    return Err(Error::Invalid);
                }
                let value = env_secret(&p.hmac_secret_ref)?;
                if value.len() < 32 {
                    return Err(Error::Invalid);
                }
                Some(value)
            }
            None => None,
        };
        let command = config
            .feature_events
            .as_ref()
            .and_then(|f| f.command.as_ref())
            .map(|c| env_secret(&c.token_ref))
            .transpose()?;
        if command.as_ref().is_some_and(|v| {
            !(32..=128).contains(&v.len())
                || !v.bytes().all(|b| b.is_ascii_alphanumeric())
                || v == &basic
                || push.as_ref() == Some(v)
        }) {
            return Err(Error::Invalid);
        }
        Ok(Self {
            basic_ref: config.introspection.basic_secret_ref.clone(),
            basic,
            push,
            feature: config
                .feature_events
                .as_ref()
                .map(|f| {
                    let value = env_secret(&f.service_token_ref)?;
                    if command.as_ref() == Some(&value)
                        || !(32..=256).contains(&value.len())
                        || !value
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
                    {
                        return Err(Error::Invalid);
                    }
                    Ok(value)
                })
                .transpose()?,
            command,
        })
    }
    pub fn command_token(&self) -> Option<&str> {
        self.command.as_deref().map(String::as_str)
    }
    pub fn feature_token(&self) -> Option<&str> {
        self.feature.as_deref().map(String::as_str)
    }
    pub fn push_key(&self) -> Option<&[u8]> {
        self.push.as_deref().map(|s| s.as_bytes())
    }
}
impl introspection::Secrets for EnvSecrets {
    fn resolve(&self, reference: &str) -> Option<String> {
        (reference == self.basic_ref).then(|| self.basic.to_string())
    }
}
struct Secret(Zeroizing<String>);
impl<'de> Deserialize<'de> for Secret {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer).map(|value| Self(Zeroizing::new(value)))
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSnapshot {
    version: u8,
    created_at_unix: u64,
    accounts: Vec<RawAccount>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAccount {
    username: String,
    password: Secret,
}
struct Entry {
    sip_user: String,
    identity_name: String,
    tenant: String,
    username: String,
    password: Secret,
}
/// An immutable host-only snapshot. Recheck age and identity on each use.
pub struct Snapshot {
    created: u64,
    max_age: u64,
    entries: Vec<Entry>,
    observed_wall: AtomicU64,
}
/// Borrowed credentials; never serialize, format or pass to a guest.
pub struct Credentials<'a> {
    pub username: &'a str,
    pub password: &'a str,
}
fn atom(s: &str, max: usize) -> bool {
    !s.is_empty()
        && s.len() <= max
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.@".contains(&b))
}
fn valid_filename(name: &str) -> bool {
    let mut parts = Path::new(name).components();
    name.len() <= 128
        && !name.contains('\\')
        && name.ends_with(".json")
        && matches!(parts.next(), Some(Component::Normal(_)))
        && parts.next().is_none()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}
fn alias(sip: &str, identity: &str) -> bool {
    sip.eq_ignore_ascii_case(identity)
        || sip
            .strip_prefix("m-")
            .or_else(|| sip.strip_prefix("d-"))
            .is_some_and(|s| s.eq_ignore_ascii_case(identity))
}
impl Snapshot {
    /// Reads a sibling of the trusted config file. Linux-only, non-symlink, regular
    /// file with no group/other permissions. Caller supplies trusted wall time.
    pub fn load(config_path: &Path, config: &AccessConfig, now: u64) -> Result<Self, Error> {
        if !valid_filename(&config.credential_snapshot)
            || !(1..=300).contains(&config.credential_max_age_seconds)
        {
            return Err(Error::Invalid);
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (config_path, now);
            Err(Error::Unavailable)
        }
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
            let file = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(
                    config_path
                        .parent()
                        .unwrap_or_else(|| Path::new("."))
                        .join(&config.credential_snapshot),
                )
                .map_err(|_| Error::Unavailable)?;
            let meta = file.metadata().map_err(|_| Error::Unavailable)?;
            // geteuid has no arguments or side effects and returns the effective process owner.
            let effective_uid = unsafe { libc::geteuid() };
            if !meta.is_file()
                || meta.uid() != effective_uid
                || meta.permissions().mode() & 0o077 != 0
                || meta.len() > MAX_SNAPSHOT
            {
                return Err(Error::Invalid);
            }
            let mut bytes = Zeroizing::new(Vec::new());
            file.take(MAX_SNAPSHOT + 1)
                .read_to_end(&mut bytes)
                .map_err(|_| Error::Unavailable)?;
            if bytes.len() as u64 > MAX_SNAPSHOT {
                return Err(Error::Invalid);
            }
            Self::parse(&bytes, config, now)
        }
    }
    fn parse(bytes: &[u8], config: &AccessConfig, now: u64) -> Result<Self, Error> {
        if bytes.len() as u64 > MAX_SNAPSHOT
            || config.accounts.is_empty()
            || config.accounts.len() > MAX_ACCOUNTS
            || !(1..=300).contains(&config.credential_max_age_seconds)
        {
            return Err(Error::Invalid);
        }
        let raw: RawSnapshot = serde_json::from_slice(bytes).map_err(|_| Error::Invalid)?;
        if raw.version != 1 || raw.accounts.len() != config.accounts.len() {
            return Err(Error::Invalid);
        }
        if now
            .checked_sub(raw.created_at_unix)
            .is_none_or(|age| age > config.credential_max_age_seconds)
        {
            return Err(Error::Stale);
        }
        let mut configured = HashMap::new();
        let mut sip_names = HashSet::new();
        let mut identity_names = HashMap::new();
        for account in &config.accounts {
            if !atom(&account.sip_user, 128)
                || !atom(&account.identity_name, 128)
                || !atom(&account.tenant_code, 128)
                || !atom(&account.upstream_username, 128)
                || !alias(&account.sip_user, &account.identity_name)
                || account.upstream_username
                    != format!("{}.{}", account.sip_user, account.tenant_code)
                || !sip_names.insert(account.sip_user.to_ascii_lowercase())
                || identity_names
                    .insert(
                        (
                            account.identity_name.to_ascii_lowercase(),
                            account.tenant_code.clone(),
                        ),
                        account.identity_name.as_str(),
                    )
                    .is_some_and(|prior| prior != account.identity_name)
                || configured
                    .insert(account.upstream_username.to_ascii_lowercase(), account)
                    .is_some()
            {
                return Err(Error::Invalid);
            }
        }
        let mut entries = Vec::with_capacity(raw.accounts.len());
        for account in raw.accounts {
            let Some(expected) = configured.remove(&account.username.to_ascii_lowercase()) else {
                return Err(Error::Invalid);
            };
            if account.username != expected.upstream_username
                || account.password.0.is_empty()
                || account.password.0.len() > MAX_PASSWORD
                || account.password.0.bytes().any(|b| b < 32 || b == 127)
            {
                return Err(Error::Invalid);
            }
            entries.push(Entry {
                sip_user: expected.sip_user.clone(),
                identity_name: expected.identity_name.clone(),
                tenant: expected.tenant_code.clone(),
                username: account.username,
                password: account.password,
            });
        }
        if !configured.is_empty() {
            return Err(Error::Invalid);
        }
        Ok(Self {
            created: raw.created_at_unix,
            max_age: config.credential_max_age_seconds,
            entries,
            observed_wall: AtomicU64::new(now),
        })
    }
    fn check_time(&self, now: u64) -> Result<(), Error> {
        if self.observed_wall.fetch_max(now, Ordering::AcqRel) > now {
            return Err(Error::Stale);
        }
        Ok(())
    }
    /// Replace only with a fresh, strictly newer snapshot for exactly the same
    /// configured identities and age policy. Rejection leaves this snapshot intact.
    pub fn replace(&mut self, candidate: Snapshot, now: u64) -> Result<(), Error> {
        self.check_time(now)?;
        candidate.check_time(now)?;
        if candidate.created <= self.created
            || candidate.max_age != self.max_age
            || candidate.entries.len() != self.entries.len()
        {
            return Err(Error::Invalid);
        }
        let mappings: HashSet<_> = self
            .entries
            .iter()
            .map(|entry| {
                (
                    entry.sip_user.as_str(),
                    entry.identity_name.as_str(),
                    entry.tenant.as_str(),
                    entry.username.as_str(),
                )
            })
            .collect();
        if candidate.entries.iter().any(|entry| {
            !mappings.contains(&(
                entry.sip_user.as_str(),
                entry.identity_name.as_str(),
                entry.tenant.as_str(),
                entry.username.as_str(),
            ))
        }) {
            return Err(Error::Invalid);
        }
        if now
            .checked_sub(candidate.created)
            .is_none_or(|age| age > candidate.max_age)
        {
            return Err(Error::Stale);
        }
        *self = candidate;
        Ok(())
    }
    /// Identity must be the result of trusted active introspection. This check
    /// binds that identity and tenant to the exact configured SIP alias.
    pub fn authorize(
        &self,
        identity: &Identity,
        sip_user: &str,
        now: u64,
    ) -> Result<Credentials<'_>, Error> {
        self.check_time(now)?;
        if now
            .checked_sub(self.created)
            .is_none_or(|age| age > self.max_age)
        {
            return Err(Error::Stale);
        }
        if identity.expires_at <= now {
            return Err(Error::Denied);
        }
        let account = self
            .entries
            .iter()
            .find(|a| {
                a.sip_user.eq_ignore_ascii_case(sip_user)
                    && a.identity_name == identity.user
                    && a.tenant == identity.tenant
            })
            .ok_or(Error::Denied)?;
        Ok(Credentials {
            username: &account.username,
            password: &account.password.0,
        })
    }
}

/// A single background snapshot reader. Call request and try_recv from the
/// serialized owner; they never access the filesystem. Only one refresh can
/// be outstanding, including a completed result that has not been consumed.
pub struct RefreshWorker {
    sender: Option<SyncSender<u64>>,
    receiver: Receiver<Result<Snapshot, Error>>,
    thread: Option<JoinHandle<()>>,
    pending: bool,
    last_wall: u64,
}
impl RefreshWorker {
    pub fn new(config_path: PathBuf, config: Arc<AccessConfig>, now: u64) -> Result<Self, Error> {
        if !valid_filename(&config.credential_snapshot)
            || !(1..=300).contains(&config.credential_max_age_seconds)
        {
            return Err(Error::Invalid);
        }
        let (sender, requests) = mpsc::sync_channel::<u64>(1);
        let (results, receiver) = mpsc::sync_channel::<Result<Snapshot, Error>>(1);
        let thread = thread::Builder::new()
            .name("ksip-credential-refresh".into())
            .spawn(move || {
                while let Ok(now) = requests.recv() {
                    let result = Snapshot::load(&config_path, &config, now);
                    if results.try_send(result).is_err() {
                        return;
                    }
                }
            })
            .map_err(|_| Error::Unavailable)?;
        Ok(Self {
            sender: Some(sender),
            receiver,
            thread: Some(thread),
            pending: false,
            last_wall: now,
        })
    }
    fn observe(&mut self, now: u64) -> Result<(), Error> {
        if now < self.last_wall {
            return Err(Error::Stale);
        }
        self.last_wall = now;
        Ok(())
    }
    /// Schedule one asynchronous read. Busy means do not start another read.
    pub fn request(&mut self, now: u64) -> Result<(), Error> {
        self.observe(now)?;
        if self.pending {
            return Err(Error::Busy);
        }
        match self
            .sender
            .as_ref()
            .ok_or(Error::Unavailable)?
            .try_send(now)
        {
            Ok(()) => {
                self.pending = true;
                Ok(())
            }
            Err(TrySendError::Full(_)) => Err(Error::Busy),
            Err(TrySendError::Disconnected(_)) => Err(Error::Unavailable),
        }
    }
    /// Fetch an already-completed read without blocking. Apply a candidate only
    /// via Snapshot::replace using the current trusted wall time.
    pub fn try_recv(&mut self, now: u64) -> Result<Option<Result<Snapshot, Error>>, Error> {
        self.observe(now)?;
        match self.receiver.try_recv() {
            Ok(value) => {
                self.pending = false;
                Ok(Some(value))
            }
            Err(TryRecvError::Empty) => Ok(None),
            Err(TryRecvError::Disconnected) => Err(Error::Unavailable),
        }
    }
}
impl Drop for RefreshWorker {
    fn drop(&mut self) {
        self.sender.take();
        // Never wait on a filesystem read from the owner thread. Closing the
        // request channel makes the detached worker exit after any read returns.
        drop(self.thread.take());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        sync::atomic::{AtomicU64, Ordering},
    };
    static NEXT: AtomicU64 = AtomicU64::new(0);
    const BODY: &str = r#"{"version":1,"created_at_unix":1000,"accounts":[{"username":"alice.t1","password":"lab-password"},{"username":"m-alice.t1","password":"mobile-password"}]}"#;
    fn cfg() -> AccessConfig {
        use ksip_config::{AccessAccount, IntrospectionConfig};
        AccessConfig {
            hide_via_topology: false,
            feature_events: None,
            dial_users: vec![],
            tenant_dial_users: Default::default(),
            ws_advertised: None,
            wss_advertised: None,
            advertised: "127.0.0.1:5060".parse().unwrap(),
            upstream: "127.0.0.1:5062".parse().unwrap(),
            allowed_sip_domain: "sip.lab.invalid".into(),
            upstream_realm: "pbx.lab.invalid".into(),
            credential_snapshot: "snapshot.json".into(),
            credential_max_age_seconds: 60,
            pending_capacity: 8,
            max_transactions_per_flow: 64,
            registration_timeout_ms: 1000,
            accounts: ["alice", "m-alice"]
                .iter()
                .map(|sip| AccessAccount {
                    sip_user: (*sip).into(),
                    identity_name: "alice".into(),
                    tenant_code: "t1".into(),
                    upstream_username: format!("{sip}.t1"),
                })
                .collect(),
            introspection: IntrospectionConfig {
                endpoint: "127.0.0.1:8081".parse().unwrap(),
                path: "/connect/introspect".into(),
                tenant_header: "t1".into(),
                basic_secret_ref: "env:KSIP_BASIC".into(),
                issuer: "https://identity.lab.invalid".into(),
                audience: "api-client".into(),
                timeout_ms: 1000,
                trusted_isolated_network: true,
            },
            push: None,
        }
    }
    fn identity() -> Identity {
        Identity {
            subject: "subject1".into(),
            tenant: "t1".into(),
            user: "alice".into(),
            expires_at: 1050,
        }
    }
    #[test]
    fn exact_account_set_and_attested_identity_are_required() {
        let snapshot = Snapshot::parse(BODY.as_bytes(), &cfg(), 1000).unwrap();
        assert_eq!(
            snapshot
                .authorize(&identity(), "ALICE", 1000)
                .unwrap()
                .username,
            "alice.t1"
        );
        assert_eq!(
            snapshot
                .authorize(&identity(), "m-alice", 1000)
                .unwrap()
                .password,
            "mobile-password"
        );
        let mut bad = identity();
        bad.tenant = "other".into();
        assert!(matches!(
            snapshot.authorize(&bad, "alice", 1000),
            Err(Error::Denied)
        ));
        bad = identity();
        bad.user = "mallory".into();
        assert!(matches!(
            snapshot.authorize(&bad, "alice", 1000),
            Err(Error::Denied)
        ));
        bad.user = "ALICE".into();
        assert!(matches!(
            snapshot.authorize(&bad, "alice", 1000),
            Err(Error::Denied)
        ));
        assert!(matches!(
            snapshot.authorize(&identity(), "mallory", 1000),
            Err(Error::Denied)
        ));
        assert!(matches!(
            snapshot.authorize(&identity(), "alice", 1050),
            Err(Error::Denied)
        ));
        assert!(matches!(
            snapshot.authorize(&identity(), "alice", 1061),
            Err(Error::Stale)
        ));
        assert!(matches!(
            snapshot.authorize(&identity(), "alice", 999),
            Err(Error::Stale)
        ));
    }
    #[test]
    fn desktop_alias_requires_matching_account_and_attested_identity() {
        let mut config = cfg();
        config.accounts[1].sip_user = "d-alice".into();
        config.accounts[1].upstream_username = "d-alice.t1".into();
        let body = BODY.replace("m-alice.t1", "d-alice.t1");
        let snapshot = Snapshot::parse(body.as_bytes(), &config, 1000).unwrap();
        assert_eq!(
            snapshot
                .authorize(&identity(), "d-alice", 1000)
                .unwrap()
                .username,
            "d-alice.t1"
        );
        let mut other = identity();
        other.user = "mallory".into();
        assert!(matches!(
            snapshot.authorize(&other, "d-alice", 1000),
            Err(Error::Denied)
        ));
        other = identity();
        other.tenant = "other".into();
        assert!(matches!(
            snapshot.authorize(&other, "d-alice", 1000),
            Err(Error::Denied)
        ));
        config.accounts[1].identity_name = "mallory".into();
        assert!(matches!(
            Snapshot::parse(body.as_bytes(), &config, 1000),
            Err(Error::Invalid)
        ));
    }
    #[test]
    fn rejects_bad_snapshot_mappings_and_timestamps() {
        for body in [
            BODY.replace("\"version\":1", "\"version\":2"),
            BODY.replace("\"created_at_unix\":1000", "\"created_at_unix\":1001"),
            BODY.replace("alice.t1", "alice.other"),
            BODY.replace("m-alice.t1", "alice.t1"),
            BODY.replace("lab-password", ""),
            BODY.replace("\"version\":1", "\"version\":1,\"version\":1"),
            BODY.replace(
                "\"password\":\"lab-password\"",
                "\"password\":\"lab-password\",\"extra\":true",
            ),
        ] {
            assert!(Snapshot::parse(body.as_bytes(), &cfg(), 1000).is_err());
        }
        assert!(matches!(
            Snapshot::parse(BODY.as_bytes(), &cfg(), 1061),
            Err(Error::Stale)
        ));
        let mut bad = cfg();
        bad.accounts[0].sip_user = "mallory".into();
        assert!(matches!(
            Snapshot::parse(BODY.as_bytes(), &bad, 1000),
            Err(Error::Invalid)
        ));
        bad = cfg();
        bad.accounts[1].identity_name = "ALICE".into();
        assert!(matches!(
            Snapshot::parse(BODY.as_bytes(), &bad, 1000),
            Err(Error::Invalid)
        ));
        bad = cfg();
        bad.credential_snapshot = "../snapshot.json".into();
        assert!(matches!(
            Snapshot::load(Path::new("/tmp/server.toml"), &bad, 1000),
            Err(Error::Invalid)
        ));
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn safe_open_rejects_world_readable_symlinks_and_oversize() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let root = std::env::temp_dir().join(format!(
            "ksip-snapshot-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).unwrap();
        let file = root.join("snapshot.json");
        let config_path = root.join("server.toml");
        fs::write(&file, BODY).unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(Snapshot::load(&config_path, &cfg(), 1000).is_ok());
        fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            Snapshot::load(&config_path, &cfg(), 1000),
            Err(Error::Invalid)
        ));
        fs::remove_file(&file).unwrap();
        symlink("absent.json", &file).unwrap();
        assert!(Snapshot::load(&config_path, &cfg(), 1000).is_err());
        fs::remove_file(&file).unwrap();
        fs::write(&file, vec![b'x'; MAX_SNAPSHOT as usize + 1]).unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(matches!(
            Snapshot::load(&config_path, &cfg(), 1000),
            Err(Error::Invalid)
        ));
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn replacement_rejects_rollback_foreign_mapping_expiry_and_backward_clock() {
        let mut current = Snapshot::parse(BODY.as_bytes(), &cfg(), 1000).unwrap();
        let old = Snapshot::parse(BODY.as_bytes(), &cfg(), 1000).unwrap();
        assert!(matches!(current.replace(old, 1000), Err(Error::Invalid)));
        let newer_body = BODY.replace("created_at_unix\":1000", "created_at_unix\":1010");
        let mut changed = cfg();
        changed.credential_max_age_seconds = 61;
        let foreign = Snapshot::parse(newer_body.as_bytes(), &changed, 1010).unwrap();
        assert!(matches!(
            current.replace(foreign, 1010),
            Err(Error::Invalid)
        ));
        let mut foreign_config = cfg();
        foreign_config.accounts[0].tenant_code = "t2".into();
        foreign_config.accounts[0].upstream_username = "alice.t2".into();
        let foreign_body =
            newer_body.replace("\"username\":\"alice.t1\"", "\"username\":\"alice.t2\"");
        let foreign = Snapshot::parse(foreign_body.as_bytes(), &foreign_config, 1010).unwrap();
        assert!(matches!(
            current.replace(foreign, 1010),
            Err(Error::Invalid)
        ));
        let fresh = Snapshot::parse(newer_body.as_bytes(), &cfg(), 1010).unwrap();
        assert!(matches!(current.replace(fresh, 1009), Err(Error::Stale)));
        let fresh = Snapshot::parse(newer_body.as_bytes(), &cfg(), 1010).unwrap();
        current.replace(fresh, 1011).unwrap();
        assert!(matches!(
            current.authorize(&identity(), "alice", 1010),
            Err(Error::Stale)
        ));
        let mut long_identity = identity();
        long_identity.expires_at = 2000;
        assert!(current.authorize(&long_identity, "alice", 1070).is_ok());
        assert!(matches!(
            current.authorize(&long_identity, "alice", 1071),
            Err(Error::Stale)
        ));
        let delayed_body = BODY.replace("created_at_unix\":1000", "created_at_unix\":1011");
        let delayed = Snapshot::parse(delayed_body.as_bytes(), &cfg(), 1011).unwrap();
        assert!(matches!(current.replace(delayed, 1072), Err(Error::Stale)));
        assert!(matches!(
            current.authorize(&long_identity, "alice", 1072),
            Err(Error::Stale)
        ));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn background_refresh_is_bounded_and_failed_reads_do_not_extend_expiry() {
        use std::{
            os::unix::fs::PermissionsExt,
            time::{Duration, Instant},
        };
        let root = std::env::temp_dir().join(format!(
            "ksip-refresh-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).unwrap();
        let file = root.join("snapshot.json");
        let config_path = root.join("server.toml");
        fs::write(&file, BODY).unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        let config = Arc::new(cfg());
        let mut current = Snapshot::load(&config_path, &config, 1000).unwrap();
        let mut worker = RefreshWorker::new(config_path, config, 1000).unwrap();
        worker.request(1000).unwrap();
        assert!(matches!(worker.request(1000), Err(Error::Busy)));
        let receive = |worker: &mut RefreshWorker, now| {
            let limit = Instant::now() + Duration::from_secs(2);
            loop {
                if let Some(result) = worker.try_recv(now).unwrap() {
                    break result;
                }
                assert!(Instant::now() < limit);
                std::thread::yield_now();
            }
        };
        let same = receive(&mut worker, 1000).unwrap();
        assert!(matches!(current.replace(same, 1000), Err(Error::Invalid)));
        assert!(matches!(worker.request(999), Err(Error::Stale)));
        fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
        worker.request(1010).unwrap();
        assert!(matches!(receive(&mut worker, 1010), Err(Error::Invalid)));
        let mut identity = identity();
        identity.expires_at = 2000;
        assert!(current.authorize(&identity, "alice", 1060).is_ok());
        assert!(matches!(
            current.authorize(&identity, "alice", 1061),
            Err(Error::Stale)
        ));
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(
            &file,
            BODY.replace("created_at_unix\":1000", "created_at_unix\":1061"),
        )
        .unwrap();
        worker.request(1061).unwrap();
        let new = receive(&mut worker, 1061).unwrap();
        current.replace(new, 1061).unwrap();
        assert!(current.authorize(&identity, "alice", 1061).is_ok());
        drop(worker);
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn secret_references_are_strict() {
        assert_eq!(valid_ref("env:KSIP_KEY"), Some("KSIP_KEY"));
        for s in ["secret", "env:", "env:bad", "env:A/B", "env:9X"] {
            assert!(valid_ref(s).is_none());
        }
    }
}
