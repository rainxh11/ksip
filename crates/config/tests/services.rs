use ksip_config::Config;
use std::{
    fs,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};

static NEXT: AtomicU64 = AtomicU64::new(0);
const BASE: &str = "[server]\nlisten='0.0.0.0:5060'\nworkers=2\nqueue_capacity=16\n[routing]\ncomponent='router.wasm'\n[application]\ndomain='sip.lab.invalid'\n";
const PROXY: &str = "[proxy]\nadvertised='172.29.89.10:5060'\ntrusted_ingress='172.29.89.20:5061'\nupstream='172.29.89.11:5060'\ntarget_domain='target.lab.invalid'\n";
const SERVICES: &str = "[services]\nrest='172.29.89.30:8080'\npostgres='172.29.89.31:8080'\nmariadb='172.29.89.32:8080'\n";
struct Lab(PathBuf);
impl Lab {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!(
            "ksip-services-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join("router.wasm"), b"component").unwrap();
        Self(dir)
    }
    fn load(&self, text: &str) -> Result<Config, ksip_config::ConfigError> {
        fs::write(self.0.join("server.toml"), text).unwrap();
        Config::load(&self.0.join("server.toml"))
    }
}
impl Drop for Lab {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn accepts_only_opted_in_fixed_named_grants_and_keeps_guest_snapshot_unchanged() {
    fn assert_copy<T: Copy + Clone>() {}
    assert_copy::<ksip_config::Services>();
    let lab = Lab::new();
    let default = lab.load(&format!("{BASE}{PROXY}")).unwrap();
    assert!(default.services.is_none());
    let config = lab.load(&format!("{BASE}{PROXY}{SERVICES}")).unwrap();
    let services = config.services.unwrap();
    assert_eq!(services.rest.to_string(), "172.29.89.30:8080");
    assert_eq!(services.postgres.to_string(), "172.29.89.31:8080");
    assert_eq!(services.mariadb.to_string(), "172.29.89.32:8080");
    assert_eq!(config.config_json, default.config_json);
    assert_eq!(config.config_digest, default.config_digest);
    assert!(!format!("{services:?}").contains("172.29"));
}

#[test]
fn rejects_nonprivate_bad_or_colliding_endpoints_and_extra_fields() {
    let lab = Lab::new();
    for services in [
        SERVICES.replace("172.29.89.30:8080", "8.8.8.8:8080"),
        SERVICES.replace("172.29.89.30:8080", "127.0.0.1:8080"),
        SERVICES.replace("172.29.89.30:8080", "[::1]:8080"),
        SERVICES.replace("172.29.89.30:8080", "172.29.89.30:0"),
        SERVICES.replace("172.29.89.30:8080", "172.29.89.255:8080"),
        SERVICES.replace("172.29.89.30:8080", "172.29.89.31:8080"),
        SERVICES.replace("172.29.89.30:8080", "172.29.89.11:5060"),
        SERVICES.replace("172.29.89.30:8080", "172.29.89.30:5060"),
        format!("{SERVICES}unknown='172.29.89.33:8080'\n"),
        SERVICES.replace("mariadb='172.29.89.32:8080'\n", ""),
    ] {
        assert!(lab.load(&format!("{BASE}{PROXY}{services}")).is_err());
    }
    assert!(
        lab.load(&format!(
            "{BASE}{PROXY}{SERVICES}[stream]\ntcp_listen='0.0.0.0:8080'\n"
        ))
        .is_err()
    );
}

#[test]
fn rejects_incompatible_profiles() {
    let lab = Lab::new();
    assert!(lab.load(&format!("{BASE}{SERVICES}")).is_err());
    assert!(
        lab.load(&format!(
            "{}{PROXY}{SERVICES}",
            BASE.replace(
                "component='router.wasm'",
                "component='router.wasm'\nallow_edits=true"
            )
        ))
        .is_err()
    );
    assert!(
        lab.load(&format!(
            "{}{PROXY}{SERVICES}",
            BASE.replace(
                "component='router.wasm'",
                "component='router.wasm'\nprofile='csharp-clock'"
            )
        ))
        .is_err()
    );
    assert!(lab.load(&format!("{BASE}{PROXY}[proxy.group]\nalternate='172.29.89.12:5060'\nserial_domain='serial.invalid'\nparallel_domain='parallel.invalid'\n{SERVICES}")).is_err());
    assert!(
        lab.load(&format!(
            "{BASE}{PROXY}[reload]\npublic_key='signing.pub'\nmanifest='candidate.toml'\nfallback_on_trap=true\n{SERVICES}"
        ))
        .is_err()
    );
    assert!(lab.load(&format!("{BASE}{PROXY}[registrar]\ncredentials='users.ha1'\nnonce_ttl_seconds=30\nadvertised='172.29.89.10:5060'\n{SERVICES}")).is_err());
}
