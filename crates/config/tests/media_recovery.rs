#![cfg(target_os = "linux")]

use ksip_config::{Config, MediaConfig};
use ring::{
    rand::SystemRandom,
    signature::{Ed25519KeyPair, KeyPair},
};
use sha2::{Digest, Sha256};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};

static NEXT: AtomicU64 = AtomicU64::new(1);
const BASE: &str = "[server]\nlisten='0.0.0.0:5060'\nworkers=1\nqueue_capacity=8\n[routing]\ncomponent='router.wasm'\n[application]\ndomain='sip.lab.invalid'\n";
const PROXY: &str = "[proxy]\nadvertised='172.29.83.10:5060'\ntrusted_ingress='172.29.83.20:5061'\nupstream='172.29.83.11:5060'\ntarget_domain='asterisk-a.invalid'\n";
const MEDIA: &str = "[media]\nendpoint='172.29.83.14:2223'\nrelay_ip='172.29.83.14'\nport_min=30000\nport_max=30100\n";
const RELOAD: &str = "[reload]\npublic_key='signing.pub'\nmanifest='candidate.toml'\n";

struct Lab(PathBuf);
impl Lab {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "ksip-media-recovery-config-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).unwrap();
        fs::create_dir(root.join("state")).unwrap();
        fs::set_permissions(root.join("state"), fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(root.join("router.wasm"), b"bootstrap").unwrap();
        Self(root)
    }
    fn recovery(&self) -> String {
        format!(
            "[media_recovery]\ndirectory='{}'\n",
            self.0.join("state").display()
        )
    }
    fn load(&self, text: &str) -> Result<Config, ksip_config::ConfigError> {
        let path = self.0.join("server.toml");
        fs::write(&path, text).unwrap();
        Config::load(&path)
    }
}
impl Drop for Lab {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn recovery_is_opt_in_host_only_and_preserves_media_config() {
    fn assert_copy<T: Copy>() {}
    assert_copy::<MediaConfig>();
    let lab = Lab::new();
    let plain = format!("{BASE}{PROXY}{MEDIA}");
    let baseline = lab.load(&plain).unwrap();
    assert!(baseline.media_recovery.is_none());
    assert!(lab.load(BASE).unwrap().media_recovery.is_none());
    let enabled = lab.load(&format!("{plain}{}", lab.recovery())).unwrap();
    let recovery = enabled.media_recovery.as_ref().unwrap();
    assert_eq!(recovery.directory, lab.0.join("state"));
    assert_eq!(recovery.clone().directory, recovery.directory);
    assert!(!format!("{recovery:?}").contains(&lab.0.display().to_string()));
    assert_eq!(enabled.config_json, baseline.config_json);
    assert_eq!(enabled.config_digest, baseline.config_digest);
    assert_eq!(enabled.media, baseline.media);
    assert_eq!(enabled.config_json, br#"{"domain":"sip.lab.invalid"}"#);
}

#[test]
fn recovery_rejects_invalid_paths_and_unknown_fields() {
    let lab = Lab::new();
    let base = format!("{BASE}{PROXY}{MEDIA}");
    for directory in [
        "".to_owned(),
        "relative".to_owned(),
        "/".to_owned(),
        "/tmp/../unsafe".to_owned(),
        "/tmp/./unsafe".to_owned(),
        "/tmp/unsafe/.".to_owned(),
        "//tmp/unsafe".to_owned(),
        "/tmp//unsafe".to_owned(),
        "/tmp/unsafe/".to_owned(),
        format!("/tmp/{}", "x".repeat(256)),
    ] {
        assert!(
            lab.load(&format!(
                "{base}[media_recovery]\ndirectory='{directory}'\n"
            ))
            .is_err(),
            "accepted invalid directory"
        );
    }
    for recovery in [
        "[media_recovery]\n".to_owned(),
        "[media_recovery]\ndirectory=42\n".to_owned(),
        "[media_recovery]\ndirectory=\"/tmp/\\u0000unsafe\"\n".to_owned(),
        format!("{}unknown=true\n", lab.recovery()),
        format!("{}replay=true\n", lab.recovery()),
    ] {
        assert!(lab.load(&format!("{base}{recovery}")).is_err());
    }
}

#[test]
fn recovery_is_limited_to_fixed_plain_udp_without_extensions() {
    let lab = Lab::new();
    let recovery = lab.recovery();
    let valid = format!("{BASE}{PROXY}{MEDIA}{recovery}");
    for (name, invalid) in [
        ("missing media", format!("{BASE}{PROXY}{recovery}")),
        ("missing proxy", format!("{BASE}{MEDIA}{recovery}")),
        (
            "delayed offer",
            valid.replace("port_max=30100", "port_max=30100\ndelayed_offer=true"),
        ),
        (
            "guest edits",
            valid.replace(
                "component='router.wasm'",
                "component='router.wasm'\nallow_edits=true",
            ),
        ),
        (
            "scoped ABI",
            valid.replace(
                "component='router.wasm'",
                "component='router.wasm'\nprofile='scoped-v02'",
            ),
        ),
        (
            "C# ABI",
            valid.replace(
                "component='router.wasm'",
                "component='router.wasm'\nprofile='csharp-proxy'",
            ),
        ),
        (
            "proxy group",
            format!(
                "{valid}[proxy.group]\nalternate='172.29.83.13:5060'\nserial_domain='serial.lab.invalid'\nparallel_domain='parallel.lab.invalid'\nmedia_single_dialog=true\n"
            ),
        ),
        (
            "WebRTC",
            format!("{valid}[media_webrtc]\nbrowser_ip='172.29.83.21'\npbx_ip='172.29.83.11'\n"),
        ),
        (
            "stream",
            format!("{valid}[stream]\ntcp_listen='172.29.83.10:5060'\n"),
        ),
        ("outbound", format!("{valid}[outbound]\ntransport='tcp'\n")),
        (
            "WebSocket",
            format!("{valid}[websocket]\nws_listen='172.29.83.10:8080'\n"),
        ),
        (
            "registrar",
            format!(
                "{valid}[registrar]\ncredentials='users.ha1'\nnonce_ttl_seconds=30\nadvertised='172.29.83.10:5060'\n"
            ),
        ),
        (
            "services",
            format!(
                "{valid}[services]\nrest='172.29.83.30:8080'\npostgres='172.29.83.31:8080'\nmariadb='172.29.83.32:8080'\n"
            ),
        ),
        (
            "dispatcher",
            format!(
                "{valid}[dispatcher]\ninterval_ms=1000\ntimeout_ms=200\nfailures=2\nsuccesses=2\nmembers=[]\n"
            ),
        ),
        (
            "CDR",
            format!(
                "{valid}[cdr]\nproducer_dir='/tmp/ksip-outbox'\nconsumer_dir='/tmp/ksip-ledger'\nrecords=64\nbytes=131072\nretention_seconds=3600\n"
            ),
        ),
        (
            "maintenance",
            format!("{valid}[maintenance]\ntimeout_ms=1000\n"),
        ),
        (
            "fallback",
            format!("{valid}{RELOAD}fallback_on_trap=true\n"),
        ),
    ] {
        assert!(lab.load(&invalid).is_err(), "accepted {name} with recovery");
    }
    // Recovery remains opt-in for the existing delayed-offer media profile.
    let delayed = format!("{BASE}{PROXY}{MEDIA}delayed_offer=true\n");
    assert!(lab.load(&delayed).unwrap().media_recovery.is_none());
}

#[test]
fn recovery_coexists_with_signed_routing_only_reload_without_fallback() {
    let lab = Lab::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    let key = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    fs::write(lab.0.join("signing.pub"), key.public_key().as_ref()).unwrap();
    let plain = format!("{BASE}{PROXY}{MEDIA}");
    let baseline = lab.load(&plain).unwrap();
    let config = lab
        .load(&format!("{plain}{}{RELOAD}", lab.recovery()))
        .unwrap();
    assert_eq!(config.config_digest, baseline.config_digest);
    assert!(config.media_recovery.is_some());
    let reload = config.reload.unwrap();
    assert!(!reload.fallback_on_trap);
    fs::write(lab.0.join("candidate.wasm"), b"candidate").unwrap();
    let sha = format!("{:x}", Sha256::digest(b"candidate"));
    let manifest = format!(
        "expected=1\ngeneration=2\ncomponent='candidate.wasm'\nsha256='{sha}'\nconfig_digest='{}'\nstate_schema=1\nworld='ksip:routing/router@0.1.0'\n",
        config.config_digest
    );
    for (text, accepted) in [
        (manifest.clone(), true),
        (
            format!(
                "{manifest}fallback_sha256='{:x}'\n",
                Sha256::digest(b"bootstrap")
            ),
            false,
        ),
    ] {
        fs::write(lab.0.join("candidate.toml"), &text).unwrap();
        fs::write(
            lab.0.join("candidate.toml.sig"),
            key.sign(text.as_bytes()).as_ref(),
        )
        .unwrap();
        let candidate = reload.candidate(&config.config_digest, 1);
        assert_eq!(candidate.is_ok(), accepted);
        if let Ok(candidate) = candidate {
            assert!(!candidate.allow_fallback);
            assert_eq!(candidate.component, b"candidate");
        }
    }
}
