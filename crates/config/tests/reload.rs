use ksip_config::Config;
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use sha2::{Digest, Sha256};
use std::{
    fs,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};

static COUNTER: AtomicU64 = AtomicU64::new(0);
const BASE: &str = "[server]\nlisten='0.0.0.0:5060'\nworkers=2\nqueue_capacity=16\n[routing]\ncomponent='router.wasm'\n[application]\ndomain='sip.lab.invalid'\n[proxy]\nadvertised='172.29.83.10:5060'\ntrusted_ingress='172.29.83.20:5061'\nupstream='172.29.83.11:5060'\ntarget_domain='asterisk-a.invalid'\n";
const RELOAD: &str = "[reload]\npublic_key='signing.pub'\nmanifest='candidate.toml'\n";
const MEDIA: &str = "[media]\nendpoint='172.29.83.14:2223'\nrelay_ip='172.29.83.14'\nport_min=30000\nport_max=30100\n";
const ACCESS: &str = "[server]\nlisten='127.0.0.1:5060'\nworkers=1\nqueue_capacity=16\n[routing]\ncomponent='router.wasm'\n[application]\ndomain='sip.lab.invalid'\n[websocket]\nws_listen='127.0.0.1:8080'\n[access]\ndial_users=['11']\nws_advertised='127.0.0.1:8080'\nadvertised='127.0.0.1:5060'\nupstream='127.0.0.1:5062'\nallowed_sip_domain='sip.lab.invalid'\nupstream_realm='pbx.lab.invalid'\ncredential_snapshot='digest.json'\ncredential_max_age_seconds=60\npending_capacity=64\nregistration_timeout_ms=3000\n[[access.accounts]]\nsip_user='alice'\nidentity_name='alice'\ntenant_code='tenant1'\nupstream_username='alice.tenant1'\n[access.introspection]\nendpoint='127.0.0.1:8081'\npath='/connect/introspect'\ntenant_header='tenant1'\nbasic_secret_ref='env:KSIP_AUTH_KEY'\nissuer='https://identity.lab.invalid'\naudience='api-client'\ntimeout_ms=2000\ntrusted_isolated_network=true\n";

#[test]
fn csharp_access_is_explicit_bounded_and_exclusive() {
    let lab = Lab::new();
    let strict = ACCESS.replace("pending_capacity=64", "pending_capacity=16");
    assert!(!lab.config(&strict).unwrap().csharp_access);
    let profile = strict.replace(
        "component='router.wasm'",
        "component='router.wasm'\nprofile='csharp-access'",
    );
    let config = lab.config(&profile).unwrap();
    assert!(config.csharp_access && !config.csharp_clock && config.access.is_some());
    assert!(
        lab.config(&profile.replace("workers=1", "workers=2"))
            .is_ok()
    );
    assert!(
        lab.config(&profile.replace("pending_capacity=16", "pending_capacity=1"))
            .is_ok()
    );

    fs::write(lab.dir.join("cert.pem"), b"synthetic certificate").unwrap();
    fs::write(lab.dir.join("key.key"), b"synthetic key").unwrap();
    let wss = profile
        .replace(
            "ws_listen='127.0.0.1:8080'",
            "wss_listen='127.0.0.1:8080'\ncertificate='cert.pem'\nprivate_key='key.key'",
        )
        .replace("ws_advertised=", "wss_advertised=");
    assert!(lab.config(&wss).unwrap().csharp_access);

    for bad in [
        profile.replace("workers=1", "workers=0"),
        profile.replace("workers=1", "workers=3"),
        profile.replace("queue_capacity=16", "queue_capacity=0"),
        profile.replace("queue_capacity=16", "queue_capacity=17"),
        profile.replace("pending_capacity=16", "pending_capacity=0"),
        profile.replace("pending_capacity=16", "pending_capacity=17"),
        profile.replace("profile='csharp-access'", "profile='csharp-clock'"),
        profile.replace("profile='csharp-access'", "profile='csharp-proxy'"),
        profile.replace("profile='csharp-access'", "profile='scoped-v02'"),
        profile.replace(
            "profile='csharp-access'",
            "profile='csharp-access'\nallow_edits=true",
        ),
        profile.replace("[websocket]\nws_listen='127.0.0.1:8080'\n", ""),
        profile.split("[access]").next().unwrap().to_string(),
        format!("{profile}{RELOAD}"),
        format!("{profile}{RELOAD}fallback_on_trap=true\n"),
        format!("{profile}{MEDIA}"),
        format!(
            "{profile}[proxy]\nadvertised='127.0.0.1:5060'\ntrusted_ingress='127.0.0.1:5061'\nupstream='127.0.0.1:5070'\ntarget_domain='asterisk-a.invalid'\n"
        ),
        format!(
            "{profile}[registrar]\ncredentials='users.ha1'\nnonce_ttl_seconds=30\nadvertised='127.0.0.1:5060'\n"
        ),
        format!("{profile}[stream]\ntcp_listen='127.0.0.1:5090'\n"),
        format!("{profile}[outbound]\ntransport='tcp'\n"),
        format!(
            "{profile}[services]\nrest='127.0.0.1:8083'\npostgres='127.0.0.1:8084'\nmariadb='127.0.0.1:8085'\n"
        ),
        format!("{profile}[maintenance]\ntimeout_ms=1000\n"),
        format!("{profile}[routing.scoped_grants]\nrelay=true\n"),
    ] {
        assert!(lab.config(&bad).is_err(), "accepted {bad}");
    }
}

#[test]
fn access_reload_accepts_legacy_only_without_fallback_or_fence() {
    let lab = Lab::new();
    assert!(lab.config(&format!("{ACCESS}{RELOAD}")).is_ok());
    assert!(
        lab.config(&format!("{ACCESS}{RELOAD}fallback_on_trap=true\n"))
            .is_err()
    );
    assert!(
        lab.config(&format!("{ACCESS}{RELOAD}fence='fence.toml'\n"))
            .is_err()
    );
    let scoped = ACCESS.replace(
        "component='router.wasm'",
        "component='router.wasm'\nprofile='scoped-v02'\n[routing.scoped_grants]\nrelay=true",
    );
    assert!(lab.config(&format!("{scoped}{RELOAD}")).is_err());
}

struct Lab {
    dir: PathBuf,
    key: Ed25519KeyPair,
}
impl Lab {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!(
            "ksip-reload-test-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&dir).unwrap();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let key = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        fs::write(dir.join("signing.pub"), key.public_key().as_ref()).unwrap();
        fs::write(dir.join("router.wasm"), b"initial component").unwrap();
        fs::write(dir.join("candidate.wasm"), b"candidate component").unwrap();
        Self { dir, key }
    }
    fn config(&self, text: &str) -> Result<Config, ksip_config::ConfigError> {
        fs::write(self.dir.join("server.toml"), text).unwrap();
        Config::load(&self.dir.join("server.toml"))
    }
    fn load(&self) -> Config {
        self.config(&format!("{BASE}{RELOAD}")).unwrap()
    }
    fn manifest(&self, digest: &str) -> String {
        let sha = format!("{:x}", Sha256::digest(b"candidate component"));
        format!(
            "expected=1\ngeneration=2\ncomponent='candidate.wasm'\nsha256='{sha}'\nconfig_digest='{digest}'\nstate_schema=1\nworld='ksip:routing/router@0.1.0'\n"
        )
    }
    fn sign(&self, text: &str) {
        fs::write(self.dir.join("candidate.toml"), text).unwrap();
        fs::write(
            self.dir.join("candidate.toml.sig"),
            self.key.sign(text.as_bytes()).as_ref(),
        )
        .unwrap();
    }
}
impl Drop for Lab {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.dir).unwrap();
    }
}

#[test]
fn valid_signature_returns_exact_bytes_and_pinned_sequence() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<ksip_config::ReloadConfig>();
    let lab = Lab::new();
    let config = lab.load();
    let reload = config.reload.unwrap();
    assert!(!reload.fallback_on_trap);
    assert!(!format!("{reload:?}").contains("signing.pub"));
    // Once loaded, the trust anchor cannot be swapped by replacing the file.
    fs::write(lab.dir.join("signing.pub"), [0_u8; 32]).unwrap();
    lab.sign(&lab.manifest(&config.config_digest));
    let candidate = reload.clone().candidate(&config.config_digest, 1).unwrap();
    assert_eq!((candidate.expected, candidate.generation), (1, 2));
    assert_eq!(candidate.component, b"candidate component");
    assert!(!candidate.allow_fallback);
    assert!(reload.candidate(&config.config_digest, 2).is_err());
    assert!(reload.candidate(&config.config_digest, u64::MAX).is_err());
}

#[test]
fn fixed_plain_udp_media_accepts_signed_routing_only_reload() {
    let lab = Lab::new();
    let baseline = lab.load();
    let config = lab.config(&format!("{BASE}{MEDIA}{RELOAD}")).unwrap();
    assert_eq!(config.config_digest, baseline.config_digest);
    assert_eq!(config.config_json, baseline.config_json);
    assert!(!config.allow_edits);
    let media = config.media.unwrap();
    assert_eq!(media.endpoint.to_string(), "172.29.83.14:2223");
    assert_eq!(media.relay_ip.to_string(), "172.29.83.14");
    assert_eq!((media.port_min, media.port_max), (30000, 30100));
    assert!(!media.delayed_offer);
    let reload = config.reload.as_ref().unwrap();
    assert!(!reload.fallback_on_trap);
    assert!(reload.scoped_grants().is_none());
    assert!(config.proxy.as_ref().unwrap().group.is_none());
    assert!(config.stream.is_none());
    assert!(config.services.is_none());
    assert!(config.media_webrtc.is_none());
    lab.sign(&lab.manifest(&config.config_digest));
    let candidate = reload.candidate(&config.config_digest, 1).unwrap();
    assert_eq!((candidate.expected, candidate.generation), (1, 2));
    assert_eq!(candidate.component, b"candidate component");
    assert!(!candidate.allow_fallback);
    assert!(reload.candidate(&config.config_digest, 2).is_err());
    assert_eq!(config.media.unwrap().endpoint, media.endpoint);
}

#[test]
fn media_reload_rejects_fallback_and_profiles_outside_fixed_plain_udp() {
    let lab = Lab::new();
    let base = format!("{BASE}{MEDIA}{RELOAD}");
    for (name, text) in [
        ("startup fallback", format!("{base}fallback_on_trap=true\n")),
        (
            "delayed offer",
            base.replace("port_max=30100\n", "port_max=30100\ndelayed_offer=true\n"),
        ),
        (
            "grouped media",
            format!(
                "{base}[proxy.group]\nalternate='172.29.83.13:5060'\nserial_domain='serial.lab.invalid'\nparallel_domain='parallel.lab.invalid'\nmedia_single_dialog=true\n"
            ),
        ),
        (
            "WebRTC bridge",
            format!("{base}[media_webrtc]\nbrowser_ip='172.29.83.21'\npbx_ip='172.29.83.11'\n"),
        ),
        (
            "stream listener",
            format!("{base}[stream]\ntcp_listen='172.29.83.10:5060'\n"),
        ),
        (
            "outbound stream",
            format!(
                "{base}[stream]\ntcp_listen='172.29.83.10:5060'\n[outbound]\ntransport='tcp'\n"
            ),
        ),
        (
            "services",
            format!(
                "{base}[services]\nrest='172.29.83.30:8080'\npostgres='172.29.83.31:8080'\nmariadb='172.29.83.32:8080'\n"
            ),
        ),
        (
            "guest edits",
            base.replace(
                "component='router.wasm'",
                "component='router.wasm'\nallow_edits=true",
            ),
        ),
        (
            "scoped ABI",
            base.replace(
                "component='router.wasm'",
                "component='router.wasm'\nprofile='scoped-v02'",
            ),
        ),
        (
            "C# ABI",
            base.replace(
                "component='router.wasm'",
                "component='router.wasm'\nprofile='csharp-proxy'",
            ),
        ),
        (
            "WebSocket",
            format!("{base}[websocket]\nws_listen='172.29.83.10:8080'\n"),
        ),
        (
            "registrar",
            format!(
                "{base}[registrar]\ncredentials='users.ha1'\nnonce_ttl_seconds=30\nadvertised='172.29.83.10:5060'\n"
            ),
        ),
        ("access", format!("{ACCESS}{MEDIA}{RELOAD}")),
        (
            "dispatcher",
            format!(
                "{base}[dispatcher]\ninterval_ms=1000\ntimeout_ms=200\nfailures=2\nsuccesses=2\n[[dispatcher.members]]\nid='a'\nnameserver='172.29.83.53:5353'\nowner='a.lab.invalid'\ntarget='a-node.lab.invalid'\nexpected='172.29.83.11:5060'\n[[dispatcher.members]]\nid='b'\nnameserver='172.29.83.53:5353'\nowner='b.lab.invalid'\ntarget='b-node.lab.invalid'\nexpected='172.29.83.12:5060'\n"
            ),
        ),
        (
            "CDR",
            format!(
                "{base}[cdr]\nproducer_dir='/tmp/ksip-outbox'\nconsumer_dir='/tmp/ksip-ledger'\nrecords=64\nbytes=131072\nretention_seconds=3600\n"
            ),
        ),
        (
            "maintenance",
            format!("{base}[maintenance]\ntimeout_ms=1000\n"),
        ),
        (
            "scoped restart fence",
            format!("{base}fence='fence.toml'\n"),
        ),
    ] {
        assert!(
            lab.config(&text).is_err(),
            "accepted {name} with media reload"
        );
    }
}

#[test]
fn media_reload_candidate_cannot_enable_fallback_or_change_host_capabilities() {
    let lab = Lab::new();
    let config = lab.config(&format!("{BASE}{MEDIA}{RELOAD}")).unwrap();
    let mut reload = config.reload.unwrap();
    let valid = lab.manifest(&config.config_digest);
    let bootstrap = format!("{:x}", Sha256::digest(b"initial component"));
    let fallback = format!("{valid}fallback_sha256='{bootstrap}'\n");
    lab.sign(&fallback);
    assert!(reload.candidate(&config.config_digest, 1).is_err());
    // A public fallback preference cannot widen the pinned media profile.
    reload.fallback_on_trap = true;
    assert!(reload.candidate(&config.config_digest, 1).is_err());
    reload.fallback_on_trap = false;
    for text in [
        format!("{valid}service_profile='route-lookups-v1'\n"),
        format!(
            "{valid}[scoped_grants]\nread_request_uri=false\nrewrite_request_uri=false\nappend_header=false\nrelay=false\n"
        ),
        valid.replace(
            "ksip:routing/router@0.1.0",
            "ksip:scoped/scoped-router@0.2.0",
        ),
        format!("{valid}{MEDIA}"),
        format!("{valid}allow_edits=true\n"),
    ] {
        lab.sign(&text);
        assert!(reload.candidate(&config.config_digest, 1).is_err());
    }
    lab.sign(&valid);
    fs::write(
        lab.dir.join("candidate.toml"),
        format!("{valid}# changed after signing\n"),
    )
    .unwrap();
    assert!(reload.candidate(&config.config_digest, 1).is_err());
    lab.sign(&valid);
    let candidate = reload.candidate(&config.config_digest, 1).unwrap();
    assert_eq!(candidate.component, b"candidate component");
    assert!(!candidate.allow_fallback);
    assert_eq!(
        config.media.unwrap().endpoint.to_string(),
        "172.29.83.14:2223"
    );
}

#[test]
fn standalone_media_profiles_remain_supported_without_reload() {
    let lab = Lab::new();
    for text in [
        format!("{BASE}{MEDIA}"),
        format!(
            "{BASE}{}",
            MEDIA.replace("port_max=30100\n", "port_max=30100\ndelayed_offer=true\n")
        ),
        format!(
            "{BASE}{MEDIA}[proxy.group]\nalternate='172.29.83.13:5060'\nserial_domain='serial.lab.invalid'\nparallel_domain='parallel.lab.invalid'\nmedia_single_dialog=true\n"
        ),
        format!("{BASE}{MEDIA}[media_webrtc]\nbrowser_ip='172.29.83.21'\npbx_ip='172.29.83.11'\n"),
    ] {
        let config = lab.config(&text).unwrap();
        assert!(config.media.is_some());
        assert!(config.reload.is_none());
    }
}

#[test]
fn rejects_tampering_stale_schema_and_unknown_fields() {
    let lab = Lab::new();
    let config = lab.load();
    let reload = config.reload.unwrap();
    let valid = lab.manifest(&config.config_digest);
    for text in [
        valid.replace("generation=2", "generation=3"),
        valid.replace("expected=1", "expected=0"),
        valid.replace("state_schema=1", "state_schema=2"),
        valid.replace("ksip:routing/router@0.1.0", "ksip:routing/router@0.2.0"),
        valid.replace(&config.config_digest, &"0".repeat(64)),
        valid.replace("candidate.wasm", "../outside.wasm"),
        format!("{valid}unexpected=true\n"),
    ] {
        lab.sign(&text);
        assert!(reload.candidate(&config.config_digest, 1).is_err());
    }
    lab.sign(&valid);
    fs::write(
        lab.dir.join("candidate.toml"),
        format!("{valid}# modified\n"),
    )
    .unwrap();
    assert!(reload.candidate(&config.config_digest, 1).is_err());
    lab.sign(&valid);
    fs::write(lab.dir.join("candidate.wasm"), b"tampered").unwrap();
    assert!(reload.candidate(&config.config_digest, 1).is_err());
    lab.sign(&valid);
    fs::write(lab.dir.join("candidate.toml.sig"), [0_u8; 63]).unwrap();
    assert!(reload.candidate(&config.config_digest, 1).is_err());
    lab.sign(&valid);
    let other_key = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    let other_key = Ed25519KeyPair::from_pkcs8(other_key.as_ref()).unwrap();
    fs::write(
        lab.dir.join("candidate.toml.sig"),
        other_key.sign(valid.as_bytes()).as_ref(),
    )
    .unwrap();
    assert!(reload.candidate(&config.config_digest, 1).is_err());
}

#[test]
fn rejects_profiles_paths_and_fallback_before_activation() {
    let lab = Lab::new();
    assert!(
        lab.config(&format!(
            "{}{RELOAD}",
            BASE.split("[proxy]").next().unwrap()
        ))
        .is_err()
    );
    assert!(lab.config(&format!("{BASE}[registrar]\ncredentials='users.ha1'\nnonce_ttl_seconds=30\nadvertised='172.29.83.10:5060'\n{RELOAD}")).is_err());
    assert!(
        lab.config(&format!(
            "{}{RELOAD}",
            BASE.replace(
                "component='router.wasm'",
                "component='router.wasm'\nallow_edits=true"
            )
        ))
        .is_err()
    );
    assert!(lab.config(&format!("{BASE}[proxy.group]\nalternate='172.29.83.12:5060'\nserial_domain='serial.invalid'\nparallel_domain='parallel.invalid'\n{RELOAD}")).is_err());
    assert!(
        lab.config(&format!(
            "{BASE}{}",
            RELOAD.replace("signing.pub", "../signing.pub")
        ))
        .is_err()
    );
    assert!(
        lab.config(&format!(
            "{BASE}{}",
            RELOAD.replace("candidate.toml", "../candidate.toml")
        ))
        .is_err()
    );
    fs::write(lab.dir.join("signing.pub"), [0_u8; 31]).unwrap();
    assert!(lab.config(&format!("{BASE}{RELOAD}")).is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn rejects_symlinks_fifo_and_oversized_files() {
    use std::os::unix::fs::symlink;
    let lab = Lab::new();
    let public_key = fs::read(lab.dir.join("signing.pub")).unwrap();
    fs::write(lab.dir.join("other.pub"), &public_key).unwrap();
    fs::remove_file(lab.dir.join("signing.pub")).unwrap();
    symlink(lab.dir.join("other.pub"), lab.dir.join("signing.pub")).unwrap();
    assert!(lab.config(&format!("{BASE}{RELOAD}")).is_err());
    fs::remove_file(lab.dir.join("signing.pub")).unwrap();
    fs::write(lab.dir.join("signing.pub"), public_key).unwrap();
    let config = lab.load();
    let reload = config.reload.unwrap();
    let valid = lab.manifest(&config.config_digest);
    lab.sign(&valid);
    fs::remove_file(lab.dir.join("candidate.toml")).unwrap();
    fs::write(lab.dir.join("other.toml"), &valid).unwrap();
    symlink(lab.dir.join("other.toml"), lab.dir.join("candidate.toml")).unwrap();
    assert!(reload.candidate(&config.config_digest, 1).is_err());
    fs::remove_file(lab.dir.join("candidate.toml")).unwrap();
    lab.sign(&valid);
    fs::remove_file(lab.dir.join("candidate.toml.sig")).unwrap();
    assert!(
        std::process::Command::new("mkfifo")
            .arg(lab.dir.join("candidate.toml.sig"))
            .status()
            .unwrap()
            .success()
    );
    assert!(reload.candidate(&config.config_digest, 1).is_err());
    fs::remove_file(lab.dir.join("candidate.toml.sig")).unwrap();
    lab.sign(&valid);
    fs::remove_file(lab.dir.join("candidate.wasm")).unwrap();
    symlink(lab.dir.join("router.wasm"), lab.dir.join("candidate.wasm")).unwrap();
    assert!(reload.candidate(&config.config_digest, 1).is_err());
    fs::remove_file(lab.dir.join("candidate.wasm")).unwrap();
    fs::write(lab.dir.join("candidate.wasm"), vec![0; 8 * 1024 * 1024 + 1]).unwrap();
    assert!(reload.candidate(&config.config_digest, 1).is_err());
    fs::write(lab.dir.join("candidate.toml"), vec![b'x'; 16 * 1024 + 1]).unwrap();
    assert!(reload.candidate(&config.config_digest, 1).is_err());
}

#[test]
fn fallback_requires_opt_in_signed_exact_bootstrap_and_distinct_primary() {
    let lab = Lab::new();
    let off = lab.load();
    let opted_out = off.reload.unwrap();
    let config = lab
        .config(&format!("{BASE}{RELOAD}fallback_on_trap=true\n"))
        .unwrap();
    let reload = config.reload.unwrap();
    assert!(reload.fallback_on_trap);
    let valid = lab.manifest(&config.config_digest);
    lab.sign(&valid);
    assert!(
        !reload
            .candidate(&config.config_digest, 1)
            .unwrap()
            .allow_fallback
    );
    let bootstrap = format!("{:x}", Sha256::digest(b"initial component"));
    let authorized = format!("{valid}fallback_sha256='{bootstrap}'\n");
    lab.sign(&authorized);
    assert!(
        reload
            .candidate(&config.config_digest, 1)
            .unwrap()
            .allow_fallback
    );
    assert!(opted_out.candidate(&config.config_digest, 1).is_err());
    // The initial hash is derived from the bytes already loaded, not a later read.
    fs::write(lab.dir.join("router.wasm"), b"changed later").unwrap();
    assert!(
        reload
            .candidate(&config.config_digest, 1)
            .unwrap()
            .allow_fallback
    );
    let wrong = format!("{valid}fallback_sha256='{}'\n", "0".repeat(64));
    lab.sign(&wrong);
    assert!(reload.candidate(&config.config_digest, 1).is_err());
    let candidate_hash = format!("{:x}", Sha256::digest(b"candidate component"));
    let same = format!(
        "{}fallback_sha256='{bootstrap}'\n",
        valid.replace(&candidate_hash, &bootstrap)
    );
    lab.sign(&same);
    assert!(reload.candidate(&config.config_digest, 1).is_err());
    lab.sign(&valid);
    fs::write(lab.dir.join("candidate.toml"), &authorized).unwrap();
    assert!(reload.candidate(&config.config_digest, 1).is_err());
}

#[test]
fn signed_service_profile_is_required_only_for_fixed_services() {
    let lab = Lab::new();
    let plain = lab.load();
    let plain_reload = plain.reload.unwrap();
    let services = "[services]\nrest='172.29.89.30:8080'\npostgres='172.29.89.31:8080'\nmariadb='172.29.89.32:8080'\n";
    let configured = lab.config(&format!("{BASE}{RELOAD}{services}")).unwrap();
    let fixed = configured.services.unwrap();
    let reload = configured.reload.unwrap();
    assert_eq!(configured.config_digest, plain.config_digest);
    let valid = lab.manifest(&configured.config_digest);
    lab.sign(&valid);
    assert!(reload.candidate(&configured.config_digest, 1).is_err());
    let wrong = format!("{valid}service_profile='other'\n");
    lab.sign(&wrong);
    assert!(reload.candidate(&configured.config_digest, 1).is_err());
    let approved = format!("{valid}service_profile='route-lookups-v1'\n");
    lab.sign(&approved);
    assert!(
        !reload
            .candidate(&configured.config_digest, 1)
            .unwrap()
            .allow_fallback
    );
    assert!(plain_reload.candidate(&plain.config_digest, 1).is_err());
    let injected = format!("{approved}rest='172.29.89.99:8080'\n");
    lab.sign(&injected);
    assert!(reload.candidate(&configured.config_digest, 1).is_err());
    assert_eq!(fixed.rest.to_string(), "172.29.89.30:8080");
    lab.sign(&valid);
    fs::write(lab.dir.join("candidate.toml"), approved).unwrap();
    assert!(reload.candidate(&configured.config_digest, 1).is_err());
}

#[test]
fn scoped_reload_requires_exact_world_and_all_signed_operator_grants() {
    let lab = Lab::new();
    let base = BASE.replace("component='router.wasm'", "component='router.wasm'\nprofile='scoped-v02'\nallow_edits=true\n[routing.scoped_grants]\nread_request_uri=true\nrewrite_request_uri=true\nappend_header=true\nrelay=true");
    let config = lab.config(&format!("{base}{RELOAD}")).unwrap();
    let reload = config.reload.as_ref().unwrap();
    let valid = format!(
        "{}[scoped_grants]\nread_request_uri=true\nrewrite_request_uri=true\nappend_header=true\nrelay=true\n",
        lab.manifest(&config.config_digest).replace(
            "ksip:routing/router@0.1.0",
            "ksip:scoped/scoped-router@0.2.0"
        )
    );
    lab.sign(&valid);
    assert!(
        !reload
            .candidate(&config.config_digest, 1)
            .unwrap()
            .allow_fallback
    );
    for bad in [
        valid.replace("ksip:scoped/scoped-router@0.2.0", "ksip:routing/router@0.1.0"),
        valid.replace("ksip:scoped/scoped-router@0.2.0", "ksip:scoped/scoped-router@0.3.0"),
        valid.replace("read_request_uri=true\n", ""),
        valid.replace("rewrite_request_uri=true", "rewrite_request_uri=false"),
        valid.replace("append_header=true", "append_header=false"),
        valid.replace("relay=true", "relay=false"),
        format!("{valid}unrecognized=true\n"),
        valid.replace("[scoped_grants]", "fallback_sha256='0000000000000000000000000000000000000000000000000000000000000000'\n[scoped_grants]"),
        valid.replace("expected=1", "expected=0"),
        valid.replace("generation=2", "generation=1"),
    ] {
        lab.sign(&bad);
        assert!(reload.candidate(&config.config_digest, 1).is_err());
    }
    let legacy = lab.load();
    let legacy_with_grants = format!(
        "{}[scoped_grants]\nread_request_uri=false\nrewrite_request_uri=false\nappend_header=false\nrelay=false\n",
        lab.manifest(&legacy.config_digest)
    );
    lab.sign(&legacy_with_grants);
    assert!(
        legacy
            .reload
            .unwrap()
            .candidate(&legacy.config_digest, 1)
            .is_err()
    );
    assert!(
        lab.config(&format!("{base}{RELOAD}fallback_on_trap=true\n"))
            .is_err()
    );
}

#[test]
fn scoped_reload_requires_false_grants_to_be_explicit_too() {
    let lab = Lab::new();
    let base = BASE.replace(
        "component='router.wasm'",
        "component='router.wasm'\nprofile='scoped-v02'",
    );
    let config = lab.config(&format!("{base}{RELOAD}")).unwrap();
    let reload = config.reload.unwrap();
    let valid = format!(
        "{}[scoped_grants]\nread_request_uri=false\nrewrite_request_uri=false\nappend_header=false\nrelay=false\n",
        lab.manifest(&config.config_digest).replace(
            "ksip:routing/router@0.1.0",
            "ksip:scoped/scoped-router@0.2.0"
        )
    );
    lab.sign(&valid);
    assert!(reload.candidate(&config.config_digest, 1).is_ok());
    for field in [
        "read_request_uri=false\n",
        "rewrite_request_uri=false\n",
        "append_header=false\n",
        "relay=false\n",
    ] {
        lab.sign(&valid.replace(field, ""));
        assert!(reload.candidate(&config.config_digest, 1).is_err());
    }
}

#[cfg(target_os = "linux")]
#[test]
fn externally_fenced_startup_and_candidate_hold_lock_and_fail_closed() {
    use std::os::{
        fd::AsRawFd,
        unix::fs::{PermissionsExt, symlink},
    };
    let lab = Lab::new();
    let base = BASE.replace("component='router.wasm'", "component='router.wasm'\nprofile='scoped-v02'\nallow_edits=true\n[routing.scoped_grants]\nread_request_uri=true\nrewrite_request_uri=true\nappend_header=true\nrelay=true");
    let reload_text = RELOAD.replace(
        "manifest='candidate.toml'",
        "manifest='candidate.toml'\nfence='fence.toml'",
    );
    let fence = lab.dir.join("fence.toml");
    let lock = lab.dir.join("fence.toml.lock");
    fs::write(&lock, b"").unwrap();
    let bootstrap_sha = format!("{:x}", Sha256::digest(b"initial component"));
    fs::write(&fence, format!("generation=1\nsha256='{bootstrap_sha}'\n")).unwrap();
    let config = lab.config(&format!("{base}{reload_text}")).unwrap();
    let reload = config.reload.as_ref().unwrap();
    let startup = reload.startup(&config.config_digest).unwrap().unwrap();
    assert_eq!(startup.generation, 1);
    assert!(startup.component.is_none());
    let writer_lock = std::fs::File::open(&lock).unwrap();
    // A separate descriptor cannot acquire an exclusive publisher lock during startup.
    assert_ne!(
        unsafe { libc::flock(writer_lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
        0
    );
    drop(startup);
    assert_eq!(
        unsafe { libc::flock(writer_lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
        0
    );
    let candidate_sha = format!("{:x}", Sha256::digest(b"candidate component"));
    fs::write(&fence, format!("generation=2\nsha256='{candidate_sha}'\n")).unwrap();
    assert_eq!(
        unsafe { libc::flock(writer_lock.as_raw_fd(), libc::LOCK_UN) },
        0
    );
    let signed = format!(
        "{}[scoped_grants]\nread_request_uri=true\nrewrite_request_uri=true\nappend_header=true\nrelay=true\n",
        lab.manifest(&config.config_digest).replace(
            "ksip:routing/router@0.1.0",
            "ksip:scoped/scoped-router@0.2.0"
        )
    );
    lab.sign(&signed);
    let candidate = reload.candidate(&config.config_digest, 1).unwrap();
    assert_eq!(candidate.generation, 2);
    assert_ne!(
        unsafe { libc::flock(writer_lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
        0
    );
    drop(candidate);
    let startup = reload.startup(&config.config_digest).unwrap().unwrap();
    assert_eq!(startup.generation, 2);
    assert_eq!(
        startup.component.as_deref(),
        Some(b"candidate component".as_slice())
    );
    drop(startup);
    assert_eq!(
        unsafe { libc::flock(writer_lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
        0
    );
    assert!(reload.candidate(&config.config_digest, 1).is_err());
    assert_eq!(
        unsafe { libc::flock(writer_lock.as_raw_fd(), libc::LOCK_UN) },
        0
    );
    fs::write(&fence, "generation=2\nsha256='invalid'\n").unwrap();
    assert!(reload.startup(&config.config_digest).is_err());
    fs::write(&fence, format!("generation=2\nsha256='{candidate_sha}'\n")).unwrap();
    fs::set_permissions(&fence, fs::Permissions::from_mode(0o666)).unwrap();
    assert!(reload.startup(&config.config_digest).is_err());
    fs::remove_file(&fence).unwrap();
    symlink("candidate.toml", &fence).unwrap();
    assert!(reload.startup(&config.config_digest).is_err());
    fs::remove_file(&fence).unwrap();
    fs::write(&fence, format!("generation=2\nsha256='{candidate_sha}'\n")).unwrap();
    fs::remove_file(&lock).unwrap();
    fs::write(&lock, b"").unwrap();
    assert!(
        reload.startup(&config.config_digest).is_err(),
        "replaced lock inode accepted"
    );
}
