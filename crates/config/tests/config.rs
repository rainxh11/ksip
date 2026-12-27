use ksip_config::Config;
use std::{
    fs,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};
static COUNTER: AtomicU64 = AtomicU64::new(0);
struct Lab(PathBuf);
impl Lab {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "ksip-config-test-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        fs::write(path.join("router.wasm"), b"component").unwrap();
        Self(path)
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
const VALID: &str = "[server]\nlisten = '127.0.0.1:5060'\nworkers = 2\nqueue_capacity = 16\n[routing]\ncomponent = 'router.wasm'\n[application]\ndomain = 'sip.lab.invalid'\n";
#[test]
fn loads_guest_snapshot_and_defaults() {
    let config = Lab::new().load(VALID).unwrap();
    assert_eq!(config.listen.to_string(), "127.0.0.1:5060");
    assert_eq!((config.workers, config.queue_capacity), (2, 16));
    assert_eq!(config.component, b"component");
    assert_eq!(config.config_json, br#"{"domain":"sip.lab.invalid"}"#);
    assert_eq!(
        config.config_digest,
        "ea7fa6c24c09e2d67c379202d1dd8a0f9b74c75a2b11a20b64c64060e26fbf16"
    );
    assert!(!config.allow_edits);
    assert!(!config.csharp_clock);
    assert!(config.proxy.is_none());
    assert!(config.outbound.is_none());
    let enabled = Lab::new()
        .load(&VALID.replace(
            "component = 'router.wasm'",
            "component = 'router.wasm'\nallow_edits = true",
        ))
        .unwrap();
    assert!(enabled.allow_edits);
    assert!(!format!("{config:?}").contains("sip.lab.invalid"));
}

#[test]
fn outbound_requires_fixed_proxy_and_valid_transport() {
    let lab = Lab::new();
    for value in ["tcp", "tls", "udp"] {
        let text = format!("{VALID}\n[outbound]\ntransport = '{value}'\n");
        assert!(lab.load(&text).is_err());
    }
    let proxy = "\n[proxy]\nadvertised = '127.0.0.1:5060'\ntrusted_ingress = '127.0.0.1:5061'\nupstream = '127.0.0.1:5070'\ntarget_domain = 'asterisk-a.invalid'\n";
    assert!(matches!(
        lab.load(&format!("{VALID}{proxy}\n[outbound]\ntransport = 'tcp'\n"))
            .unwrap()
            .outbound,
        Some(ksip_config::OutboundConfig::Tcp)
    ));
    assert!(
        lab.load(&format!("{VALID}{proxy}\n[outbound]\ntransport = 'udp'\n"))
            .is_err()
    );
}
#[test]
fn rejects_bad_settings_and_domain() {
    let lab = Lab::new();
    for bad in [
        VALID.replace("127.0.0.1:5060", "localhost:5060"),
        VALID.replace("127.0.0.1:5060", "127.0.0.1:0"),
        VALID.replace("workers = 2", "workers = 0"),
        VALID.replace("workers = 2", "workers = 17"),
        VALID.replace("queue_capacity = 16", "queue_capacity = 257"),
        VALID.replace("sip.lab.invalid", "Upper.invalid"),
        VALID.replace("sip.lab.invalid", "-bad.invalid"),
        VALID.replace("sip.lab.invalid", "bad..invalid"),
        format!("{VALID}extra = 'secret-value'\n"),
        VALID.replace("workers = 2", "workers = 2\nworkers = 3"),
        VALID.replace("[application]", "[unexpected]\nx = 1\n[application]"),
    ] {
        let err = lab.load(&bad).unwrap_err();
        assert!(!format!("{err:?} {err}").contains("secret-value"));
    }
}
#[test]
fn rejects_component_traversal_and_symlink() {
    let lab = Lab::new();
    for name in [
        "../outside.wasm",
        "/tmp/outside.wasm",
        "sub/evil.wasm",
        "bad.txt",
        "a\\b.wasm",
    ] {
        let cfg = VALID.replace("router.wasm", name);
        assert!(lab.load(&cfg).is_err(), "accepted {name}");
    }
    #[cfg(target_os = "linux")]
    {
        std::os::unix::fs::symlink(lab.0.join("router.wasm"), lab.0.join("link.wasm")).unwrap();
        assert!(
            lab.load(&VALID.replace("router.wasm", "link.wasm"))
                .is_err()
        );
    }
}
#[test]
fn enforces_size_and_utf8() {
    let lab = Lab::new();
    assert!(lab.load(&"a".repeat(65537)).is_err());
    fs::write(lab.0.join("server.toml"), [0xff]).unwrap();
    assert!(Config::load(&lab.0.join("server.toml")).is_err());
    fs::write(lab.0.join("router.wasm"), vec![0u8; 8 * 1024 * 1024 + 1]).unwrap();
    assert!(lab.load(VALID).is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn rejects_fifos_without_blocking() {
    let lab = Lab::new();
    let fifo = lab.0.join("fifo.wasm");
    assert!(
        std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        lab.load(&VALID.replace("router.wasm", "fifo.wasm"))
            .is_err()
    );
    assert!(Config::load(&fifo).is_err());
}

const PROXY: &str = "[proxy]\nadvertised = '172.29.83.10:5060'\ntrusted_ingress = '172.29.83.12:5060'\nupstream = '172.29.83.11:5060'\ntarget_domain = 'target.lab.invalid'\n";

#[test]
fn media_is_host_only_and_restricted_to_fixed_proxy() {
    let lab = Lab::new();
    let media = "[media]\nendpoint = '172.29.83.14:2223'\nrelay_ip = '172.29.83.14'\nport_min = 30000\nport_max = 30100\n";
    let baseline = lab.load(&format!("{VALID}{PROXY}")).unwrap();
    let config = lab.load(&format!("{VALID}{PROXY}{media}")).unwrap();
    assert_eq!(config.config_json, baseline.config_json);
    let settings = config.media.unwrap();
    assert_eq!(settings.endpoint.to_string(), "172.29.83.14:2223");
    assert!(!format!("{settings:?}").contains("172.29"));
    assert!(lab.load(&format!("{VALID}{media}")).is_err());
    for bad in [
        media.replace("172.29.83.14:2223", "8.8.8.8:2223"),
        media.replace("172.29.83.14:2223", "172.29.83.11:5060"),
        media.replace("172.29.83.14:2223", "172.29.83.14:0"),
        media.replace("relay_ip = '172.29.83.14'", "relay_ip = '127.0.0.1'"),
        media.replace("port_min = 30000", "port_min = 30101"),
        format!("{media}extra = true\n"),
    ] {
        assert!(lab.load(&format!("{VALID}{PROXY}{bad}")).is_err());
    }
    let edited = VALID.replace(
        "component = 'router.wasm'",
        "component = 'router.wasm'\nallow_edits = true",
    );
    assert!(lab.load(&format!("{edited}{PROXY}{media}")).is_err());
    assert!(lab.load(&format!("{VALID}{PROXY}{GROUP}{media}")).is_err());
    assert!(
        lab.load(&format!(
            "{VALID}{PROXY}{GROUP}media_single_dialog = true\n{media}"
        ))
        .is_ok()
    );
    assert!(
        lab.load(&format!(
            "{VALID}{PROXY}{GROUP}media_single_dialog = true\n{}",
            media.replace("172.29.83.14:2223", "172.29.83.13:5060")
        ))
        .is_err()
    );
    assert!(lab.load(&format!("{VALID}{PROXY}{media}[services]\nrest='172.29.83.20:80'\npostgres='172.29.83.21:80'\nmariadb='172.29.83.22:80'\n")).is_err());
}

#[test]
fn proxy_is_host_only_and_validates_wildcard_listener() {
    let lab = Lab::new();
    let base = lab.load(VALID).unwrap();
    let config = lab
        .load(&format!(
            "{}{PROXY}",
            VALID.replace("127.0.0.1:5060", "0.0.0.0:5060")
        ))
        .unwrap();
    let proxy = config.proxy.unwrap();
    assert_eq!(proxy.advertised.to_string(), "172.29.83.10:5060");
    assert_eq!(proxy.trusted_ingress.to_string(), "172.29.83.12:5060");
    assert_eq!(proxy.upstream.to_string(), "172.29.83.11:5060");
    assert_eq!(proxy.target_domain, "target.lab.invalid");
    assert_eq!(proxy.max_transactions, 1024);
    assert_eq!(proxy.peer_request_rate, None);
    assert_eq!(config.config_json, base.config_json);
    assert_eq!(config.config_digest, base.config_digest);
    let mapped = PROXY.replace("172.29.83.12:5060", "[::ffff:172.29.83.12]:5060");
    assert_eq!(
        lab.load(&format!("{VALID}{mapped}"))
            .unwrap()
            .proxy
            .unwrap()
            .trusted_ingress
            .to_string(),
        "172.29.83.12:5060"
    );
}

#[test]
fn transaction_capacity_is_bounded_and_host_only() {
    let lab = Lab::new();
    let base = lab.load(VALID).unwrap();
    for rate in [99, 100, 500, 1000, 1001] {
        let result = lab.load(&format!("{VALID}{PROXY}peer_request_rate={rate}\n"));
        assert_eq!(result.is_ok(), (100..=1000).contains(&rate));
        if let Ok(cfg) = result {
            assert_eq!(cfg.config_digest, base.config_digest);
            assert_eq!(cfg.proxy.unwrap().peer_request_rate, Some(rate));
        }
    }
    for limit in [1, 8192, 16384, 32768] {
        let cfg = lab
            .load(&format!("{VALID}{PROXY}max_transactions={limit}\n"))
            .unwrap();
        assert_eq!(cfg.proxy.unwrap().max_transactions, limit);
        assert_eq!(cfg.config_digest, base.config_digest);
    }
    for limit in [-1, 0, 32769] {
        assert!(
            lab.load(&format!("{VALID}{PROXY}max_transactions={limit}\n"))
                .is_err()
        );
    }
}

#[test]
fn rejects_invalid_proxy_and_loop() {
    let lab = Lab::new();
    for bad in [
        PROXY.replace("target_domain = 'target.lab.invalid'\n", ""),
        format!("{PROXY}extra = 'bad'\n"),
        PROXY.replace("172.29.83.10:5060", "localhost:5060"),
        PROXY.replace("172.29.83.10:5060", "0.0.0.0:5060"),
        PROXY.replace("172.29.83.10:5060", "224.0.0.1:5060"),
        PROXY.replace("172.29.83.10:5060", "255.255.255.255:5060"),
        PROXY.replace("172.29.83.10:5060", "172.29.83.10:0"),
        PROXY.replace("172.29.83.10:5060", "[::]:5060"),
        PROXY.replace("172.29.83.10:5060", "[ff02::1]:5060"),
        PROXY.replace("172.29.83.11:5060", "172.29.83.10:5060"),
        PROXY.replace("172.29.83.11:5060", "[::ffff:172.29.83.10]:5060"),
        PROXY.replace("172.29.83.12:5060", "172.29.83.11:5060"),
        PROXY.replace("172.29.83.11:5060", "127.0.0.1:5060"),
        PROXY.replace("target.lab.invalid", "Bad.invalid"),
        PROXY.replace("target.lab.invalid", "bad..invalid"),
        PROXY.replace("target.lab.invalid", "127.0.0.1"),
    ] {
        assert!(
            lab.load(&format!("{VALID}{bad}")).is_err(),
            "accepted {bad}"
        );
    }
}

#[test]
fn csharp_clock_profile_is_explicit_and_restricted() {
    let lab = Lab::new();
    let profile = VALID.replace(
        "component = 'router.wasm'",
        "component = 'router.wasm'\nprofile = 'csharp-clock'",
    );
    let base = lab.load(VALID).unwrap();
    let config = lab.load(&profile).unwrap();
    assert!(config.csharp_clock);
    assert_eq!(config.config_json, base.config_json);
    assert_eq!(config.config_digest, base.config_digest);
    let strict = VALID.replace(
        "component = 'router.wasm'",
        "component = 'router.wasm'\nprofile = 'strict'",
    );
    assert!(!lab.load(&strict).unwrap().csharp_clock);
    for bad in [
        profile.replace("csharp-clock", "other"),
        profile.replace("workers = 2", "workers = 3"),
        profile.replace(
            "profile = 'csharp-clock'",
            "profile = 'csharp-clock'\nallow_edits = true",
        ),
        format!("{profile}{PROXY}"),
    ] {
        assert!(lab.load(&bad).is_err(), "accepted {bad}");
    }
}

const GROUP: &str = "[proxy.group]\nalternate = '172.29.83.13:5060'\nserial_domain = 'serial.lab.invalid'\nparallel_domain = 'parallel.lab.invalid'\n";

#[test]
fn csharp_media_requires_an_early_offer_and_fixed_native_proxy() {
    let lab = Lab::new();
    let base = VALID.replace(
        "component = 'router.wasm'",
        "component = 'router.wasm'\nprofile = 'csharp-media'",
    );
    let media = "[media]\nendpoint = '172.29.83.14:2223'\nrelay_ip = '172.29.83.14'\nport_min = 30000\nport_max = 30100\n";
    let proxy = format!("{base}{PROXY}{media}");
    let config = lab.load(&proxy).unwrap();
    assert!(config.csharp_clock && config.proxy.is_some() && config.media.is_some());
    for bad in [
        format!("{base}{PROXY}"),
        format!("{base}{media}"),
        format!("{proxy}delayed_offer = true\n"),
        format!("{proxy}{GROUP}"),
        format!("{proxy}[media_recovery]\ndirectory = 'journal'\n"),
        proxy.replace("workers = 2", "workers = 3"),
        proxy.replace("queue_capacity = 16", "queue_capacity = 17"),
        proxy.replace(
            "profile = 'csharp-media'",
            "profile = 'csharp-media'\nallow_edits = true",
        ),
        format!("{proxy}[websocket]\nws_listen = '127.0.0.1:8080'\n"),
    ] {
        assert!(lab.load(&bad).is_err(), "accepted {bad}");
    }
}

#[test]
fn csharp_proxy_requires_bounded_static_proxy_and_restricted_profile() {
    let lab = Lab::new();
    let base = VALID.replace(
        "component = 'router.wasm'",
        "component = 'router.wasm'\nprofile = 'csharp-proxy'",
    );
    let proxy = format!("{base}{PROXY}");
    let config = lab.load(&proxy).unwrap();
    assert!(config.csharp_clock);
    assert!(config.proxy.is_some());
    let grouped = lab.load(&format!("{proxy}{GROUP}")).unwrap();
    assert!(grouped.csharp_clock);
    assert!(grouped.proxy.unwrap().group.is_some());
    for bad in [
        base.clone(),
        proxy.replace("workers = 2", "workers = 3"),
        proxy.replace("queue_capacity = 16", "queue_capacity = 17"),
        proxy.replace(
            "profile = 'csharp-proxy'",
            "profile = 'csharp-proxy'\nallow_edits = true",
        ),
        proxy
            .lines()
            .filter(|line| !line.starts_with("trusted_ingress"))
            .collect::<Vec<_>>()
            .join("\n"),
        proxy
            .lines()
            .filter(|line| !line.starts_with("upstream"))
            .collect::<Vec<_>>()
            .join("\n"),
        format!("{proxy}{GROUP}media_single_dialog = true\n"),
        format!("{proxy}[websocket]\nws_listen = '127.0.0.1:8080'\n"),
        format!(
            "{proxy}[registrar]\ncredentials = 'users.ha1'\nnonce_ttl_seconds = 30\nadvertised = '127.0.0.1:5060'\n"
        ),
        format!(
            "{proxy}[media]\nendpoint = '172.29.83.14:2223'\nrelay_ip = '172.29.83.14'\nport_min = 30000\nport_max = 30100\n"
        ),
        format!("{proxy}[maintenance]\ntimeout_ms = 1000\n"),
        format!("{proxy}[routing.scoped_grants]\nrelay = true\n"),
    ] {
        assert!(lab.load(&bad).is_err(), "accepted {bad}");
    }
    for section in [
        "[stream]\ntcp_listen='127.0.0.1:5061'\n",
        "[outbound]\ntransport='tcp'\n",
        "[reload]\npublic_key='signing.pub'\nmanifest='candidate.toml'\n",
        "[services]\nrest='172.29.89.30:8080'\npostgres='172.29.89.31:8080'\nmariadb='172.29.89.32:8080'\n",
        "[media_webrtc]\nbrowser_ip='172.29.83.20'\npbx_ip='172.29.83.11'\n",
        "[dispatcher]\ninterval_ms=1000\ntimeout_ms=200\nfailures=2\nsuccesses=2\nmembers=[]\n",
        "[cdr]\nproducer_dir='/tmp/ksip-outbox'\nconsumer_dir='/tmp/ksip-ledger'\nrecords=64\nbytes=131072\nretention_seconds=3600\n",
    ] {
        let error = lab.load(&format!("{proxy}{section}")).unwrap_err();
        assert_eq!(
            error.to_string(),
            "incompatible C# proxy profile configuration"
        );
    }
}

#[test]
fn proxy_group_is_strict_and_host_only() {
    let lab = Lab::new();
    let base = lab.load(&format!("{VALID}{PROXY}")).unwrap();
    assert!(base.proxy.as_ref().unwrap().group.is_none());
    let config = lab.load(&format!("{VALID}{PROXY}{GROUP}")).unwrap();
    let group = config.proxy.unwrap().group.unwrap();
    assert_eq!(group.alternate.to_string(), "172.29.83.13:5060");
    assert_eq!(group.serial_domain, "serial.lab.invalid");
    assert!(!group.serial_failure_retry);
    let retry = format!("{VALID}{PROXY}{GROUP}serial_failure_retry=true\n");
    let enabled = lab.load(&retry).unwrap();
    assert!(enabled.proxy.unwrap().group.unwrap().serial_failure_retry);
    assert_eq!(enabled.config_json, base.config_json);
    assert_eq!(enabled.config_digest, base.config_digest);
    assert!(
        lab.load(&format!("{retry}media_single_dialog=true\n"))
            .is_err()
    );
    assert_eq!(group.parallel_domain, "parallel.lab.invalid");
    assert_eq!(group.redirect_domain, None);
    let redirect = lab
        .load(&format!(
            "{VALID}{PROXY}{GROUP}redirect_domain = 'redirect.lab.invalid'\n"
        ))
        .unwrap();
    assert_eq!(
        redirect
            .proxy
            .unwrap()
            .group
            .unwrap()
            .redirect_domain
            .as_deref(),
        Some("redirect.lab.invalid")
    );
    assert!(!group.media_single_dialog);
    assert!(
        lab.load(&format!(
            "{VALID}{PROXY}{GROUP}media_single_dialog = true\n"
        ))
        .unwrap()
        .proxy
        .unwrap()
        .group
        .unwrap()
        .media_single_dialog
    );
    assert_eq!(config.config_json, base.config_json);
    assert_eq!(config.config_digest, base.config_digest);
    let normalized = GROUP.replace("172.29.83.13:5060", "[::ffff:172.29.83.13]:5060");
    assert_eq!(
        lab.load(&format!("{VALID}{PROXY}{normalized}"))
            .unwrap()
            .proxy
            .unwrap()
            .group
            .unwrap()
            .alternate
            .to_string(),
        "172.29.83.13:5060"
    );
}

#[test]
fn rejects_invalid_proxy_group() {
    let lab = Lab::new();
    for bad in [
        GROUP.replace("parallel_domain = 'parallel.lab.invalid'\n", ""),
        format!("{GROUP}extra = 'bad'\n"),
        format!("{GROUP}media_single_dialog = 'yes'\n"),
        GROUP.replace("172.29.83.13:5060", "172.29.83.10:5060"),
        GROUP.replace("172.29.83.13:5060", "172.29.83.11:5060"),
        GROUP.replace("172.29.83.13:5060", "172.29.83.12:5060"),
        GROUP.replace("172.29.83.13:5060", "[::ffff:172.29.83.11]:5060"),
        GROUP.replace("172.29.83.13:5060", "127.0.0.1:5060"),
        GROUP.replace("172.29.83.13:5060", "224.0.0.1:5060"),
        GROUP.replace("172.29.83.13:5060", "172.29.83.13:0"),
        GROUP.replace("serial.lab.invalid", "target.lab.invalid"),
        GROUP.replace("serial.lab.invalid", "sip.lab.invalid"),
        GROUP.replace("serial.lab.invalid", "parallel.lab.invalid"),
        GROUP.replace("serial.lab.invalid", "BAD.invalid"),
        GROUP.replace("serial.lab.invalid", "127.0.0.1"),
        format!("{GROUP}redirect_domain = ''\n"),
        format!("{GROUP}redirect_domain = 'BAD.invalid'\n"),
        format!("{GROUP}redirect_domain = '127.0.0.1'\n"),
        format!("{GROUP}redirect_domain = 'sip.lab.invalid'\n"),
        format!("{GROUP}redirect_domain = 'target.lab.invalid'\n"),
        format!("{GROUP}redirect_domain = 'serial.lab.invalid'\n"),
        format!("{GROUP}redirect_domain = 'parallel.lab.invalid'\n"),
    ] {
        assert!(
            lab.load(&format!("{VALID}{PROXY}{bad}")).is_err(),
            "accepted {bad}"
        );
    }
    let invalid_primary = PROXY.replace("target.lab.invalid", "sip.lab.invalid");
    assert!(lab.load(&format!("{VALID}{invalid_primary}")).is_err());
}

const REGISTRAR: &str = "[registrar]\ncredentials = 'users.ha1'\nnonce_ttl_seconds = 30\nadvertised = '127.0.0.1:5060'\n";
const TEST_HA1: &str = "3ebb10d34efb8026740b4762f71a19367e06e4a78bafc98ffe2db7a640aef5fc";
#[test]
fn registrar_config_loads_private_bounded_credentials() {
    let lab = Lab::new();
    std::fs::write(
        lab.0.join("users.ha1"),
        format!("alice:sip.lab.invalid:{TEST_HA1}\n"),
    )
    .unwrap();
    let base = lab.load(VALID).unwrap();
    assert!(base.registrar.is_none());
    let cfg = lab.load(&format!("{VALID}{REGISTRAR}")).unwrap();
    assert!(!format!("{cfg:?}").contains(TEST_HA1));
    let reg = cfg.registrar.unwrap();
    assert_eq!(reg.nonce_ttl_seconds, 30);
    assert_eq!(reg.advertised.to_string(), "127.0.0.1:5060");
    assert_eq!(reg.credentials.aors(), ["sip:alice@sip.lab.invalid"]);
    assert_eq!(cfg.config_json, base.config_json);
    assert_eq!(cfg.config_digest, base.config_digest);
}
#[test]
fn registrar_config_rejects_unsafe_files_and_invalid_fields() {
    let lab = Lab::new();
    std::fs::write(
        lab.0.join("users.ha1"),
        format!("alice:sip.lab.invalid:{TEST_HA1}\n"),
    )
    .unwrap();
    for bad in [
        REGISTRAR.replace("users.ha1", "../outside.ha1"),
        REGISTRAR.replace("users.ha1", "/tmp/outside.ha1"),
        REGISTRAR.replace("users.ha1", "bad.txt"),
        REGISTRAR.replace("nonce_ttl_seconds = 30", "nonce_ttl_seconds = 0"),
        REGISTRAR.replace("nonce_ttl_seconds = 30", "nonce_ttl_seconds = 301"),
        REGISTRAR.replace("127.0.0.1:5060", "0.0.0.0:5060"),
        format!("{REGISTRAR}extra = 'no'\n"),
        format!("{REGISTRAR}{PROXY}"),
    ] {
        assert!(lab.load(&format!("{VALID}{bad}")).is_err());
    }
    let diagnostic = VALID.replace(
        "component = 'router.wasm'",
        "component = 'router.wasm'\nprofile = 'csharp-clock'",
    );
    assert!(lab.load(&format!("{diagnostic}{REGISTRAR}")).is_err());
    #[cfg(target_os = "linux")]
    {
        std::os::unix::fs::symlink(lab.0.join("users.ha1"), lab.0.join("link.ha1")).unwrap();
        assert!(
            lab.load(&format!(
                "{VALID}{}",
                REGISTRAR.replace("users.ha1", "link.ha1")
            ))
            .is_err()
        );
    }
    std::fs::write(
        lab.0.join("users.ha1"),
        format!("alice:wrong.invalid:{TEST_HA1}\n"),
    )
    .unwrap();
    assert!(lab.load(&format!("{VALID}{REGISTRAR}")).is_err());
    std::fs::write(lab.0.join("users.ha1"), vec![b'x'; 16385]).unwrap();
    assert!(lab.load(&format!("{VALID}{REGISTRAR}")).is_err());
}

#[test]
fn stream_settings_require_bounded_local_material_and_distinct_listeners() {
    let lab = Lab::new();
    fs::write(lab.0.join("server.pem"), b"certificate").unwrap();
    fs::write(lab.0.join("server.key"), b"private-key-fixture").unwrap();
    fs::write(lab.0.join("ca.pem"), b"client-ca").unwrap();
    let section = "\n[stream]\ntcp_listen = '127.0.0.1:5060'\ntls_listen = '127.0.0.1:5061'\ncertificate = 'server.pem'\nprivate_key = 'server.key'\nclient_ca = 'ca.pem'\n";
    let config = lab.load(&(VALID.to_owned() + section)).unwrap();
    let stream = config.stream.unwrap();
    assert_eq!(stream.tcp_listen.unwrap().port(), 5060);
    let tls = stream.tls.unwrap();
    assert_eq!(tls.listen.port(), 5061);
    assert_eq!(&tls.private_key[..], b"private-key-fixture");
    assert!(
        !String::from_utf8(config.config_json)
            .unwrap()
            .contains("private-key-fixture")
    );
    for invalid in [
        "\n[stream]\n",
        "\n[stream]\ntcp_listen = '127.0.0.1:0'\n",
        "\n[stream]\ntls_listen = '127.0.0.1:5061'\n",
        "\n[stream]\ntcp_listen = '127.0.0.1:5060'\ntls_listen = '127.0.0.1:5060'\ncertificate='server.pem'\nprivate_key='server.key'\nclient_ca='ca.pem'\n",
        "\n[stream]\ntls_listen='127.0.0.1:5061'\ncertificate='../server.pem'\nprivate_key='server.key'\nclient_ca='ca.pem'\n",
        "\n[stream]\ntls_listen='127.0.0.1:5061'\ncertificate='server.pem'\nprivate_key='server.key'\nclient_ca='ca.pem'\nunknown=true\n",
    ] {
        assert!(lab.load(&(VALID.to_owned() + invalid)).is_err());
    }
    #[cfg(target_os = "linux")]
    {
        std::os::unix::fs::symlink(lab.0.join("server.key"), lab.0.join("link.key")).unwrap();
        assert!(
            lab.load(&(VALID.to_owned() + &section.replace("server.key", "link.key")))
                .is_err()
        );
    }
    fs::write(lab.0.join("server.key"), vec![b'x'; 65_537]).unwrap();
    assert!(lab.load(&(VALID.to_owned() + section)).is_err());
}

#[test]
fn dispatcher_requires_two_distinct_private_pinned_members() {
    let lab = Lab::new();
    let config = format!(
        "{VALID}[proxy]\nadvertised='172.29.93.10:5060'\ntrusted_ingress='172.29.93.20:5060'\nupstream='172.29.93.11:5060'\ntarget_domain='asterisk-a.invalid'\n[dispatcher]\ninterval_ms=1000\ntimeout_ms=200\nfailures=2\nsuccesses=2\n[[dispatcher.members]]\nid='a'\nnameserver='172.29.93.53:5353'\nowner='a.lab.invalid'\ntarget='a-node.lab.invalid'\nexpected='172.29.93.11:5060'\n[[dispatcher.members]]\nid='b'\nnameserver='172.29.93.53:5353'\nowner='b.lab.invalid'\ntarget='b-node.lab.invalid'\nexpected='172.29.93.12:5060'\n"
    );
    assert_eq!(
        lab.load(&config).unwrap().dispatcher.unwrap().members.len(),
        2
    );
    for bad in [
        config.replace("172.29.93.12:5060", "8.8.8.8:5060"),
        config.replace("id='b'", "id='a'"),
        config.replace("timeout_ms=200", "timeout_ms=2000"),
        config.replace(
            "expected='172.29.93.11:5060'",
            "expected='172.29.93.13:5060'",
        ),
    ] {
        assert!(lab.load(&bad).is_err());
    }
}
