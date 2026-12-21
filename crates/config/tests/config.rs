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
