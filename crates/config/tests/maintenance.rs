use ksip_config::Config;
use std::{
    fs,
    sync::atomic::{AtomicU64, Ordering},
};

static NEXT: AtomicU64 = AtomicU64::new(1);

#[test]
fn drain_is_opt_in_bounded_and_limited_to_single_udp_proxy() {
    let root = std::env::temp_dir().join(format!(
        "ksip-maintenance-config-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir(&root).unwrap();
    fs::write(root.join("router.wasm"), b"fixture").unwrap();
    let base = "[server]\nlisten='127.0.0.1:5060'\nworkers=1\nqueue_capacity=4\n[routing]\ncomponent='router.wasm'\n[application]\ndomain='sip.lab.invalid'\n[proxy]\nadvertised='172.29.97.10:5060'\ntrusted_ingress='172.29.97.20:5061'\nupstream='172.29.97.11:5060'\ntarget_domain='asterisk.invalid'\n";
    let load = |text: &str| {
        fs::write(root.join("server.toml"), text).unwrap();
        Config::load(&root.join("server.toml"))
    };
    assert!(load(base).unwrap().maintenance.is_none());
    let valid = format!("{base}[maintenance]\ntimeout_ms=1000\n");
    assert_eq!(load(&valid).unwrap().maintenance.unwrap().timeout_ms, 1000);
    for invalid in [
        valid.replace("timeout_ms=1000", "timeout_ms=99"),
        valid.replace("timeout_ms=1000", "timeout_ms=300001"),
        valid.replace("timeout_ms=1000", "timeout_ms=1000\nunknown=true"),
        valid.replace(
            "component='router.wasm'",
            "component='router.wasm'\nallow_edits=true",
        ),
        format!("{valid}\n[stream]\ntcp_listen='127.0.0.1:5062'\n"),
        format!(
            "{valid}\n[cdr]\nproducer_dir='/tmp/producer'\nconsumer_dir='/tmp/consumer'\nrecords=4\nbytes=4096\nretention_seconds=60\n"
        ),
        format!(
            "{valid}\n[services]\nrest='172.29.97.30:8080'\npostgres='172.29.97.31:8080'\nmariadb='172.29.97.32:8080'\n"
        ),
    ] {
        assert!(load(&invalid).is_err());
    }
    fs::remove_dir_all(root).unwrap();
}
