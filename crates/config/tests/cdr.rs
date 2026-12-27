use ksip_config::Config;
use std::{
    fs,
    sync::atomic::{AtomicU64, Ordering},
};
static NEXT: AtomicU64 = AtomicU64::new(1);
#[test]
fn cdr_is_opt_in_private_and_limited_to_standalone_udp() {
    let root = std::env::temp_dir().join(format!(
        "ksip-cdr-config-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir(&root).unwrap();
    fs::write(root.join("router.wasm"), b"fixture").unwrap();
    let base = "[server]\nlisten='127.0.0.1:5060'\nworkers=1\nqueue_capacity=4\n[routing]\ncomponent='router.wasm'\n[application]\ndomain='sip.lab.invalid'\n[proxy]\nadvertised='172.29.93.10:5060'\ntrusted_ingress='172.29.93.20:5060'\nupstream='172.29.93.11:5060'\ntarget_domain='asterisk.invalid'\n";
    let cdr = "[cdr]\nproducer_dir='/tmp/ksip-outbox'\nconsumer_dir='/tmp/ksip-ledger'\nrecords=64\nbytes=131072\nretention_seconds=3600\n";
    let load = |text: &str| {
        fs::write(root.join("server.toml"), text).unwrap();
        Config::load(&root.join("server.toml"))
    };
    assert!(load(base).unwrap().cdr.is_none());
    let valid = format!("{base}{cdr}");
    assert!(load(&valid).unwrap().cdr.is_some());
    for invalid in [
        format!("{base}max_transactions=4097\n{cdr}"),
        valid.replace("/tmp/ksip-outbox", "relative"),
        valid.replace("/tmp/ksip-ledger", "/tmp/ksip-outbox"),
        valid.replace("/tmp/ksip-outbox", "/tmp/../unsafe"),
        valid.replace("records=64", "records=1"),
        valid.replace("bytes=131072", "bytes=2048"),
        valid.replace("retention_seconds=3600", "retention_seconds=0"),
        valid.replace(
            "component='router.wasm'",
            "component='router.wasm'\nallow_edits=true",
        ),
        format!(
            "{valid}\n[services]\nrest='172.29.93.30:8080'\npostgres='172.29.93.31:8080'\nmariadb='172.29.93.32:8080'\n"
        ),
        format!("{valid}\n[stream]\ntcp_listen='127.0.0.1:5062'\n"),
    ] {
        assert!(load(&invalid).is_err());
    }
    fs::remove_dir_all(root).unwrap();
}
