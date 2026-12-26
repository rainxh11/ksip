use ksip_config::Config;
use std::{
    fs,
    sync::atomic::{AtomicU64, Ordering},
};

static NEXT: AtomicU64 = AtomicU64::new(0);

#[test]
fn direct_websocket_calls_are_explicit_and_restricted() {
    let dir = std::env::temp_dir().join(format!(
        "ksip-registrar-websocket-calls-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir(&dir).unwrap();
    fs::write(dir.join("router.wasm"), b"component").unwrap();
    fs::write(dir.join("cert.pem"), b"synthetic").unwrap();
    fs::write(dir.join("identity.key"), b"synthetic").unwrap();
    fs::write(
        dir.join("users.ha1"),
        "alice:sip.lab.invalid:3ebb10d34efb8026740b4762f71a19367e06e4a78bafc98ffe2db7a640aef5fc\n",
    )
    .unwrap();
    let base = "[server]\nlisten='127.0.0.1:5060'\nworkers=1\nqueue_capacity=8\n[routing]\ncomponent='router.wasm'\n[application]\ndomain='sip.lab.invalid'\n[registrar]\ncredentials='users.ha1'\nnonce_ttl_seconds=30\nadvertised='127.0.0.1:5060'\n[websocket]\nws_listen='127.0.0.1:8080'\n";
    let load = |text: &str| {
        fs::write(dir.join("server.toml"), text).unwrap();
        Config::load(&dir.join("server.toml"))
    };
    assert!(!load(base).unwrap().websocket.unwrap().registrar_calls);
    let enabled = format!("{base}registrar_calls=true\n");
    assert!(load(&enabled).unwrap().websocket.unwrap().registrar_calls);
    let wss = enabled.replace(
        "ws_listen='127.0.0.1:8080'",
        "wss_listen='127.0.0.1:8443'\ncertificate='cert.pem'\nprivate_key='identity.key'",
    );
    assert!(load(&wss).unwrap().websocket.unwrap().wss.is_some());

    for invalid in [
        enabled.replace("127.0.0.1:8080", "0.0.0.0:8080"),
        enabled.replace("127.0.0.1:8080", "127.0.0.2:8080"),
        enabled.replace("127.0.0.1:5060'\n[websocket]", "0.0.0.0:5060'\n[websocket]"),
        enabled.replace(
            "127.0.0.1:5060'\n[websocket]",
            "224.0.0.1:5060'\n[websocket]",
        ),
        enabled.replace(
            "127.0.0.1:5060'\n[websocket]",
            "255.255.255.255:5060'\n[websocket]",
        ),
        enabled.replace("ws_listen='127.0.0.1:8080'\n", ""),
        enabled.replace("registrar_calls=true", "registrar_calls='true'"),
        enabled.replace("[websocket]", "received_udp=true\n[websocket]"),
        enabled.replace(
            "component='router.wasm'",
            "component='router.wasm'\nallow_edits=true",
        ),
        format!("{enabled}\n[stream]\ntcp_listen='127.0.0.1:5080'\n"),
        wss.replace("private_key='identity.key'\n", ""),
    ] {
        assert!(load(&invalid).is_err(), "unexpectedly accepted: {invalid}");
    }
    let no_registrar = "[server]\nlisten='127.0.0.1:5060'\nworkers=1\nqueue_capacity=8\n[routing]\ncomponent='router.wasm'\n[application]\ndomain='sip.lab.invalid'\n[websocket]\nws_listen='127.0.0.1:8080'\nregistrar_calls=true\n";
    assert!(load(no_registrar).is_err());
    fs::remove_dir_all(dir).unwrap();
}
