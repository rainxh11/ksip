use ksip_config::Config;
use std::{
    fs,
    sync::atomic::{AtomicU64, Ordering},
};
static NEXT: AtomicU64 = AtomicU64::new(0);
const BASE: &str = "[server]\nlisten='127.0.0.1:5060'\nworkers=1\nqueue_capacity=8\n[routing]\ncomponent='router.wasm'\n[application]\ndomain='sip.lab.invalid'\n";
#[test]
fn websocket_config_is_opt_in_and_bounded() {
    let dir = std::env::temp_dir().join(format!(
        "ksip-websocket-config-{}-{}",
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
    let load = |tail: &str| {
        fs::write(dir.join("server.toml"), format!("{BASE}[registrar]\ncredentials='users.ha1'\nnonce_ttl_seconds=30\nadvertised='127.0.0.1:5060'\n{tail}")).unwrap();
        Config::load(&dir.join("server.toml"))
    };
    assert!(load("").unwrap().websocket.is_none());
    let good = "[websocket]\nws_listen='127.0.0.1:8080'\nwss_listen='127.0.0.1:8443'\ncertificate='cert.pem'\nprivate_key='identity.key'\nallowed_origins=['https://app.example.invalid']\n";
    let config = load(good).unwrap();
    let ws = config.websocket.unwrap();
    assert_eq!(ws.allowed_origins, ["https://app.example.invalid"]);
    assert!(ws.wss.is_some());
    for bad in [
        "[websocket]\n",
        "[websocket]\nws_listen='127.0.0.1:0'\n",
        "[websocket]\nwss_listen='127.0.0.1:8443'\n",
        "[websocket]\nws_listen='127.0.0.1:8080'\nallowed_origins=['*']\n",
        "[websocket]\nws_listen='127.0.0.1:8080'\nallowed_origins=['https://app.invalid/path']\n",
        "[websocket]\nws_listen='0.0.0.0:8080'\nwss_listen='127.0.0.1:8080'\ncertificate='cert.pem'\nprivate_key='identity.key'\n",
        "[stream]\ntcp_listen='0.0.0.0:8080'\n[websocket]\nws_listen='127.0.0.1:8080'\n",
    ] {
        assert!(load(bad).is_err(), "{bad}");
    }
    fs::write(
        dir.join("server.toml"),
        format!("{BASE}[websocket]\nws_listen='127.0.0.1:8080'\n"),
    )
    .unwrap();
    assert!(Config::load(&dir.join("server.toml")).is_err());
    fs::remove_dir_all(dir).unwrap();
}
