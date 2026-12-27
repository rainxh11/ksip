use ksip_config::Config;
use std::{
    fs,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};

static NEXT: AtomicU64 = AtomicU64::new(1);
struct Lab(PathBuf);
impl Lab {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "ksip-webrtc-config-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        fs::write(path.join("router.wasm"), b"synthetic").unwrap();
        Self(path)
    }
    fn load(&self, text: &str) -> Result<Config, ksip_config::ConfigError> {
        let path = self.0.join("server.toml");
        fs::write(&path, text).unwrap();
        Config::load(&path)
    }
}
impl Drop for Lab {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

const BASE: &str = "[server]\nlisten='0.0.0.0:5060'\nworkers=1\nqueue_capacity=8\n[routing]\ncomponent='router.wasm'\n[application]\ndomain='sip.lab.invalid'\n[proxy]\nadvertised='172.30.97.10:5060'\ntrusted_ingress='172.30.97.21:5061'\nupstream='172.30.97.11:5060'\ntarget_domain='asterisk-a.invalid'\n[media]\nendpoint='172.30.97.12:2223'\nrelay_ip='172.30.97.12'\nport_min=30000\nport_max=30100\n";
const BRIDGE: &str = "[media_webrtc]\nbrowser_ip='172.30.97.20'\npbx_ip='172.30.97.11'\n";

#[test]
fn delayed_offer_is_opt_in_and_restricted_to_plain_single_peer() {
    let lab = Lab::new();
    assert!(!lab.load(BASE).unwrap().media.unwrap().delayed_offer);
    let enabled = BASE.replace("port_max=30100\n", "port_max=30100\ndelayed_offer=true\n");
    assert!(lab.load(&enabled).unwrap().media.unwrap().delayed_offer);
    let group = "[proxy.group]\nalternate='172.30.97.13:5060'\nserial_domain='serial.lab.invalid'\nparallel_domain='parallel.lab.invalid'\nmedia_single_dialog=true\n";
    assert!(lab.load(&format!("{enabled}{group}")).is_err());
    assert!(lab.load(&format!("{enabled}{BRIDGE}")).is_err());
    assert!(
        lab.load(&format!(
            "{enabled}[stream]\ntcp_listen='172.30.97.10:5060'\n"
        ))
        .is_err()
    );
    assert!(
        lab.load(&enabled.replace("delayed_offer=true", "delayed_offer='yes'"))
            .is_err()
    );
}

#[test]
fn clock_imports_do_not_change_the_fixed_browser_media_boundary() {
    let lab = Lab::new();
    let base = BASE.replace("[routing]", "[routing]\nprofile='csharp-media'");
    let text = format!("{base}{BRIDGE}");
    let enabled = lab.load(&text).unwrap();
    assert!(enabled.csharp_clock && enabled.media_webrtc.is_some());
    assert_eq!(enabled.config_json, lab.load(&base).unwrap().config_json);
    for invalid in [
        text.replace("csharp-media", "csharp-proxy"),
        text.replace("csharp-media", "csharp-dispatch"),
        text.replace("172.30.97.20", "172.30.97.12"),
        text.replace("workers=1", "workers=3"),
        text.replace("[media]", "[media]\ndelayed_offer=true"),
        text.replace("[routing]", "[routing]\nallow_edits=true"),
        format!("{text}[websocket]\nws_listen='127.0.0.1:8080'\n"),
    ] {
        assert!(lab.load(&invalid).is_err());
    }
}

#[test]
fn bridge_is_explicit_private_and_hidden_from_guest_config() {
    let lab = Lab::new();
    let baseline = lab.load(BASE).unwrap();
    assert!(baseline.media_webrtc.is_none());
    let group = "[proxy.group]\nalternate='172.30.97.13:5060'\nserial_domain='serial.lab.invalid'\nparallel_domain='parallel.lab.invalid'\nmedia_single_dialog=true\n";
    assert!(lab.load(&format!("{BASE}{group}{BRIDGE}")).is_err());
    let enabled = lab.load(&format!("{BASE}{BRIDGE}")).unwrap();
    let bridge = enabled.media_webrtc.unwrap();
    assert_eq!(bridge.browser_ip.to_string(), "172.30.97.20");
    assert_eq!(bridge.pbx_ip.to_string(), "172.30.97.11");
    assert_eq!(enabled.config_json, baseline.config_json);
    for bad in [
        BRIDGE.replace("172.30.97.20", "127.0.0.1"),
        BRIDGE.replace("172.30.97.20", "8.8.8.8"),
        BRIDGE.replace("172.30.97.20", "172.30.97.11"),
        BRIDGE.replace("172.30.97.20", "172.30.97.12"),
        BRIDGE.replace("172.30.97.11", "172.30.97.19"),
        format!("{BRIDGE}unexpected=true\n"),
    ] {
        assert!(lab.load(&format!("{BASE}{bad}")).is_err());
    }
    assert!(lab.load(&format!("{}{BRIDGE}", BASE.replace("[media]\nendpoint='172.30.97.12:2223'\nrelay_ip='172.30.97.12'\nport_min=30000\nport_max=30100\n", ""))).is_err());
    assert!(
        lab.load(&format!(
            "{}{BRIDGE}",
            BASE.replace(
                "trusted_ingress='172.30.97.21:5061'",
                "trusted_ingress='172.30.97.11:5061'"
            )
        ))
        .is_err()
    );
    assert!(
        lab.load(&format!(
            "{BASE}{BRIDGE}[stream]\ntcp_listen='172.30.97.10:5060'\n"
        ))
        .is_err()
    );
}
