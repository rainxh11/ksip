use ksip_config::Config;
use std::fs;

#[test]
fn dispatcher_operator_directory_is_opt_in_and_absolute() {
    let path = std::env::temp_dir().join(format!("ksip-dispatch-config-{}", std::process::id()));
    fs::create_dir(&path).unwrap();
    fs::write(path.join("router.wasm"), b"fixture").unwrap();
    let base = "[server]\nlisten='0.0.0.0:5060'\nworkers=1\nqueue_capacity=4\n[routing]\ncomponent='router.wasm'\n[application]\ndomain='sip.lab.invalid'\n[proxy]\nadvertised='172.29.93.10:5060'\ntrusted_ingress='172.29.93.20:5060'\nupstream='172.29.93.11:5060'\ntarget_domain='asterisk.invalid'\n[dispatcher]\ninterval_ms=1000\ntimeout_ms=200\nfailures=2\nsuccesses=2\n[[dispatcher.members]]\nid='a'\nnameserver='172.29.93.53:5353'\nowner='a.lab.invalid'\ntarget='a-node.lab.invalid'\nexpected='172.29.93.11:5060'\n[[dispatcher.members]]\nid='b'\nnameserver='172.29.93.53:5353'\nowner='b.lab.invalid'\ntarget='b-node.lab.invalid'\nexpected='172.29.93.12:5060'\n";
    let load = |s: &str| {
        fs::write(path.join("server.toml"), s).unwrap();
        Config::load(&path.join("server.toml"))
    };
    assert!(
        load(base)
            .unwrap()
            .dispatcher
            .unwrap()
            .control_dir
            .is_none()
    );
    let with_dir = |dir: &str| {
        base.replace(
            "successes=2\n",
            &format!("successes=2\ncontrol_dir='{dir}'\n"),
        )
    };
    assert!(
        load(&with_dir("/run/ksip/operator"))
            .unwrap()
            .dispatcher
            .unwrap()
            .control_dir
            .is_some()
    );
    for bad in ["relative/operator", "/tmp/../other", "/tmp/./operator"] {
        assert!(load(&with_dir(bad)).is_err());
    }
    fs::remove_dir_all(path).unwrap();
}
