use std::net::{IpAddr, SocketAddr};
fn main() {
    println!("cargo:rerun-if-env-changed=KSIP_WS_POLICY_TARGET");
    println!("cargo:rerun-if-env-changed=KSIP_WS_DEFERRED");
    println!("cargo:rerun-if-env-changed=KSIP_WS_LATE_FORK");
    println!("cargo:rerun-if-env-changed=KSIP_WS_LIVE_FORK");
    println!("cargo:rustc-check-cfg=cfg(deferred_policy)");
    println!("cargo:rustc-check-cfg=cfg(late_fork)");
    println!("cargo:rustc-check-cfg=cfg(live_fork)");
    match std::env::var("KSIP_WS_DEFERRED").as_deref() {
        Ok("1") => println!("cargo:rustc-cfg=deferred_policy"),
        Ok("0") | Err(std::env::VarError::NotPresent) => {},
        _ => panic!("KSIP_WS_DEFERRED must be 0 or 1"),
    }
    match std::env::var("KSIP_WS_LATE_FORK").as_deref() {
        Ok("1") => {
            assert!(std::env::var("KSIP_WS_DEFERRED").as_deref() == Ok("1"), "KSIP_WS_LATE_FORK requires KSIP_WS_DEFERRED=1");
            println!("cargo:rustc-cfg=late_fork");
        }
        Ok("0") | Err(std::env::VarError::NotPresent) => {},
        _ => panic!("KSIP_WS_LATE_FORK must be 0 or 1"),
    }
    match std::env::var("KSIP_WS_LIVE_FORK").as_deref() {
        Ok("1") => {
            assert!(std::env::var("KSIP_WS_LATE_FORK").as_deref() == Ok("1")
                && std::env::var("KSIP_WS_DEFERRED").as_deref() == Ok("1"),
                "KSIP_WS_LIVE_FORK requires KSIP_WS_LATE_FORK=1 and KSIP_WS_DEFERRED=1");
            println!("cargo:rustc-cfg=live_fork");
        }
        Ok("0") | Err(std::env::VarError::NotPresent) => {},
        _ => panic!("KSIP_WS_LIVE_FORK must be 0 or 1"),
    }
    let value = std::env::var("KSIP_WS_POLICY_TARGET").unwrap_or_else(|_| "127.0.0.1:5090".into());
    let target: SocketAddr = value
        .parse()
        .expect("KSIP_WS_POLICY_TARGET must be an IP socket address");
    let allowed = match target.ip() {
        IpAddr::V4(v) => v.is_private() || v.is_loopback(),
        IpAddr::V6(v) => {
            v.is_loopback()
                || v.is_unique_local()
                || v.to_ipv4_mapped()
                    .is_some_and(|v| v.is_private() || v.is_loopback())
        }
    };
    assert!(
        allowed && target.port() != 0,
        "KSIP_WS_POLICY_TARGET must be a private or loopback IP with a nonzero port"
    );
    println!("cargo:rustc-env=KSIP_WS_POLICY_TARGET={target}");
}
