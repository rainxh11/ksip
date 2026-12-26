use std::net::{IpAddr, SocketAddr};
fn main() {
    println!("cargo:rerun-if-env-changed=KSIP_WS_POLICY_TARGET");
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
