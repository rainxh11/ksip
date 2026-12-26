fn main() {
    println!("cargo:rerun-if-env-changed=KSIP_PARKING_POLICY_MODE");
    println!("cargo:rustc-check-cfg=cfg(typed_policy)");
    println!("cargo:rustc-check-cfg=cfg(late_fork)");
    println!("cargo:rustc-check-cfg=cfg(live_fork)");
    let mode = std::env::var("KSIP_PARKING_POLICY_MODE").expect("fixture mode required");
    assert!(matches!(mode.as_str(), "allow" | "deny" | "deny-inbound" | "trap-inbound" | "typed-allow" | "typed-deny" | "typed-trap" | "typed-oversize" | "typed-schema" | "typed-reject" | "typed-registration-only" | "typed-mismatch" | "typed-fork-allow" | "typed-fork-deny" | "typed-fork-trap" | "typed-live-allow" | "typed-live-deny" | "typed-live-trap"));
    if mode.starts_with("typed-") { println!("cargo:rustc-cfg=typed_policy"); }
    if mode.starts_with("typed-fork-") || mode.starts_with("typed-live-") { println!("cargo:rustc-cfg=late_fork"); }
    if mode.starts_with("typed-live-") { println!("cargo:rustc-cfg=live_fork"); }
    println!("cargo:rustc-env=KSIP_PARKING_POLICY_MODE={mode}");
}
