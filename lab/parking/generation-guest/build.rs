fn main() {
    println!("cargo:rerun-if-env-changed=KSIP_PARKING_POLICY_MODE");
    println!("cargo:rustc-check-cfg=cfg(typed_policy)");
    let mode = std::env::var("KSIP_PARKING_POLICY_MODE").expect("fixture mode required");
    assert!(matches!(mode.as_str(), "allow" | "deny" | "deny-inbound" | "trap-inbound" | "typed-allow" | "typed-deny" | "typed-trap" | "typed-oversize" | "typed-schema" | "typed-reject" | "typed-registration-only" | "typed-mismatch"));
    if mode.starts_with("typed-") { println!("cargo:rustc-cfg=typed_policy"); }
    println!("cargo:rustc-env=KSIP_PARKING_POLICY_MODE={mode}");
}
