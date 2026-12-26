fn main() {
    println!("cargo:rerun-if-env-changed=KSIP_PARKING_POLICY_MODE");
    let mode = std::env::var("KSIP_PARKING_POLICY_MODE").expect("fixture mode required");
    assert!(matches!(mode.as_str(), "allow" | "deny"));
    println!("cargo:rustc-env=KSIP_PARKING_POLICY_MODE={mode}");
}
