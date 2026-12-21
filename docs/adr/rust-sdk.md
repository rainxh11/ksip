# Phase-zero Rust guest and SDK

Status: accepted for the phase-zero spike, not a production routing API.

The Rust sample uses pinned `wit-bindgen` 0.49.0 and the repository's WIT world,
compiled with Rust 1.99.1 and Forge 0.2.2 to `wasm32-unknown-unknown`, then componentized with wasm-tools 1.240.0. The inspected component imports only the two KSIP interfaces and no WASI interfaces. A minimal
`Request` trait separates ordinary Rust routing from the generated host binding;
native mocks test policy and error propagation. The host must validate every
returned decision and enforce the full capability and execution boundary.

The fixture rejects state schema zero as invalid input and enables a deliberately
trapping `TRAP` method through a build-only test feature. Ordinary builds leave
that feature disabled. This validation is a spike convention, not a complete
configuration or state compatibility policy. `on-event` currently returns
`continue-native`; no persistence, state, external effects, capabilities, or
SIP transaction semantics are implemented here. Native mock tests cannot prove
ABI behavior; real Wasmtime conformance and import inspection are separate gates.
