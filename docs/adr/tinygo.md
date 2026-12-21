# TinyGo phase 0 component spike

Status: provisional feasibility decision; not production readiness.

Use TinyGo 0.39.0, Go 1.25.0, `wit-bindgen-go` v0.7.0,
`go.bytecodealliance.org/cm` v0.3.0 and wasm-tools 1.240.0. The Linux image
digests and wasm-tools archive SHA-256 are pinned in `sdks/go/Dockerfile`.
The example and build commands are in `sdks/go/README.md`.

The proposed anonymous nested `result<http-response, host-error>` generated
incompatible Go generic shape types in two generated packages with v0.7.0.
The working WIT uses an equivalent named `http-outcome` variant with success
and failure cases. The blueprint remains unchanged. Revisit this contract
revision and the unmaintained Go generator before stabilizing the WIT API.

TinyGo's wasip2 target requires CLI environment imports even for this small
guest. The spike instead uses `wasm-unknown`, embeds the WIT and componentizes
with wasm-tools. Its only component imports are the KSIP types and host
interfaces, with request-metadata as the sole host operation; it imports no
WASI. The guest supplies `cabi_realloc` by calling the pinned TinyGo internal
runtime allocator, matching the compiler's own wasip2 allocator wrapper. This
is compiler-version-coupled and must be reviewed on upgrades. `wasm-unknown`
uses a leaking allocator: bound guest memory and use fresh disposable stores;
do not assume safe long-lived pooling. Exports explicitly drop the generated
borrowed resource handle at callback exit; trap disposal is the host's duty.

The example policy has no network or SIP side effects; it returns a staged
reply. Test-only trap injection requires the `ksip_test` build tag. Native
mock tests cover method dispatch and host-error propagation, not the ABI.
Actual Wasmtime conformance must independently demonstrate initialization,
request handling, borrowed resources, errors, traps and recovery. Quotas,
resource exhaustion and long-running workloads remain separate gates.
