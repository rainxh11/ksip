# Isolated re-INVITE target refresh lab

This test uses a real Asterisk 20.22.0 target, SIPp, and a packaged KSIP image. It occupies the internal `172.29.83.0/24` network and must not run concurrently with the Asterisk or lifecycle labs using that subnet. Build the current Rust proxy guest `artifacts/proxy.wasm` as documented in `sdks/rust/README.md`; build `ksip:lab` from the intended checkout before running. From the repository root on a Linux Docker host:

```sh
sh lab/refresh/run.sh
# To test a separately built review image:
KSIP_REFRESH_IMAGE=ksip:review-3b4a8b4 sh lab/refresh/run.sh
```

The script preserves synthetic packet capture and logs under ignored `artifacts/refresh/`, and captures container logs and removes the isolated network on exit. The scenario requires SIPp to complete INVITE/200/ACK, a mid-call SDP re-INVITE with Contact and route set, its 200/ACK, and BYE/200. The probe checks the same signaling order in the target-side capture, SDP and Contact, one downstream branch for each captured request, distinct INVITE transaction branches and the same selected Asterisk address. It fails on timeout or any missing assertion; it does not establish media, alternate targets or production readiness.

The initial run against `62cc6f5` did not pass: the re-INVITE reached Asterisk and Asterisk returned 200, but the 200 did not reach SIPp. Asterisk's valid response Contact had no user part. A subsequent isolated run using `ksip:review-3b4a8b4` (image ID `238563f800b0`) completed the full SIPp call and capture assertions with exit code 0. This is a single synthetic signaling scenario; it does not prove media or production readiness.
