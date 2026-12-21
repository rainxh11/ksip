# Build environment for the first slice

Status: provisional, phase 0.

The host toolchain runs inside Linux Docker. The development image pins Rust
1.99.1, the `wasm32-wasip2` and x86-64 musl targets, and Forge v0.2.2.
The Forge release is verified against its architecture-specific SHA-256 digest.
The runtime image uses Alpine and a non-root UID. Dependencies are locked by
Cargo.lock; build commands use `--locked`. Container base images are pinned by
digest. Debian and Alpine packages are not individually snapshot-pinned, so a
byte-for-byte reproducible image is not yet claimed. The musl runtime build is
x86-64 only until more targets are validated.

From a checkout on a Docker host:

```sh
docker build --target dev -t ksip-dev:0.2.2 .
docker run --rm -v "$PWD:/workspace" ksip-dev:0.2.2 forge fmt --all -- --check
docker run --rm -v "$PWD:/workspace" ksip-dev:0.2.2 forge clippy --locked --workspace --all-targets -- -D warnings
docker run --rm -v "$PWD:/workspace" ksip-dev:0.2.2 forge test --locked --workspace
docker build -t ksip:local .
```

Mount `/cache` as a Docker volume to reuse Cargo registry, Forge store and target
artifacts. Do not mount production data or credentials. SDK component builds,
WIT validation and SIPp integration require their own pinned tools and explicit
CI gates; this foundation alone does not satisfy either phase acceptance gate.
