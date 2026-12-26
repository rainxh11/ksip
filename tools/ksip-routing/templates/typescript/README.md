# KSIP TypeScript routing

Edit `example/policy.ts` and its tests, then run this command from this directory with Linux/amd64 Docker and BuildKit.

```sh
docker build --output type=local,dest=out .
```

Load `out/policy.wasm` in the KSIP strict routing profile. Keep the QuickJS license with distributed components. KSIP owns transport, authentication and SIP state. To actually send requests, grant the matching destination in the native proxy configuration. The fixture only selects one synthetic URI. Replace the example addresses and matching assertions together before use.

The Docker build compiles TypeScript to JavaScript, bundles its bytecode inside a private QuickJS runtime and snapshots its initialization before packaging the router WIT component. Top-level policy code runs at build time without external capabilities. Use synchronous decisions only. The guest receives request metadata with revision and generation as decimal strings. Headers, body, timers and networking are unavailable in this version. Each call starts from the same snapshot. Store no state between calls.
