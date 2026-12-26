# Experimental TypeScript SDK

This SDK provides ordinary TypeScript types and decision helpers plus an editable synthetic lab policy in `example/policy.ts`. The compiled script registers `globalThis.ksipRoute(request)` and returns a plain decision. Revision and generation are decimal strings so 64-bit values retain their precision. The host validates each proposed decision and owns authorization, protocol state, effects and safe ACK/CANCEL handling. The sample does not authorize arbitrary relays.

Build the compiler image and compile a read-only SDK/source tree using Linux Docker (PowerShell syntax):

```powershell
docker build -t ksip-typescript-sdk:0.1.0 sdks/typescript
New-Item -ItemType Directory -Force .cache/typescript-out | Out-Null
docker run --rm --network none -v "${PWD}/sdks/typescript:/src:ro" -v "${PWD}/.cache/typescript-out:/out" ksip-typescript-sdk:0.1.0
```

The output is `/out/policy.js`, an IIFE with no Node or ESM runtime dependency. Edit `example/policy.ts` and use the helpers in `src/index.ts`; the source mount must contain `tsconfig.json`, `example/` and `src/`. To run the native unit tests:

```powershell
docker run --rm --network none --entrypoint node -v "${PWD}/sdks/typescript:/src:ro" ksip-typescript-sdk:0.1.0 --test /src/tests/policy.test.cjs
```

This compiler emits JavaScript only; it does not package a Wasm component or validate the WIT ABI. Component packaging, sandboxing, quotas, and enforcement of allowed imports require the host adapter and runtime. Native tests alone are not component conformance or production acceptance.
