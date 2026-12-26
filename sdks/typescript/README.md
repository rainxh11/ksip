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

## Build a loadable component

The commands above produce intermediate JavaScript. To compile your local changes all the way to `policy.wasm`, stage a fresh directory from the repository root using Linux Docker and PowerShell.

```powershell
docker build --target dev -t ksip-dev:0.2.2 .
New-Item -ItemType Directory .cache/stage-typescript -ErrorAction Stop | Out-Null
docker run --rm --network none -v "${PWD}:/repo:ro" -v "${PWD}/.cache/stage-typescript:/out" ksip-dev:0.2.2 sh /repo/sdks/js-component/stage.sh /repo /out typescript
docker build --output type=local,dest=artifacts/typescript .cache/stage-typescript
```

The [routing CLI](../../tools/ksip-routing/README.md) bundles the same starter. Use `artifacts/typescript/policy.wasm` with the strict host and retain the accompanying QuickJS license. The [guest adapter](../../docs/adr/js-routing.md) supports synchronous request metadata and decisions. It has no host network, file or timer access. The sample addresses are synthetic. Update policy tests together with any routing changes.
