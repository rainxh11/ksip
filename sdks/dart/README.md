# Experimental Dart routing SDK

An editable synchronous Dart policy lives in `example/policy.dart`; the entry point is `example/main.dart`. It registers `globalThis.ksipRoute(request)` and returns a plain decision object. Revision and generation remain decimal strings. The native host must validate every decision and enforce relay authorization, protocol state, execution limits and safe ACK/CANCEL handling. The example only selects a synthetic lab target.

From the repository root in PowerShell, build and compile inside Linux Docker:

```powershell
docker build -t ksip-dart-sdk:0.1.0 sdks/dart
New-Item -ItemType Directory -Force .cache/dart-sdk-check | Out-Null
docker run --rm -v "${PWD}/sdks/dart:/src:ro" -v "${PWD}/.cache/dart-sdk-check:/out" ksip-dart-sdk:0.1.0
```

The complete source tree is mounted at `/src`, read-only. Output is `/out/policy.js`. The image pins Dart 3.10.7 by digest and installs the locked, empty third-party dependency set. SDK and policy use relative imports, so compiling does not write to the source mount. To run checks:

```powershell
docker run --rm --entrypoint dart ksip-dart-sdk:0.1.0 analyze
docker run --rm --entrypoint dart ksip-dart-sdk:0.1.0 run test/policy_test.dart
docker run --rm -v "${PWD}/sdks/dart/test:/test:ro" -v "${PWD}/.cache/dart-sdk-check:/out:ro" --entrypoint node node:22.14.0-alpine3.21 /test/bridge_test.cjs
```

## Build a loadable component

The commands above produce intermediate JavaScript. To compile your local changes all the way to `policy.wasm`, stage a fresh directory from the repository root using Linux Docker and PowerShell.

```powershell
docker build --target dev -t ksip-dev:0.2.2 .
New-Item -ItemType Directory .cache/stage-dart -ErrorAction Stop | Out-Null
docker run --rm --network none -v "${PWD}:/repo:ro" -v "${PWD}/.cache/stage-dart:/out" ksip-dev:0.2.2 sh /repo/sdks/js-component/stage.sh /repo /out dart
docker build --output type=local,dest=artifacts/dart .cache/stage-dart
```

The [routing CLI](../../tools/ksip-routing/README.md) bundles the same starter. Use `artifacts/dart/policy.wasm` with the strict host and retain the accompanying QuickJS license. The [guest adapter](../../docs/adr/js-routing.md) supports synchronous request metadata and decisions. It has no host network, file or timer access. The sample addresses are synthetic. Update policy tests together with any routing changes.
