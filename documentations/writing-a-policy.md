[KSIP](../README.md) / **Write a policy** / [API](routing-api.md) / [Route comparison](kamailio-comparison.md) / [Module map](module-map.md)

# Write, build and load a routing policy

To route a call with KSIP, generate a project with `ksip-routing`, edit
its routing function, build `policy.wasm` with Docker and load the
component in the Rust host. The starter sends only INVITEs for extension
100 at the configured lab domain to the PBX.

Test the routing function directly first. Then check the compiled
component and the SIP messages it produces with the host.

Use a POSIX shell with Linux/amd64 Docker and BuildKit. The commands assume
you start at the repository root. Node.js 20+ runs the project generator.
The generated Dockerfile provides the language toolchain. The first build
needs network access for pinned toolchains and dependencies.

## Generate a project

Choose **one** of these commands for `ksip-routing@0.1.0`.
The [npm registry metadata](https://registry.npmjs.org/ksip-routing/0.1.0)
lists the published package and its integrity digest.
To use a specific checkout, skip to the
[next section](#build-the-generator-from-source).

```sh
npx ksip-routing@0.1.0 --sdk rust my-router
npx ksip-routing@0.1.0 --sdk go my-router
npx ksip-routing@0.1.0 --sdk csharp my-router
npx ksip-routing@0.1.0 --sdk typescript my-router
npx ksip-routing@0.1.0 --sdk dart my-router
```

Use `--list` to check available SDKs, `--help` for options, and `--version`
to record the generator version. The aliases are `golang`, `cs` and `ts`.
Without a destination the CLI uses `ksip-routing-<sdk>`. An explicit
`--out projects/my-router` requires an existing `projects` directory.

Use a trusted directory with no concurrent writers. The generator refuses
an existing destination, parent traversal and symlink parents. Node can
print an experimental WASI warning. This WASI program writes project files
in the current directory. Its permissions are unrelated to SIP guest grants.

## Build the generator from source

This path uses the [local package](../tools/ksip-routing/README.md) and
does not require an npm publication. Start in a clean checkout with no
`my-router` directory.

```sh
docker build --target dev -t ksip-dev:0.2.2 .
docker build -f tools/ksip-routing/Dockerfile --output type=local,dest=artifacts/ksip-routing .
npx --yes --package=./artifacts/ksip-routing/ksip-routing-0.1.0.tgz ksip-routing --sdk rust my-router
```

For a container-only generator, **replace the last command** with this one.
It mounts just the package and a new output directory. The resulting project
is under `artifacts/projects/my-router`. Adjust subsequent paths accordingly.

```sh
mkdir -p artifacts/projects
docker run --rm --network none -e npm_config_offline=true \
  -v "$PWD/artifacts/ksip-routing:/pkg:ro" -v "$PWD/artifacts/projects:/projects" \
  -w /projects node:22.14.0-alpine3.21@sha256:9bef0ef1e268f60627da9ba7d7605e8831d5b56ad07487d24d1aa386336d1944 \
  npx --yes --package=/pkg/ksip-routing-0.1.0.tgz ksip-routing --sdk rust my-router
```

## Find the code that decides

| SDK | Edit in the generated project | Update these checks | Runtime |
| --- | --- | --- | --- |
| [Rust](../tools/ksip-routing/templates/rust/src/lib.rs) | `src/lib.rs` | Inline `#[cfg(test)]` module | Strict |
| [Go](../tools/ksip-routing/templates/go/policy/policy.go) | `policy/policy.go` | `policy/policy_test.go` | Strict, TinyGo component |
| [C#](../tools/ksip-routing/templates/csharp/Policy/Policy.cs) | `Policy/Policy.cs` | `Tests/Program.cs` | Experimental `csharp-proxy` |
| [TypeScript](../sdks/typescript/example/policy.ts) | `example/policy.ts` | `tests/policy.test.cjs` | Pre-alpha experimental, strict |
| [Dart](../sdks/dart/example/policy.dart) | `example/policy.dart` | `test/policy_test.dart` | Pre-alpha experimental, strict |

Keep the WIT and adapter files together. The Rust, Go and C# starters
pass the method and entire request URI into an ordinary function.
TypeScript and Dart take a request object. They run synchronously in a
bundled QuickJS engine. Keep top-level initialization deterministic and
avoid dependencies that require networks, files, timers or an event loop.

## Add a second route safely

Try a change that keeps a useful denial test. Let extension **110** use
the serial group and keep 101 forbidden. In `my-router/src/lib.rs` add this
arm to `match (method, uri)` before the catch-all case.

```rust
("INVITE", "sip:110@sip.lab.invalid") => Decision::Relay("sip:110@serial.invalid"),
```

Add a test in the existing `tests` module next to the original test.

```rust
#[test]
fn only_the_exact_backup_queue_selects_the_group() {
    assert_eq!(
        route("INVITE", "sip:110@sip.lab.invalid"),
        Decision::Relay("sip:110@serial.invalid")
    );
    for uri in [
        "sip:110@sip.lab.invalid.evil",
        "sip:110@sip.lab.invalid;transport=udp",
        "sip:0110@sip.lab.invalid",
    ] {
        assert_eq!(route("INVITE", uri), Decision::Reply(405, "Method Not Allowed"));
    }
}
```

The stock starter uses 405 for its default rejection. A more descriptive
dial plan can separate unknown extensions (404), forbidden calls (403) and
unsupported methods (405). Change expectations with the policy. See the
[expanded four-language example](kamailio-comparison.md) for full listings.

Keep the original user in the returned target. The host checks it against
the admitted request. Avoid stitching a destination together from arbitrary
header text. A URI ending in `serial.invalid` only works when the host
authorizes that group.

## Build the component

Run this from the checkout root after generating `my-router`.

```sh
(cd my-router && docker build --output type=local,dest=out .)
```

The build runs starter tests and exports `my-router/out/policy.wasm`.
Distribute the QuickJS license with the JavaScript-based components.
For an unmodified starter, follow the [Wasmtime checks](../docs/routing-starters.md).
That harness makes assertions about the **original** policy. A new dial
plan needs its own matching positive and negative cases.

A successful component build answers one question about tooling. Also
check that the actual runtime can instantiate the component, initialize it
with the intended schema, reject unauthorized actions and handle another
request after a failed invocation.

## Load the policy locally

Use the published server and the [two-target configuration](../config/proxy-group.toml)
for the Rust example. This command mounts both files read-only and starts
an isolated server without any connected callers or PBXs.

```sh
docker pull rainxh11/ksip:0.1.0
docker run --rm --read-only --network none -e NO_COLOR=1 \
  -v "$PWD/config/proxy-group.toml:/lab/server.toml:ro" \
  -v "$PWD/my-router/out/policy.wasm:/lab/router.wasm:ro" \
  rainxh11/ksip:0.1.0 --config /lab/server.toml
```

Look for the UDP listener on port 5060. Stop with Ctrl+C. For C# change
the **source** of the first mount to
`$PWD/lab/csharp/proxy-asterisk.toml`. The strict host rejects the clock
imports required by the C# runtime. Do not enable general WASI access.

The TOML component name is relative to the config directory inside the
container. Mount a regular file named `router.wasm` there. The
[application schema](../config/application.schema.json) determines what
the guest receives. Worker counts, trust rules and upstream addresses
stay with the host. The [local routing fixture](../config/lab.toml) has
no proxy grants, so it cannot substitute for the group configuration.

## Make a call through two PBXs

First establish a baseline with the repository's own Rust proxy fixture.
It covers more extensions than the starter. The following commands build
the fixture and run the [Asterisk lab](../lab/asterisk/README.md) using
the published image above. Reserve `172.29.83.0/24` for this isolated
lab. Do not run another copy on that subnet at the same time.

```sh
export KSIP_ASTERISK_IMAGE=rainxh11/ksip:0.1.0
docker build --target dev -t ksip-dev:0.2.2 .
docker build -f sdks/rust/Dockerfile -t ksip-rust-sdk:0.1.0 .
docker run --rm -v "$PWD:/workspace" -v ksip-cache:/cache ksip-rust-sdk:0.1.0 sh sdks/rust/build.sh
sh lab/asterisk/run.sh
sh lab/asterisk/run-group.sh
```

The first script selects A and B in separate runs and checks 100, 101 and
102. The group script calls 110. Inspect `artifacts/asterisk/group/` for
the order of A's 503, the ACK, the new branch to B and BYE on the answered
dialog. A retransmission of A's branch is a different observation from
starting a second logical call.

To exercise **your edited 110 policy**, use the same group probe with
an override for the component mount. Run after the baseline has stopped.
This reuses the group output directory, so preserve the baseline first if
you need both sets of captures. The override leaves `artifacts/proxy.wasm`
untouched. This version assumes the strict Rust or Go profile.

```sh
export LAB_TARGET=group PROXY_CONFIG=proxy-group.toml
docker compose -p ksip-my-route -f lab/asterisk/compose.yml -f - up \
  --build --abort-on-container-exit --exit-code-from probe <<'YAML'
services:
  ksip:
    volumes:
      - ../../my-router/out/policy.wasm:/lab/router.wasm:ro
YAML
docker compose -p ksip-my-route -f lab/asterisk/compose.yml down --volumes
unset LAB_TARGET PROXY_CONFIG KSIP_ASTERISK_IMAGE
```

Compose resolves the relative path from the first Compose file. Only
the mount at `/lab/router.wasm` changes. A stock starter will deny 110,
so a failing probe in that case is expected. Keep test networks private
and use synthetic calls. A fixed UDP tuple is a lab admission rule.

## Compare the repository SDK fixtures

To exercise the ABI without a PBX, keep the Rust fixture and development
images from the preceding steps and build the Go fixture. The following
commands use the SDK examples in the checkout. They leave your generated
`my-router` project alone.

```sh
docker build -f sdks/go/Dockerfile -t ksip-go-sdk:0.1 .
docker run --rm -v "$PWD:/work" ksip-go-sdk:0.1
docker run --rm -v "$PWD:/workspace" -v ksip-cache:/cache ksip-dev:0.2.2 \
  forge run --locked -p ksip-runtime --bin conformance -- artifacts/rust.wasm artifacts/go.wasm
docker compose -f lab/routing/compose.yml up --build --abort-on-container-exit --exit-code-from probe
docker compose -f lab/routing/compose.yml down --volumes
```

The [conformance runner](../crates/runtime/src/bin/conformance.rs) invokes
both components. The [UDP routing lab](../lab/routing/README.md) sends
traffic to the server, including intentional traps and loop interruption.
Keep these diagnostic binaries out of deployments. See the separate
[C# checks](../lab/csharp/README.md) for the restricted clock and proxy
profiles.

## Diagnose the boundary that failed

| Symptom | Check first |
| --- | --- |
| Generator refuses the directory | Use a fresh relative destination under an existing, trusted parent |
| Compiler succeeds, component fails to link | Inspect the WIT package, world, imports and C# profile. Check that the exported file is a component |
| Health works but the policy never runs | `sip:health@localhost` is native. Send a supported event through the configured profile |
| Unit test returns a relay, no PBX gets a packet | Verify exact ingress IP **and port**, local domain, numeric user, target domain and group grant |
| Backup never rings | Confirm an explicit 503 arrived from the primary before cancelling. Silence does not authorize retry |
| New policy seems ignored | A file replacement alone does not activate a generation. Restart the isolated lab or use the [signed lifecycle profile](../lab/lifecycle/README.md) where supported |

For server development, use the same pinned development image and run
these checks sequentially with the shared cache.

```sh
docker run --rm -v "$PWD:/workspace" -v ksip-cache:/cache ksip-dev:0.2.2 sh -ec '
  forge fmt --all -- --check
  forge clippy --locked --workspace --all-targets -- -D warnings
  forge test --locked --workspace'
```

Next read the [API contract](routing-api.md) for exact limits or the
[module map](module-map.md) to plan a migration.
