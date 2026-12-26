# Basic Compose acceptance

Run from the repository root on a Linux Docker host. Supply the existing
validated proxy component at `artifacts/proxy.wasm`. The project Dockerfile
installs the pinned Forge toolchain in its development stage.
The [Asterisk lab](../../lab/asterisk/README.md) describes the SIPp
fixtures and PBX dialplan.

```sh
sh deploy/lab/run-tests.sh --suite basic
```

The wrapper creates a new evidence directory under `artifacts` and
two unique Compose projects. It builds KSIP with Forge 0.2.2 through
the normal multistage Dockerfile. It captures the image ID before each
probe and requires both runs to use the same image. Both PBXs run for
each assignment. The first configuration selects A and the second B.
The network uses a fixed internal subnet for the synthetic trusted peer.
Run this lab serially with any other lab using 172.29.83.0/24.

Each run checks capture readiness, KSIP OPTIONS, successful answer,
busy rejection, cancellation, PCMU echo and signaling on the correct
upstream. The runner verifies the mandatory names and output files,
then the wrapper checks zero calls and channels on each PBX. Logs,
captures, JSON results and JUnit XML stay in the per-target directory.
The wrapper collects service logs before removing only the current
project and returns nonzero for setup, checks, timeout or cleanup failure.

## Running one assignment manually

These commands use the same read-only synthetic configuration and a fresh
capture directory. The probe shares the fixed SIPp address through the
`probe-net` network namespace. No Docker socket is exposed to lab services.

```sh
set -eu
export KSIP_LAB_OUTPUT="$(mktemp -d "$PWD/artifacts/manual-XXXXXXXX")"
export COMPOSE_PROJECT_NAME="ksip-$(basename "$KSIP_LAB_OUTPUT" | tr '[:upper:]' '[:lower:]')"
export LAB_TARGET=a PROXY_CONFIG=proxy.toml KSIP_LAB_SERVER_IMAGE=ksip:plan-basic
trap 'docker compose -f deploy/lab/compose.yaml --profile basic down -v --remove-orphans' EXIT
docker compose -f deploy/lab/compose.yaml --profile basic up -d --build
docker compose -f deploy/lab/compose.yaml run --rm test-runner --suite basic
```

For target B select `LAB_TARGET=b` and `PROXY_CONFIG=proxy-b.toml`.
Use a new directory for every run. The runner refuses stale evidence.
The entry point currently accepts only `basic`. Deferred, cluster,
media relay, reference and fault suites still use their existing dedicated
runners. Direct PBX echo does not establish RTPengine path coverage.
