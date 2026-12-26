# KSIP release acceptance

The Linux host entry point runs one suite or all six release gates sequentially.
It gives each suite a new evidence directory and a 30-minute deadline.
Each invocation records the release image ID, per-suite exit codes and
a final status. A failing suite stops the run. Read the status file as
well as the scenario output because cleanup errors also fail a run.
Do not edit the checkout while it is running. Some networks have fixed
addresses. In particular, fault and reference both use 172.29.84.0/24.

| Suite | Required evidence |
|---|---|
| basic | SIPp and captured upstream signaling with Asterisk A, then B |
| media | NG readiness, SIPp, bidirectional RTP, refresh isolation and relay cleanup |
| deferred | Reload, resume, late and live branches, devices, push outcomes, journal recovery, churn and typed decisions |
| cluster | Real two-process calls, owner failure, restart upgrade and rollback using distinct binaries |
| reference | Kamailio comparison, strict result and the separate approved migration decision |
| fault | Real UDP retransmission, cancellation, race and timeout against controlled peers |

Supply the existing [proxy](../../lab/asterisk/README.md) and
[location](../../lab/registrar-nat/README.md) components in
`artifacts/proxy.wasm` and `artifacts/location.wasm`. The cluster suite
requires a distinct, compatible earlier release. Build the parking
generations with the pinned SDK, then run the host wrapper from the
repository root. The SDK and development images and offline registry
must already exist. Use tags for the releases actually under review.

```sh
set -eu
mkdir -p artifacts
export KSIP_LAB_GENERATIONS=$(mktemp -d "$PWD/artifacts/generations-XXXXXXXX")
docker run --rm --network none -v "$PWD:/work:ro" -w /work \
  -v "$KSIP_LAB_GENERATIONS:/out" -v ksip-cache:/cache -v ksip-registry:/cache/cargo \
  -e CARGO_HOME=/cache/cargo -e CARGO_TARGET_DIR=/cache/forge-target \
  -e KSIP_PARKING_GENERATION_OUTPUT=/out ksip-rust-sdk:0.1.0 \
  sh lab/parking/build-generations.sh
export KSIP_LAB_SERVER_IMAGE=ksip:replay-admission
export KSIP_LAB_OLD_SERVER_IMAGE=ksip:outbound-f882fe3
sh deploy/lab/run-tests.sh --suite all
```

Replace `all` with a suite name for a focused check. If no server tag
is supplied the wrapper builds one temporary browser-edge image using
the multistage Dockerfile and removes its tag at the end. The original
profile-specific labs remain available. The cluster and deferred gates
use loopback-only Docker containers with the real extracted server,
while the other suites use Compose. This command does not exercise the
private mobile application, production service failover across machines
or the separate instrumented Forge race fixtures.

## REST and database adapters

Run `sh deploy/lab/run-tests.sh --suite services` separately with
`artifacts/services.wasm` and the same release. Reserve 172.29.89.0/24.
This opt-in suite uses the [named-service fixtures](../../lab/services/README.md).
It verifies allow and deny decisions, read-only roles and HTTP 503 responses
during actual PostgreSQL and MariaDB outages. It then restores both databases,
resets adapter counters and requires all 12 SIP checks, service evidence,
a packet capture and a JUnit report. The test removes its project, data
volumes and temporary probe image. The SQL clients run in fixed adapters.
The guest has no database credentials or ambient network access.

## Low-rate SIPp baseline

Run `sh deploy/lab/run-tests.sh --suite load` separately. The six release
gates in `all` exclude this opt-in timing run. Supply the same proxy component
and candidate as for basic and reserve the same subnet. SIPp places three
batches of 60 answered calls at one call per second through KSIP to Asterisk A.
Each batch must complete all calls. The PBX must process 180 calls and
finish with no channels or calls. Per-batch JSON reports nearest-rank p50,
p95 and p99 milliseconds between the first transmitted INVITE and first
matching 200 at SIPp. The probe rejects missing pairs, foreign batch IDs
and negative intervals. Compare like-for-like runs on an idle host.
Resource snapshots before and after each batch do not measure peak usage.
This short run does not establish maximum throughput or long-term stability.

## Basic Compose acceptance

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
The Compose test-runner container handles basic traffic. Use the host
wrapper for the complete set of suites, including the RTPengine checks.
