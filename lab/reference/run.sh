#!/bin/sh
set -eu
# Run from repository root on a Docker host. Both suites share one private subnet.
root=$(pwd)
output_root=${KSIP_REFERENCE_OUTPUT_ROOT:-"$root/artifacts"}
case "$output_root" in /*) ;; *) echo 'Absolute output root required' >&2; exit 2;; esac
mkdir -p "$output_root"
out=$(mktemp -d "$output_root/reference-run.XXXXXXXX")
project="ksip-ref-$(printf '%s' "${out##*.}" | tr '[:upper:]' '[:lower:]')"
base="$out/lab/reference/compose.yml"
override="$out/lab/reference/reference.override.yml"
reference_pin="$out/reference-image.override.yml"
candidate_tag="ksip:${project}-candidate"
reference_tag="ksip:${project}-kamailio"
probe_tag="ksip:${project}-probe"
validators_exit=125
reference_exit=125
candidate_exit=125
compare_exit=125
cancel_exit=125
provisional_exit=125
observed_exit=125
diagnosis_exit=not-run
strict_exit=125
migration_exit=125
migration_decision=not-run
approval_id=KSIP-MIGRATION-EARLY-CANCEL-180-2026-12-26
mode=migration
phase=preparing
REFERENCE_OUTPUT="$out/ksip"
export REFERENCE_OUTPUT

cleanup() {
  runner_exit=$?
  trap - EXIT INT TERM
  set +e
  cleanup_exit=0
  docker compose -p "$project" -f "$base" down --remove-orphans > "$out/cleanup.log" 2>&1
  [ "$?" -eq 0 ] || cleanup_exit=1
  # Remove only this run's tags. Shared toolchains and supplied releases are retained.
  for image in "$candidate_tag" "$reference_tag" "$probe_tag"; do
    if docker image inspect "$image" >/dev/null 2>&1; then
      docker image rm "$image" >> "$out/cleanup.log" 2>&1
      [ "$?" -eq 0 ] || cleanup_exit=1
    fi
  done
  if [ "$runner_exit" -eq 0 ] && [ "$cleanup_exit" -ne 0 ]; then runner_exit=1; fi
  strict_status=FAIL
  [ "$compare_exit" -ne 0 ] || strict_status=PASS
  [ "$compare_exit" -ne 125 ] || strict_status=NOT-RUN
  migration_status=FAIL
  [ "$migration_exit" -ne 0 ] || migration_status=PASS
  [ "$migration_exit" -ne 125 ] || migration_status=NOT-RUN
  printf 'phase=%s\nmode=%s\napproval_id=%s\nvalidators=%s\nreference=%s\ncandidate=%s\nstrict_comparison=%s\ncomparison=%s\nstrict_exit=%s\ncancel_gate=%s\nksip_provisional=%s\nobserved_cancel=%s\nearly_cancel_diagnosis=%s\nmigration_acceptance=%s\nmigration_exit=%s\nmigration_decision=%s\ncleanup=%s\nrunner_exit=%s\n' \
    "$phase" "$mode" "$approval_id" "$validators_exit" "$reference_exit" "$candidate_exit" "$strict_status" "$compare_exit" "$strict_exit" "$cancel_exit" "$provisional_exit" "$observed_exit" "$diagnosis_exit" "$migration_status" "$migration_exit" "$migration_decision" "$cleanup_exit" "$runner_exit" > "$out/outcome.txt"
  cat "$out/outcome.txt"
  printf 'artifacts=%s\n' "$out"
  exit "$runner_exit"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
case "$#:${1-}" in
  0:) ;;
  1:--strict) mode=strict ;;
  *) echo 'usage: sh lab/reference/run.sh [--strict]' >&2; exit 2 ;;
esac
mkdir -p "$out/kamailio" "$out/ksip" "$out/lab"
# Freeze both suites' fixtures, configuration and gates before any build or run.
cp -R "$root/lab/reference" "$out/lab/reference"
cp -R "$root/lab/faults" "$out/lab/faults"
printf 'server_requested=%s\ncomponent_requested=%s\n' \
  "${KSIP_REFERENCE_SERVER_IMAGE:-build-from-checkout}" "${KSIP_REFERENCE_COMPONENT:-build-from-checkout}" > "$out/inputs.txt"

if [ -n "${KSIP_REFERENCE_SERVER_IMAGE:-}" ]; then
  case "$KSIP_REFERENCE_SERVER_IMAGE" in
    ksip:?*) ;;
    *) echo 'KSIP_REFERENCE_SERVER_IMAGE must name an existing local ksip:<tag>' >&2; exit 1 ;;
  esac
  candidate_id=$(docker image inspect --format '{{.Id}}' "$KSIP_REFERENCE_SERVER_IMAGE")
else
  phase=candidate-build
  docker build --pull=false -t "$candidate_tag" -f Dockerfile .
  candidate_id=$(docker image inspect --format '{{.Id}}' "$candidate_tag")
fi
printf 'candidate_image=%s\n' "$candidate_id" >> "$out/inputs.txt"
phase=candidate-image-check
# Inspect the actual image without starting its server or using the network.
docker run --rm --pull=never --network none --entrypoint /bin/sh "$candidate_id" -ec '
  test -s /etc/alpine-release
  test "$(id -u)" -ne 0
  test -x /usr/local/bin/ksip
  printf "candidate_user=%s\ncandidate_alpine=%s\n" "$(id -u):$(id -g)" "$(cat /etc/alpine-release)"' >> "$out/inputs.txt"

if [ -n "${KSIP_REFERENCE_COMPONENT:-}" ]; then
  case "$KSIP_REFERENCE_COMPONENT" in
    /*) ;;
    *) echo 'KSIP_REFERENCE_COMPONENT must be an absolute path' >&2; exit 1 ;;
  esac
  [ -f "$KSIP_REFERENCE_COMPONENT" ] && [ -r "$KSIP_REFERENCE_COMPONENT" ] || {
    echo 'KSIP_REFERENCE_COMPONENT must be a readable file' >&2; exit 1;
  }
  cp "$KSIP_REFERENCE_COMPONENT" "$out/proxy.wasm"
else
  phase=toolchain-build
  docker build --pull=false --target dev -t ksip-dev:0.2.2 -f Dockerfile .
  docker build --pull=false -t ksip-rust-sdk:0.1.0 -f sdks/rust/Dockerfile .
fi
sdk_id=$(docker image inspect --format '{{.Id}}' ksip-rust-sdk:0.1.0)
printf 'rust_sdk_image=%s\n' "$sdk_id" >> "$out/inputs.txt"
phase=component
if [ -n "${KSIP_REFERENCE_COMPONENT:-}" ]; then
  docker run --rm --pull=never --network none -v "$out:/output:ro" "$sdk_id" \
    wasm-tools validate --features component-model /output/proxy.wasm
else
  docker run --rm --pull=never -v "$root:/workspace:ro" -v "$out:/output" -w /workspace "$sdk_id" sh -ec '
    CARGO_TARGET_DIR=/tmp/proxy-target forge build --manifest-path sdks/rust/Cargo.toml --locked --release --target wasm32-unknown-unknown --features proxy-lab
    wasm-tools component new /tmp/proxy-target/wasm32-unknown-unknown/release/ksip_rust_router.wasm -o /output/proxy.wasm
    wasm-tools validate --features component-model /output/proxy.wasm'
fi
chmod 444 "$out/proxy.wasm"
component_hash=$(sha256sum "$out/proxy.wasm")
printf 'component_sha256=%s\n' "${component_hash%% *}" >> "$out/inputs.txt"
find "$out/lab" -type f -exec sha256sum {} + > "$out/source-sha256.txt"

# Preserve the package-pinned reference and the original SIPp fixtures.
phase=reference-build
docker build --pull=false -t "$reference_tag" -f "$out/lab/reference/Dockerfile" "$out"
reference_id=$(docker image inspect --format '{{.Id}}' "$reference_tag")
# Capture the package and embedded configuration from the image actually used.
phase=reference-baseline
docker run --rm --pull=never --network none --entrypoint dpkg-query "$reference_id" \
  -W '-f=${Version}\n' kamailio > "$out/reference-package.txt"
docker run --rm --pull=never --network none --entrypoint cat "$reference_id" \
  /etc/kamailio/ksip-reference.cfg > "$out/reference-config.cfg"
# Build the pinned probe exactly once for every role on both sides and all gates.
phase=probe-build
docker build --pull=false -t "$probe_tag" -f "$out/lab/reference/probe.Dockerfile" "$out"
probe_id=$(docker image inspect --format '{{.Id}}' "$probe_tag")
printf 'reference_image=%s\nprobe_image=%s\n' "$reference_id" "$probe_id" >> "$out/inputs.txt"
printf 'services:\n  ksip:\n    image: %s\n' "$reference_id" > "$reference_pin"
REFERENCE_SERVER_IMAGE="$candidate_id"
REFERENCE_PROBE_IMAGE="$probe_id"
REFERENCE_COMPONENT="$out/proxy.wasm"
export REFERENCE_SERVER_IMAGE REFERENCE_PROBE_IMAGE REFERENCE_COMPONENT
cat "$out/inputs.txt"

phase=validators
set +e
docker run --rm --pull=never --network none -v "$out:/artifacts:ro" -w /artifacts/lab/reference --entrypoint python3 "$probe_id" \
  -B -m unittest -v test_cancel_gate test_provisional_gate test_observed_cancel_gate test_early_cancel_difference test_migration_gate > "$out/validators.log" 2>&1
validators_exit=$?
cat "$out/validators.log"
set -e
[ "$validators_exit" -eq 0 ] || exit "$validators_exit"

phase=wire-and-gates
set +e
REFERENCE_OUTPUT="$out/kamailio" docker compose -p "$project" -f "$base" -f "$override" -f "$reference_pin" \
  up --no-build --pull never --abort-on-container-exit --exit-code-from probe > "$out/kamailio/compose.log" 2>&1
reference_exit=$?
cat "$out/kamailio/compose.log"
REFERENCE_OUTPUT="$out/kamailio" docker compose -p "$project" -f "$base" -f "$override" -f "$reference_pin" logs --no-color > "$out/kamailio/containers.log" 2>&1
REFERENCE_OUTPUT="$out/kamailio" docker compose -p "$project" -f "$base" -f "$override" -f "$reference_pin" down --remove-orphans
reference_down_exit=$?
if [ "$reference_down_exit" -ne 0 ]; then exit "$reference_down_exit"; fi
REFERENCE_OUTPUT="$out/ksip" docker compose -p "$project" -f "$base" \
  up --no-build --pull never --abort-on-container-exit --exit-code-from probe > "$out/ksip/compose.log" 2>&1
candidate_exit=$?
cat "$out/ksip/compose.log"
REFERENCE_OUTPUT="$out/ksip" docker compose -p "$project" -f "$base" logs --no-color > "$out/ksip/containers.log" 2>&1
REFERENCE_OUTPUT="$out/ksip" docker compose -p "$project" -f "$base" down --remove-orphans
candidate_down_exit=$?
if [ "$candidate_down_exit" -ne 0 ]; then exit "$candidate_down_exit"; fi

gate() {
  docker run --rm --pull=never --network none -v "$out:/artifacts:ro" -v "$out/lab/reference:/lab-reference:ro" \
    -w /lab-reference --entrypoint python3 "$probe_id" -B "$@"
}
gate compare.py > "$out/compare.log" 2>&1
compare_exit=$?
cat "$out/compare.log"
gate cancel_gate.py > "$out/cancel-gate.log" 2>&1
cancel_exit=$?
cat "$out/cancel-gate.log"
gate provisional_gate.py /artifacts/ksip > "$out/provisional-gate.log" 2>&1
provisional_exit=$?
cat "$out/provisional-gate.log"
gate observed_cancel_gate.py > "$out/observed-cancel-gate.log" 2>&1
observed_exit=$?
cat "$out/observed-cancel-gate.log"
if [ "$compare_exit" -eq 1 ]; then
  # Retain the unchanged diagnosis independently from the migration decision.
  gate early_cancel_difference.py /artifacts > "$out/early-cancel-diagnosis.log" 2>&1
  diagnosis_exit=$?
  cat "$out/early-cancel-diagnosis.log"
fi
strict_exit=1
if [ "$reference_exit" -eq 0 ] && [ "$candidate_exit" -eq 0 ] && [ "$compare_exit" -eq 0 ] && [ "$cancel_exit" -eq 0 ] && [ "$provisional_exit" -eq 0 ] && [ "$observed_exit" -eq 0 ]; then
  strict_exit=0
fi
diagnosis_json=null
[ "$diagnosis_exit" = not-run ] || diagnosis_json="$diagnosis_exit"
printf '{"approval_id":"%s","validators":%s,"reference":%s,"candidate":%s,"comparison":%s,"cancel_gate":%s,"ksip_provisional":%s,"observed_cancel":%s,"early_cancel_diagnosis":%s}\n' \
  "$approval_id" "$validators_exit" "$reference_exit" "$candidate_exit" "$compare_exit" "$cancel_exit" "$provisional_exit" "$observed_exit" "$diagnosis_json" > "$out/migration-input.json"
phase=migration-decision
gate migration_gate.py /artifacts > "$out/migration-gate.log" 2>&1
migration_exit=$?
cat "$out/migration-gate.log"
migration_decision=rejected
if [ "$migration_exit" -eq 0 ]; then
  migration_decision=strict-match
  [ "$compare_exit" -eq 0 ] || migration_decision=approved-early-cancel
fi
set -e
phase=complete
if [ "$mode" = strict ] && [ "$strict_exit" -ne 0 ]; then exit "$strict_exit"; fi
exit "$migration_exit"
