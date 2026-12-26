#!/bin/sh
set -eu
# Run from repository root on a Docker host. Both suites share one private subnet.
root=$(pwd)
mkdir -p "$root/artifacts"
out=$(mktemp -d "$root/artifacts/reference-run.XXXXXXXX")
project="ksip-ref-$(printf '%s' "${out##*.}" | tr '[:upper:]' '[:lower:]')"
base="lab/reference/compose.yml"
override="lab/reference/reference.override.yml"
cleanup() {
  REFERENCE_OUTPUT="$out/ksip" docker compose -p "$project" -f "$base" down --remove-orphans >/dev/null 2>&1 || :
}
trap cleanup EXIT INT TERM
mkdir -p "$out/kamailio" "$out/ksip"
docker build -t ksip:reference-lab -f Dockerfile .
docker build --target dev -t ksip-dev:0.2.2 -f Dockerfile .
docker build -t ksip-rust-sdk:0.1.0 -f sdks/rust/Dockerfile .
docker run --rm --network none -v "$root/lab/reference:/lab-reference:ro" -w /lab-reference --entrypoint python3 ksip-rust-sdk:0.1.0 -B -m unittest -v test_cancel_gate test_provisional_gate test_observed_cancel_gate test_early_cancel_difference
docker run --rm -v "$root:/workspace:ro" -v "$out:/output" -w /workspace ksip-rust-sdk:0.1.0 sh -c '
  CARGO_TARGET_DIR=/tmp/proxy-target forge build --manifest-path sdks/rust/Cargo.toml --locked --release --target wasm32-unknown-unknown --features proxy-lab &&
  wasm-tools component new /tmp/proxy-target/wasm32-unknown-unknown/release/ksip_rust_router.wasm -o /output/proxy.wasm &&
  wasm-tools validate --features component-model /output/proxy.wasm'
REFERENCE_COMPONENT="$out/proxy.wasm"
export REFERENCE_COMPONENT
set +e
REFERENCE_OUTPUT="$out/kamailio" docker compose -p "$project" -f "$base" -f "$override" up --build --abort-on-container-exit --exit-code-from probe
reference_exit=$?
REFERENCE_OUTPUT="$out/kamailio" docker compose -p "$project" -f "$base" -f "$override" down --remove-orphans
REFERENCE_OUTPUT="$out/ksip" docker compose -p "$project" -f "$base" up --build --abort-on-container-exit --exit-code-from probe
candidate_exit=$?
REFERENCE_OUTPUT="$out/ksip" docker compose -p "$project" -f "$base" down --remove-orphans
docker run --rm -v "$out:/artifacts:ro" -v "$root/lab/reference/compare.py:/compare.py:ro" --entrypoint python3 "${project}-probe" /compare.py
compare_exit=$?
docker run --rm -v "$out:/artifacts:ro" -v "$root/lab/reference/cancel_gate.py:/cancel_gate.py:ro" --entrypoint python3 "${project}-probe" /cancel_gate.py
cancel_exit=$?
docker run --rm -v "$out:/artifacts:ro" -v "$root/lab/reference:/lab-reference:ro" -w /lab-reference --entrypoint python3 "${project}-probe" -B provisional_gate.py /artifacts/ksip
provisional_exit=$?
docker run --rm -v "$out:/artifacts:ro" -v "$root/lab/reference:/lab-reference:ro" -w /lab-reference --entrypoint python3 "${project}-probe" -B observed_cancel_gate.py
observed_exit=$?
if [ "$compare_exit" -eq 1 ]; then
    # This diagnosis cannot substitute for the strict comparison below.
    docker run --rm --network none -v "$out:/artifacts:ro" -v "$root/lab/reference:/lab-reference:ro" -w /lab-reference --entrypoint python3 "${project}-probe" -B early_cancel_difference.py /artifacts
    printf 'early_cancel_diagnosis=%s\n' "$?"
fi
set -e
printf 'reference=%s candidate=%s comparison=%s cancel_gate=%s ksip_provisional=%s observed_cancel=%s\nartifacts=%s\n' "$reference_exit" "$candidate_exit" "$compare_exit" "$cancel_exit" "$provisional_exit" "$observed_exit" "$out"
[ "$reference_exit" -eq 0 ] && [ "$candidate_exit" -eq 0 ] && [ "$compare_exit" -eq 0 ] && [ "$cancel_exit" -eq 0 ] && [ "$provisional_exit" -eq 0 ] && [ "$observed_exit" -eq 0 ]
