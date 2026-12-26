# Offline release inventory

Use the same immutable candidate for the runtime gate and inventory.
This example declares the proxy and registrar policies mounted by the
public labs. Supply the exact components used by the release under
review. Keep private policy files and their generated evidence in the
private lab. Run these commands from a Linux Docker host at the repository
root with a **new** output directory. The image must already exist.

```sh
set -eu
image=$(docker image inspect --format '{{.Id}}' ksip:replay-admission)
revision=$(git rev-parse '8cbb8dd^{commit}')
out=$(mktemp -d "$PWD/artifacts/release-XXXXXXXX")
cid=$(docker create --network none "$image")
trap 'docker rm "$cid" >/dev/null' EXIT
docker cp "$cid:/usr/local/bin/ksip" "$out/ksip"
docker cp "$cid:/lib/apk/db/installed" "$out/installed"
git show "$revision:Cargo.lock" > "$out/Cargo.lock"
docker run --rm --network none --read-only --cap-drop ALL \
  -v "$PWD/scripts/check_runtime.sh:/check.sh:ro" \
  --entrypoint sh "$image" /check.sh browser-edge
docker run --rm --network none -w /scripts \
  -v "$PWD/scripts:/scripts:ro" -v "$out:/release" \
  -v "$PWD/artifacts/proxy.wasm:/proxy.wasm:ro" \
  -v "$PWD/artifacts/location.wasm:/location.wasm:ro" \
  -e IMG="$image" -e REV="$revision" ksip-dev:0.2.2 sh -ec '
    python3 -B -m unittest test_release_inventory
    for op in generate verify; do
      python3 -B release_inventory.py "$op" --binary /release/ksip \
        --apk-db /release/installed --cargo-lock /release/Cargo.lock \
        --component proxy.wasm=/proxy.wasm --component location.wasm=/location.wasm \
        --image-id "$IMG" --revision "$REV" --manifest /release/inventory.cdx.json
    done
    sha256sum /release/inventory.cdx.json'
```

For independent verification keep the previously approved manifest,
extract the candidate inputs again, and run **verify only**. Running
generate first replaces the expected manifest.

The CycloneDX 1.6 document lists Alpine installed packages with their
declared licenses. Its metadata records hashes for the runtime, package
database, root lockfile and declared components. The lockfile list
includes optional and development dependencies. It cannot establish
which crates were linked into the binary. Image ID and revision are
caller-supplied. A matching manifest establishes consistency with those
inputs. A trusted build attestation, signing key, license review and
release approval remain separate requirements.
