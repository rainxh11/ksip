# Registered UDP phone event lab

This isolated Linux Docker test uses a compiled Rust policy, three local
registrar identities, a synthetic notifier and UDP phone peers. No physical
phone or private service participates. See the [scope and remaining
requirements](../../docs/adr/desk-phone-subscriptions.md).

## Run

From the repository root on a Linux Docker host with the pinned KSIP
development and SDK images, shared cache and offline registry available,
build the guest and release, then run the wire checks.

```sh
set -eu
mkdir -p artifacts
docker run --rm --network none -v "$PWD:/work:ro" -w /work \
  -v "$PWD/artifacts:/out" -v ksip-cache:/cache -v ksip-registry:/cache/cargo \
  -e CARGO_HOME=/cache/cargo -e CARGO_TARGET_DIR=/cache/desk-fixture \
  -e KSIP_DESK_OUTPUT=/out/desk-phone-lab.wasm ksip-rust-sdk:0.1.0 \
  sh lab/desk-phones/build.sh
docker build --build-arg KSIP_FEATURES=browser-edge -t ksip:desk-events .
KSIP_LAB_SERVER_IMAGE=ksip:desk-events sh lab/desk-phones/run.sh
```

The runner extracts the binary by image ID. The test process and all
peers use loopback in a non-root container with no external network.
Each run leaves only image identity, hashes, result markers and exit
status in a fresh directory under `artifacts`. The silent-primary cases need
about 48 seconds. The overall limit is 180 seconds.

## Configuration and checks

The optional `event_peer` setting is an IPv4 socket address inside
`[registrar]`. The [probe](probe.py) supplies the IP and ports at runtime.
It requires `received_udp = true` and disabled guest edits. The probe
defaults to the strict guest profile. For a clock-virtualized C# component,
set `KSIP_TEST_CSHARP_DESK=1` inside the probe container to select
[`csharp-desk`](../../docs/adr/csharp.md#registered-udp-desk-phones).
Omit `event_peer` in the strict profile to disable forwarding. For example,
on an isolated loopback network the registrar section could be

```toml
[registrar]
advertised = "127.0.0.1:5060"
credentials = "users.ha1"
nonce_ttl_seconds = 30
received_udp = true
event_peer = "127.0.0.1:5070"
backup_event_peer = "127.0.0.1:5071"
```

The optional backup must be a distinct private IPv4 tuple. Initial requests
retry once after 408, 500, 503 or 16 seconds of silence, retaining the original
32-second transaction deadline. An early NOTIFY, in-dialog request, or 403
does not trigger failover. Subsequent traffic stays with the selected peer.
A provisional response suppresses the silence timer, but an eligible final
response can still trigger the single retry before the deadline.

The fixture permits Alice and Bob as watch targets and denies Carol.
Only explicit Expires values up to 3600 seconds are accepted. The host
allows 128 watches, at most 16 per source identity, a 32-job policy
queue and 512 transactions including retained responses. Inputs use
single Via and angle-bracket addresses. The sole loose route points to
the advertised registrar. A notifier Contact must be the watched user
at the configured provider. A NOTIFY body is limited to 8192 bytes
and must match the event media type.

The probe exercises BLF dialog status and presence, retransmission,
matched NOTIFY and response delivery, refresh, unsubscribe, early NOTIFY,
expiry of an unresponsive transaction, same-contact REGISTER refresh and
revocation through unregister. It rejects forged sources, trust headers,
wrong tags, unknown dialogs, unsupported events and denied watch targets.
The negative forwarding window is 1.2 seconds per check. The companion
native tests cover transaction timers and header parsing with no sleeps.

The final phase registers Alice with a different advertised port. A second
socket listens at that Contact and attempts to subscribe. Both that attempt
and a request from the right source with the wrong Contact must fail.
The primary and backup send NOTIFY to the registered URI. Only the socket
that authenticated REGISTER may receive it, including after refresh. The
test checks the second socket for leaks after revocation. This models UDP
port translation on loopback. It exercises no external NAT or media path.
