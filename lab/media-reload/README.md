# Established media across signed routing reload

This lab combines the fixed UDP/PCMU media topology from `lab/media` with the
operator-signed routing deployment format from `lab/lifecycle`. Asterisk and
RTPengine remain real isolated services. The internal `172.29.92.0/24` network
publishes no host ports. Do not run it concurrently with another lab using this
same subnet.

Build the release server and actual `artifacts/proxy.wasm` and
`artifacts/phase5-deny.wasm` using the repository's Linux Docker/Forge workflow.
From the repository root, on a Linux Docker host:

```sh
KSIP_MEDIA_RELOAD_SERVER_IMAGE=ksip:reviewed-candidate sh lab/media-reload/run.sh
```

Set `KSIP_MEDIA_RELOAD_RECOVERY=1` to repeat these checks with the
[durable relay journal](../../docs/adr/rtpengine.md#durable-relay-reservations)
enabled. The overlay creates an empty private volume owned by the non-root
server. The runner requires a startup audit showing zero retained reservations,
checks that the snapshot exists, and fails on a journal error. The server
must keep the same process throughout the call. For an actual process
restart use the [separate crash lab](../media-restart/README.md).

The runner never builds or retags the server. It builds only the existing pinned
media/signer tool Dockerfiles unless `KSIP_MEDIA_RELOAD_SKIP_BUILD=1`. Prebuilt
tools can be selected explicitly for an offline run:

```sh
KSIP_MEDIA_RELOAD_SERVER_IMAGE=ksip:reviewed-candidate \
KSIP_MEDIA_RELOAD_SKIP_BUILD=1 \
KSIP_MEDIA_RELOAD_TOOL_IMAGE=ksip-media-reload-tools:0.2.2 \
KSIP_MEDIA_RELOAD_SIGNER_IMAGE=ksip-media-reload-signer:0.2.2 \
sh lab/media-reload/run.sh
```

The media images default to `ksip-rtpengine:mr26.1.1.9` and
`ksip-media-asterisk:20.22.0`; override them with
`KSIP_MEDIA_RELOAD_RTPENGINE_IMAGE` and `KSIP_MEDIA_RELOAD_ASTERISK_IMAGE`.
Startup uses `--pull never`. The runner builds tool images only in the explicit build step.

The default Compose project is `ksip-media-reload-lab`; set
`KSIP_MEDIA_RELOAD_PROJECT` to use an unused project name. Existing containers in
the selected project cause a failure before cleanup is installed. The same
check covers networks and volumes. Each run creates a fresh directory under
`artifacts/media-reload/`. The Docker daemon must see the workspace at the
same absolute path as the CLI.

The signer generates an ephemeral ED25519 key on a private project volume. Only
its public key, components, configuration and signed manifest enter the shared
deployment volume, mounted read-only by the non-root server. The private key is
never mounted in KSIP, the probe or a capture container. All project volumes are
removed by the runner's exit trap, which saves container logs and channel state
and stops the specific detached probe before removing the isolated project.

The probe and runner coordinate through atomic JSON barriers under `/artifacts`:

| Barrier | Producer | Required preceding evidence |
|---|---|---|
| `initial-generation.json` | runner | bootstrap allow generation 1 |
| `active-call.json` | probe | real call, ACK, echo and live relay query |
| `denial-applied.json` | runner | signed deny generation 2 activated audit |
| `denial-checked.json` | probe | old transaction/media preserved; fresh call denied |
| `rejection-applied.json` | runner | authentic signed invalid WASM candidate rejected; active 2 |
| `rejection-checked.json` | probe | old call preserved; fresh call still denied |
| `rollback-applied.json` | runner | signed original allow component activated as generation 3 |
| `retirement-2-applied.json` | runner | generation 2 retired while generation 1 still owns the active call |
| `old-call-ended.json` | probe | fresh echo after 32 seconds, old BYE/200 and relay session removed |

The applied barriers include the actual signed manifest digest, active generation
and matching native audit line. No stage is inferred from a sleep. Before each
barrier that can release the old dialog, the runner rejects premature generation
1 retirement. The caller continues sending audio until the server reports
generation 2 retired. The caller verifies a fresh echo on the same ports
after 32 seconds and only then hangs up. The runner waits for generation 1
to retire and verifies the server container's start time and restart count.
Probe readiness waits have 30-second deadlines. Activation waits allow 20
seconds and each retirement wait allows 75 seconds. The probe separately
requires its original INVITE replay checks to fit the native 32-second retention
window. Stage quickly using prebuilt tools; slow or failed stages return nonzero.

Captures, probe results, candidate manifests/digests, real activation/rejection/
retirement audit lines, NG smoke output and channel snapshots are retained as
synthetic evidence. This is a routing-only reload test with fixed native media
configuration and one backend; it does not establish configuration reload, media
renegotiation, process-crash survival, cluster failover or production readiness.
