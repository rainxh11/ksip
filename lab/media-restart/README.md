# Real relay ownership across an ungraceful KSIP restart

This isolated acceptance lab uses the non-root Alpine KSIP release image,
prebuilt `ksip-dev:0.2.2` helpers and real userspace
`ksip-rtpengine:mr26.1.1.9`. It adapts the independent synthetic SIP UAS,
byte-preserving PCMU echo and bounded capture helpers from `lab/media-fault`.
There is no fault forwarder. Native NG requests go directly to real RTPengine.

The dedicated internal `172.29.106.0/24` network has KSIP `.10:5060`, the peer
`.11:5060` with RTP `12002` and control `9000`, RTPengine `.13:2223`, and the
client `.20:5061`. No service publishes a host port, receives a Docker socket
or gains host network access. Only the independent captures receive `NET_RAW`.
All other long-running services drop all capabilities and use read-only root
filesystems. The server runs as `10001:10001`.

Build the server and validated `artifacts/proxy.wasm` using the repository's
Linux Docker/Forge workflow first. Select that existing server image:

```sh
KSIP_MEDIA_RESTART_SERVER_IMAGE=ksip:reviewed-candidate sh lab/media-restart/run.sh
```

The default is `ksip:restart-fb099e3`. The runner uses prebuilt local images.
It checks that the selected server, `ksip-dev:0.2.2` and the real RTPengine
image already exist. It uses only POSIX shell/BusyBox commands and the Docker
Compose plugin, so an operator can run it in `docker:29-cli`. For example, on
a Linux Docker host with the same absolute checkout path visible to the daemon:

```sh
docker run --rm \
  -v /var/run/docker.sock:/var/run/docker.sock \
  -v "$PWD:$PWD" -w "$PWD" \
  -e KSIP_MEDIA_RESTART_SERVER_IMAGE=ksip:reviewed-candidate \
  docker:29-cli sh lab/media-restart/run.sh
```

When a Windows/Docker Desktop wrapper mounts the checkout under a different
container path, set `KSIP_MEDIA_RESTART_HOST_ROOT` to the daemon-visible absolute
checkout path. The runner keeps its local evidence path separate from bind
sources passed to Compose. `KSIP_MEDIA_RESTART_COMPONENT` overrides the
runner-visible component used by the preflight;
`KSIP_MEDIA_RESTART_HOST_COMPONENT` overrides its daemon-visible bind source.
These must identify the same validated component.

Each invocation creates a random `artifacts/media-restart/run-*` evidence
directory, a matching unique Compose project and a fresh project-scoped recovery
volume. It checks container, network and volume labels before mutation and
refuses to touch an existing project. Evidence uses the invoking UID/GID and
mode `0770`, with no world access. A network-disabled initializer first requires
the recovery volume to be empty, then sets its root to `0700`, owned by
`10001:10001`. That initializer has only `CHOWN`; the server has no capabilities.
The recovery volume is mounted only in the initializer and KSIP at
`/var/lib/ksip/media`. Probes and captures cannot inspect or edit the journal.

Initial startup must emit both the native UDP listener event and
`Media recovery journal opened` with `retained=0`. The probe publishes
`active-call.json` only after a real INVITE/200/ACK, direct
relay query and PCMU echo prove a working allocation. The runner then sends
**SIGKILL to KSIP alone**, requires exit `137` with `OOMKilled=false`, and starts
that same container again with its recovery volume intact. Relay, SIP peer,
probe and their existing sockets survive. The runner requires new
`UDP listener started` and `Media recovery journal opened` with `retained=1`
events from logs after the changed server start time and
atomically publishes `restarted.json`. The probe then performs real native
OPTIONS readiness on its existing trusted socket and verifies recovery behavior
through native read-only ownership queries to the real relay.

The restarted marker records the original server container ID, old/new start
times, unchanged relay/peer/probe IDs and start times, explicit SIGKILL exit,
recovery ownership/mode and publication time. Survivor identity and start time
checks run before the kill, after the kill, before releasing the probe and after
its completion. The server start time must remain unchanged until all wire
checks finish. The runner then performs a clean stop and start on the same
volume. It requires exit 0 on stop and a third native startup with
`retained=0` in `server-clean-reopen.log`. The runner retains the Docker
process states and startup audits. Any `Media recovery journal failed`
event rejects the run.

The protocol assertions distinguish a retained media allocation from restored
SIP state. A restarted host must refuse an unsafe same-tag offer with `500`.
A distinct-tag attempt against the still-live Call-ID must perform only the
native `r`-cookie read-only query and return `500`, preserving real media.
The fixture later performs one explicitly scoped peer-expiry delete, whose
cookie and fields are independently checked. After the relay authoritatively
reports absence, a fresh-branch distinct-tag retry may allocate again and
complete normally. Another unrelated call must work through the same restarted
host. Captures separately account for native operations, probe queries and that
explicit expiry; the fixture never hides cleanup by fabricating NG success.

Marker waits are bounded at 35 seconds, the restarted listener audit at 25
seconds, and final probe completion at 90 seconds. Peer and capture lifetimes
are independently bounded. Any protocol, media, ownership-query, identity or
cleanup failure returns nonzero. The exit trap saves all project logs, stops
only that project's services and removes its disposable recovery volume and
network. It preserves synthetic PCAPs, probe results, JUnit, process states and
restart metadata in the printed evidence directory.

This proves the measured recovery behavior of the tested local process and
real relay. It does not restore pre-crash SIP transactions/dialogs, transfer
live sockets between hosts, prove automatic relay expiry, or establish cluster
failover, NAT/SRTP support, high availability or production readiness.
