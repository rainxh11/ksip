# Two-node observation lab

This Linux-only, loopback-only process gate reuses `lab/cluster-sip` and a real
location component. It launches two separate KSIP processes with synthetic
credentials, isolated temporary state and sockets, distinct HEP capture IDs,
a shared ephemeral 32-byte correlation key, and local UDP HEP and OTLP/HTTP receivers. No capture or
credential is persisted. The Docker container has no external network.

The harness independently decodes HEP3 framing, standard chunks, timestamps,
IPv4/UDP endpoints, sanitized messages and capture IDs. It checks authenticated
registration, both SIP route hops, the owner's actual delivery to the callee,
INVITE/180/200/ACK/BYE/200, then owner loss, rejection of the old checkpoint
under a new epoch and recovery only after fresh registration. OTLP records must
arrive from both configured instance IDs. A shared trace ID with distinct span IDs
and a submit event with owner, epoch and flow are required. A separate fixture
uses two independent servers, separate keys, operator indexes and OTLP receivers:
the same Call-ID with two From-tags produces distinct local trace IDs, disjoint
across those deployments, and the other node name is rejected by each index.

Run from PowerShell with the already-built Forge binary and location component:

```powershell
docker run --rm --network none -v "${PWD}:/src:ro" -v ksip-cache:/cache:ro `
  -e KSIP_TEST_COMPONENT=/src/artifacts/location.wasm -e NO_COLOR=1 `
  -e PYTHONDONTWRITEBYTECODE=1 -w /src ksip-dev:0.2.2 sh -c '
    cp /cache/forge-target/debug/ksip /tmp/ksip-observe &&
    chmod 755 /tmp/ksip-observe &&
    KSIP_BIN=/tmp/ksip-observe setpriv --reuid 10001 --regid 10001 --clear-groups python3 -Bu lab/observe-cluster/check.py'
```

Copying the executable to the disposable container prevents subsequent changes
to the shared target from changing the running copy. Ensure no build is writing
the executable during the copy. This command does not build; build only in Linux
Docker with the project's pinned Forge image and tools. An absent or stale cached
binary is not evidence about current source. A location component must be
provided at the indicated path. Both the copied binary and temporary lab state
are removed when the container exits.

## Evidence and limitations

On 2026-12-27 the command above exited 0 with the rebuilt binary. Three
scenario groups passed: cluster flow and observation, stale epoch and recovery,
and separate trust-domain isolation. The first collected 29 independently
decoded HEP frames (15 ingress node, 14 owner node) and 33 OTLP spans from both
instances. Counts are scheduling dependent. The copied executable SHA-256 was
`25a8b98c19189e2776da9672436c42e0fe4da656c0176230bbfd51bae37d8b2d`.
The binary was supplied from shared cache, so its precise source provenance was
not independently established. The source checkout had concurrent edits.

These are local single-host UDP process checks, not cross-host, distributed fence,
load, production readiness, or full H3 acceptance. Stale-epoch denial is verified
using SIP behavior and checkpoint state; the fixture does not require a rejected
epoch telemetry event. The isolation fixture tests separate deployments with
separate keys, not tenant isolation inside one deployment. A HEP Call-ID is
transmitted as supplied and is not an authorization boundary.

The additional authenticated REGISTER replay run returned two challenges
and two successful authentications, then the exact cached 200 for the
identical authenticated request. Both copies appeared in HEP, no digest
headers or nonce appeared there, and only one registrar retransmission
event appeared in OTLP. The same command passed with 31 HEP records
(17 and 14) and 36 spans. The owner loss check intentionally produced
a cluster session error.
