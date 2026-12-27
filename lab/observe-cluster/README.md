# Two-node observation lab

This Linux-only, loopback-only process gate reuses `lab/cluster-sip` and a real
location component. It launches two separate KSIP processes with synthetic
credentials, isolated temporary state and sockets, distinct HEP capture IDs,
and a local UDP HEP receiver plus a local OTLP/HTTP receiver. No capture or
credential is persisted. The Docker container has no external network.

The harness independently decodes HEP3 framing, standard chunks, timestamps,
IPv4/UDP endpoints, sanitized messages and capture IDs. It checks authenticated
registration, both SIP route hops, the owner's actual delivery to the callee,
INVITE/180/200/ACK/BYE/200, then owner loss, rejection of the old checkpoint
under a new epoch and recovery only after fresh registration. OTLP records must
arrive from both configured instance IDs. It checks synthetic Call-ID matching
across the HEP streams, not authorization or a trace correlation guarantee.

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

On 2026-12-27 the command above exited 0: two scenario groups passed; the first
collected 29 independently decoded HEP frames (15 ingress node, 14 owner node)
and 30 OTLP spans from both instances. Counts are scheduling dependent. A prior
attempt to copy the cache directly as UID 10001 failed with permission denied;
the command copies as container root then drops privileges before the harness.
The cache binary's SHA-256 measured after the run was
`a977ba94989a7d8c79ecac418992757c4519c42d60eff8fa9e88ad5878508ca9`;
the binary was supplied from shared cache, so its precise source provenance was
not independently established. The source checkout had unrelated concurrent edits.

These are local single-host UDP process checks, not cross-host, distributed fence,
load, production readiness, or full H3 acceptance. There is no assertion that
stale-epoch failures emit cluster metadata: current OTLP span facts lack owner
and epoch, and this harness checks the denial using SIP behavior and checkpoint
state. The source creates a random observation key per process, so equal SIP
Call-IDs do not establish shared trace IDs across nodes. Cross-tenant and
same-Call-ID collision/isolation checks are not implemented here; a HEP Call-ID
is transmitted as supplied and is not an authorization boundary. The checks
must not be interpreted as tenant isolation or complete COR-10/11 acceptance.
