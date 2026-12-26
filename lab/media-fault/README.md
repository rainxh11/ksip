# Isolated NG failure and recovery acceptance

This MED-07 fixture runs the compiled KSIP server against real userspace
RTPengine through a bounded UDP fault forwarder. The SIP endpoint is an
independent synthetic UAS with PCMU echo. This is wire acceptance for native
media failure handling, separate from the Asterisk interop labs.

The internal `172.29.105.0/24` network has KSIP `.10:5060`, the UAS `.11:5060`,
the forwarder `.12:2223`, RTPengine `.13:2223`, and the client `.20:5061`.
There are no published host ports, Docker sockets, privileged containers,
production endpoints or persistent lab volumes. The relay runs as its existing
non-root user with `--table=-1`, a read-only filesystem and no capabilities.
Only capture sidecars get `NET_RAW`; all other services drop all capabilities.

From the repository root on a Linux Docker host, with the existing images and
validated proxy component available:

```sh
KSIP_MEDIA_FAULT_SERVER_IMAGE=ksip:media-a27b76d \
KSIP_MEDIA_FAULT_COMPONENT="$PWD/artifacts/proxy.wasm" \
sh lab/media-fault/run.sh
```

The image override defaults to the earlier `ksip:ack-85625ff` candidate; set it
explicitly to the packaged image under review. The component defaults to
`artifacts/proxy.wasm`. The runner also requires `ksip-dev:0.2.2` and
`ksip-rtpengine:mr26.1.1.9`, using the existing pinned KSIP Dockerfiles. It does
not build or pull images. The runner creates a random Compose project and a
fresh `artifacts/media-fault/run-*` directory, prints the evidence path, and
removes only that project's containers/network afterward. Evidence remains.
Probe and forwarder use the invoking Linux UID/GID; capture processes use that
group. The evidence directory grants owner/group access, with no world access.
The fixed subnet means simultaneous runs of this fixture must be serialized.

Six required checks run when readiness passes:

1. Bounded readiness checks real NG ping, native SIP OPTIONS, fixture controls
   and all three independent captures. A 25-second readiness deadline fails
   explicitly; Compose startup ordering does not establish readiness.
2. **Lost offer reply after allocation:** forward the native offer exactly
   once to real RTPengine, receive its real successful reply, query the real
   relay to witness allocated tags, then discard that successful reply.
   Subsequent deletes pass normally. KSIP must send a local 500 within four
   seconds, keep pending/final INVITE retransmissions on the original work,
   forward no INVITE or failure ACK downstream, issue exactly one offer and
   one cleanup delete, and leave no session in a direct real-relay query.
3. **Unavailable NG destination:** route this call's NG datagrams once each
   to the relay container's unbound UDP port 2224. This exercises an unavailable
   control destination rather than a fabricated NG error response. KSIP must
   fail within the same bound without a downstream INVITE or allocation.
   The fixture records attempted deletion and its unavailable result; a
   direct query to the actual port 2223 must find no session.
4. **Recovery:** use a fresh call ID through the same running KSIP process and
   forwarder, with faults disabled for that new call. Require 200/ACK, actual
   PCMU echo through the real relay, BYE/200, exactly offer/answer/delete, and
   a direct query proving removal.
5. **Independent wire assertions:** separate Ethernet PCAPs in the forwarder,
   relay and SIP-peer network namespaces prove native and actual NG operation
   counts, preserved cookies, the real successful offer reply, the successful
   allocated-session query before deletion, absence of the lost offer reply
   at KSIP, no failed-call signaling downstream, recovery signaling order,
   and all four RTP directions through the relay. Fragmented NG replies are
   reassembled; truncated frames/records and incomplete fragments fail.
6. Re-query the scenarios' real call IDs after settling to reject relay leaks.

The forwarder never manufactures an NG success, retries a datagram or deletes
test sessions itself. Per-call modes are immutable and bounded. Datagrams,
control replies, event histories, capture counts and service lifetimes are
bounded; each forwarder exchange waits at most 600 ms and helper lifetimes
are capped at 180 seconds. A lost-reply allocation is witnessed inside the
forwarder before discarding the reply, then verified independently from its
captured query/reply, avoiding a race with prompt native cleanup.

JUnit, results, per-call timings, query metadata, SIP responses, forwarder
events, capture summary, PCAPs and container logs are retained in the printed
directory. Failure details remain visible; no fixture deletes an allocation
to turn a failed cleanup assertion into a pass.

The parent integration run on 26 December 2026 reported 6/6 checks passing,
exit 0, using packaged `ksip:media-a27b76d`, including the independent captures
and real RTP recovery. This worker did not run builds or tests. No executable
fixture changes followed that passing run before this commit.

This narrow slice does not establish recovery of a previously unavailable
operation, durable reconciliation after process restart, answered-call relay
failure, lost delete replies, host journal reclamation, sustained quotas, NAT,
SRTP or production readiness. In particular, an unavailable delete can remain
indeterminate in the host journal even though direct query proves that this
specific unavailable-offer case allocated no real relay session.
