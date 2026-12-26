# RTPengine signaling and relay ownership

This slice uses a fixed private IPv4 RTPengine NG UDP endpoint and the NG JSON
format. Each command has a fresh cookie, one UDP send, bounded packet and
response sizes, and a bounded timeout. KSIP never repeats an offer, answer
or delete after an uncertain send. An unresolved operation keeps its
reservation. Worker queue rejection is recorded as definitely unsent. The
listener-owned session table sequences deferred deletion after an in-flight
operation and bounds retained sessions.

The default plain profile expects a trusted, single-upstream UDP INVITE
with a single PCMU audio stream. Input SDP must match the configured SIP
peer IP. Returned SDP must use the configured relay IP and port range.
The plain profile excludes ICE, additional media, arbitrary codecs,
guest-selected media addresses and re-INVITE media renegotiation.
Native SIP body replacement recomputes Content-Length. Diagnostic output
omits SDP.

Offer and answer are staged before their corresponding SIP sends and fenced by
transaction revision and pinned generation. CANCEL before the offer is sent
invalidates that staged send and schedules deletion after any in-flight NG work.
After an upstream 2xx, CANCEL must not manufacture 487 or delete the accepted
leg. If answer processing fails, the proxy suppresses unrewritten SDP and
preserves accepted state; the media session is deleted at bounded dialog expiry
(one hour) unless normal teardown occurs. This can leave an answered upstream leg
until that bound and is not a complete recovery or production-readiness claim.
A failed initial INVITE schedules deletion after transaction retention so that a
crossed late 2xx can still be handled. No media effect is blindly retried.

The media profile is mutually exclusive with registrar, guest
edits and named services. Queued work invalidated by CANCEL or
timeout must be suppressed before the worker sends it. During shutdown, queued
work is stopped rather than starting new cleanup; RTPengine's external expiry
is needed for any allocations that remain. Any delete that remains ambiguous
after the checks below stays in the in-memory journal until process restart.

## Durable relay reservations

For the fixed single-peer UDP profile, enable recovery in addition to
`[media]` by adding the following host-only section. It also works with
the signed routing-only profile below. Existing configurations continue
to use process-local reservations.

```toml
[media_recovery]
directory = "/var/lib/ksip/media"
```

Provision a persistent Linux directory owned by the KSIP user, mode
`0700`, on a local filesystem with reliable file locking, atomic rename
and file and directory sync. Give one proxy exclusive control of the
relay Call-ID namespace. Preserve the same directory and relay address
across restarts. This profile rejects listener overrides, delayed offers,
branch groups, streams, WebRTC bridging, guest edits and trap fallback.
The guest cannot read the path or the journal.

At startup KSIP locks the store and checks the endpoint, relay address,
port range, capacity, sequence and snapshot digest. The startup log
reports retained slots. The worker stores domain-separated digests of
Call-IDs and caller tags. The store contains no raw SIP, SDP or guest
state. Treat the digests as sensitive. The bound is 256 slots, including
previous caller tags retained for the same Call-ID.

1. Before an offer, the worker persists a pending reservation. It checks
   for cancellation again after disk work. A definitely unsent offer
   restores any preceding reservation. Only a successful offer reply
   followed by a durable update marks the offer confirmed.
2. After a crash the host has no authority to answer or delete an old
   allocation. Startup does no NG work. A pending offer blocks reuse
   even with a new caller tag. A confirmed offer blocks the original
   tag and all previous tags in its history.
3. A fresh validated offer with a different tag for a confirmed orphan
   can issue one read-only query to the same relay. Its cookie is the
   new job cookie prefixed with `r`. Only the exact absence reply described
   below permits a new durable reservation. A live relay or any ambiguity
   leaves the old call untouched. Cancellation is rechecked before send.
4. A confirmed delete by the current owner releases the reservation and
   its history. A failure to persist after an effect was sent reports
   an indeterminate result. It cannot turn the effect into an unsent one.

The worker syncs a temporary snapshot, renames it, syncs its directory,
then syncs the checkpoint on the exclusively locked file. A missing or
mismatched file, interrupted stage or invalid checkpoint prevents startup.
A detected runtime storage error emits `Media recovery journal failed`
and stops further journaled effects. Preserve the files for diagnosis.
Before provisioning a replacement store, isolate the proxy and reconcile
outstanding allocations at the trusted relay. Never discard reservations
while an old caller or delayed offer might still affect that namespace.

The [restart lab](../../lab/media-restart/README.md) exercises SIGKILL and
a clean reopen on one persistent volume. A complete rollback or loss of
both files is undetectable without an external authority. This protocol
assumes a single owner and a trusted, consistent relay. It cannot migrate
SIP dialogs or recover an in-memory routing generation. A surviving
session still needs relay-side expiry or authorized external cleanup.

## Signed routing reload with plain media

The [combined profile](../../lab/media-reload/server.toml) permits a signed
routing component swap on the fixed single-peer UDP proxy. The listener,
upstream, relay endpoint, permitted RTP ports and SDP checks remain fixed
at startup. The existing routing world and application digest are unchanged.
A candidate cannot select an endpoint, provide a service profile, request
fallback, or change host configuration. Listener overrides, DNS pinning,
delayed offers, groups, WebRTC and streams remain excluded. Bootstrap
fallback is disabled. Rollback uses a new signed generation.

Only new calls take the active generation. The ingress owner snapshots
the generations of live SIP transactions and dialogs and extends that set
with the generations in the plain media journal and any unconsumed proof
of a definitely unsent offer. It takes the snapshot only when retirement
is due. No lock spans a network operation. The relay coordinator can hold
a generation after the last transaction and dialog disappear. Confirmed
cleanup or consumption of the corresponding unsent proof releases that
reservation. Duplicate IDs for multiple operations have no effect on
retirement.

An uncertain delete can pin a generation until process exit. At the
four-generation limit, activation fails and the current policy stays
active. Operators must account for relay reservations before deploying
more updates. Restart does not restore the in-memory journal or live calls.
The [wire test](../../lab/media-reload/README.md) demonstrates a successful
swap, rejection, rollback and ordered retirement. Ambiguous cleanup is
covered separately by coordinator tests with a controlled UDP peer.

## Lost confirmation of a delete

When a sent delete has an indeterminate result, KSIP can check the
relay once for an independent session. The journal must establish a
successful offer and a successful answer for the same transaction,
generation and dialog tags. A pending delete is assessed when released
for dispatch. Branch-specific calls and unresolved negotiations do not
qualify. A definitive error from the relay is preserved.

The worker sends one read-only NG query containing just the command and
the original Call-ID to the configured endpoint. Its cookie uses the
one-shot job identifier and session nonce with a separate prefix. A
second network wait can add up to one query timeout to this worker's
normal response wait. The SIP owner remains free to process other work.

Only a matching reply containing exactly the JSON object fields
`result = "error"` and `error-reason = "Unknown call-id"` establishes
absence. This releases the reservation for that session. A live call,
timeout, mismatched cookie, additional fields or malformed payload leaves
the delete uncertain and the key unavailable. There is no new allocation
or second delete in the recovery path. This check assumes a fixed trusted
private relay and does not reconstruct state after a process restart.

## Expiry and definite non-delivery

The engine reports the earliest live dialog expiry to its scheduler even
after the SIP transactions have drained. A single late timer wake can
expire both a fork branch and its dialog. The tagged session must be
removed before the branch-wide cleanup is released. An uncertain tagged
delete cannot authorize removal of the base reservation. A failed first
local send in the single-branch Engine API schedules cleanup at the end
of the response retention window. The server configuration keeps the
dispatcher and media profiles separate.

For ordinary offers the coordinator keeps evidence of a definite queue
or preparation failure within the session limit. An exact cleanup with
the same Call-ID, From tag, owner and generation and a newer revision
consumes that evidence without contacting RTPengine. A delete that was
already waiting behind the same unsent offer completes locally through
its original job token. A timeout after a send cannot take this path.
The [fault lab](../../lab/media-fault/README.md) verifies real allocation,
one compensating delete after loss of the offer reply, an unreachable
control port, and a separate successful call.

To exercise [dialog expiry](../../crates/ksip/tests/media_expiry.rs)
with real RTPengine, run the following on a Linux Docker host with the
KSIP development and relay images prepared. Use the repository root,
a free media lab subnet and an unused project. The test advances the
engine clock, while NG operations and audio use actual UDP sockets.

```sh
set -eu
project="ksip-expiry-$$"
compose() { docker compose -p "$project" -f lab/media/compose.yml "$@"; }
trap 'compose down' EXIT
compose up --no-build --pull never -d rtpengine
docker run --rm --network "${project}_lab" --ip 172.29.92.21 --cap-drop ALL \
  -v "$PWD:/workspace" -w /workspace -v ksip-cache:/cache \
  -v ksip-registry:/cache/cargo -e KSIP_MEDIA_EXPIRY_IP=172.29.92.21 \
  -e KSIP_MEDIA_EXPIRY_RELAY=172.29.92.12:2223 ksip-dev:0.2.2 \
  sh -ec 'forge test --offline --locked -p ksip --test media_expiry -- --ignored --test-threads=1 --nocapture'
```

## Delayed offers

Set `delayed_offer = true` in `[media]` only for a fixed single-peer UDP
proxy. This additionally admits an initial INVITE with no body or Content-Type.
No relay operation occurs until a tagged 2xx with a Contact and SDP arrives.
The callee becomes the NG offerer. The caller answers in ACK. The native
owner verifies both tags, endpoint, target, transaction CSeq, route and
deadline before staging the answer. An exact duplicate ACK reuses the
forwarded bytes. A changed ACK cannot start another answer.

An unconfirmed allocation expires after 32 seconds. Each operation has
a two-second deadline bounded by transaction retention. Failed work
cannot send raw SDP or a reply to ACK. Cleanup uses the original relay
direction and only an established answer supplies the second tag.
Once a peer has sent a successful final response, a relay failure can
leave the SIP leg unanswered at that peer until its own timeout. This
mode excludes groups, WebRTC and reliable transports.
See the [delayed offer lab](../../lab/media-late/README.md).

## Bounded fork profile

Media with proxy groups requires `proxy.group.media_single_dialog = true`.
Operators may admit only
operator-configured direct, trusted endpoints with a verified single-dialog
fanout bound for each native branch. The endpoint contract must rule out
downstream proxies that can produce additional successful To-tags; an address
allowlist alone does not prove that contract. This is a deployment assumption,
not a property that can be established from one SIP message.

Each native branch needs its own relay identity, staged operation ownership,
revision and generation checks, and a bounded journal through the late-response
window. A tag's answer and deletion must not reclaim another tag or branch.
Cancellation and timeout fence unsent work, preserve an already executing
effect, and sequence cleanup after that effect. Uncertain sends are never
automatically replayed. The shared media worker and session quota apply to
ordinary and forked calls together. A branch can be sealed only once its native
late-response window has closed; deletion and reclamation require confirmed
cleanup. Dialogs retain their exact peer, target, generation and relay identity.

The transaction engine reserves independent completion and deletion IDs
for up to eight tags per branch. Each branch uses a separate NG Call-ID
derived from its native Via branch. The SIP Call-ID stays unchanged.
Overflow reports media failure and withholds raw SDP. A peer violating
the fanout contract can therefore lose a valid success response.

For a native fork, tagged 18x with a Contact and SDP stages an answer
without confirming the dialog. The same tag's final 2xx can repeat the
original SDP or omit the body. A final arriving during relay processing
waits for the same result. A changed SDP fails closed. A negative final
retires the early mapping and invalidates its cached provisional response.
The [two-target lab](../../lab/media-fork/README.md) exercises early media,
crossed successes, late answers and cleanup. Downstream forking proxies
and migration of relay sessions remain outside this profile.

### PRACK after an early answer

For an offered UDP INVITE in the single-dialog-per-peer fork profile,
a reliable provisional with SDP can establish an early route only after
the relay answer commits and the rewritten response survives branch
selection. Pending, abandoned and failed answers confer no route. Native
[PRACK correlation](transaction.md#reliable-responses-from-multiple-backends)
requires the peer, dialog identity and sequence of the emitted response.
RSeq and caller CSeq can coincide on the two branches.

An identical retransmission reuses the cached rewritten response. A
subsequent reliable provisional with the same SDP uses the committed
rewrite with its own headers. Changed SDP cannot trigger another answer
or replay an earlier 183. Finalization drops the early reply and SDP
state. A PRACK and its response must both be bodyless in this profile.
They cannot negotiate another offer or issue any relay command. Drain
reliable early dialogs before reverting to a signaling-only release.
