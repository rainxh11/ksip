# UDP transaction and two-branch lab routing

Status: phase-three lab slice, not a complete RFC 3261/6026 proxy.

The bounded native engine takes parsed messages, configured peer socket
addresses, monotonic milliseconds and revision-checked guest decisions; it
returns sends and route work without holding a lock across the guest. An
initial numeric user at the configured local domain can be relayed only for the
same user at the approved target domain and configured upstream sockets.
Transactions match magic-cookie branch, sent-by, method, CSeq, Call-ID and
From tag; every response also verifies its ordered Via identities. Dialogs pin
Contact targets and peer addresses and reject extra routes. This lab does not
claim public-Internet security or production readiness.

Single-branch behavior includes cached responses, retransmission suppression,
CANCEL, native non-2xx ACK and the configured 2xx ACK/BYE path. In the two-branch
mode each branch has its own Via, peer and transaction. Serial mode advances
only on an explicit 503, never on timeout. Parallel mode aggregates negative
finals after branches finish, prefers a 6xx, forwards 2xx responses and cancels
pending siblings. It preserves each accepted dialog's peer and Contact. Dormant
and completed branches are bounded; groups expire if their peers never finish.

## Reliable provisional responses on the fixed UDP route

In the fixed UDP profile a trusted caller can acknowledge
a reliable provisional response before the INVITE completes. The
[header views](../../crates/sip/src/reliable.rs) parse repeated option
lists, compact Supported, RSeq and RAck. The [transaction owner](../../crates/transaction/src/prack.rs)
tracks one early dialog per emitted INVITE branch, bounded by the native
transaction limit. The latest reliable response is retained for exact
duplicate checking until the INVITE leaves the transaction table.

The caller must advertise or require 100rel. A matched 101–199 must
require 100rel and supply a To tag, one UDP Contact and one valid RSeq.
The first value is in 1 through 2147483647. Each new value increments
by one without wrap and requires that the previous PRACK was sent.
The previous PRACK's 200 may arrive later. A stale duplicate cannot
consume the current acknowledgment. Conflicting early tags, changed
retransmissions or ambiguous sequences stop further PRACK admission.

The native owner checks the original ingress, Call-ID, both tags, the
exact Contact URI, the local loose route, increasing caller CSeq and
all three RAck fields. The destination is the pinned upstream socket.
Each admitted PRACK uses the INVITE generation and a distinct non-INVITE
transaction with its own Via, timers and cached response. PRACK bodies
pass through as opaque bytes with a single nonempty Content-Type when a
body is present. Neither a PRACK nor its retransmission invokes policy.
The highest admitted caller CSeq follows the matching tag into the
confirmed dialog. ACK still uses the accepted INVITE sequence.

An outstanding acknowledgment learned before CANCEL or the final
response can still cross either while the INVITE is retained. It cannot
reopen the INVITE, replace its final response or create a new branch.
The proxy never generates a PRACK or its success on behalf of an
endpoint. See [RFC 3262 sections 3–4](https://www.rfc-editor.org/rfc/rfc3262.html#section-3).

This is a restricted relay policy. Unknown RAcks and ambiguous early
dialogs are dropped locally. A general-purpose proxy would relay more
cases to the UAS for matching. The profile excludes multiple early tags
on a single downstream branch, authenticated CSeq translation, registered access flows,
streams and media relay negotiation. No WASM or configuration change
is required. The [Asterisk](../../lab/prack/README.md) and
[SIPp](../../lab/prack-sipp/README.md) labs cover signaling only.
Drain these dialogs before rollback to a release without PRACK.

### Reliable responses from multiple backends

The configured group allows parallel branches, serial failover after
503 and one authorized 302 redirect. A configured alternate only earns
a route after the native owner launches that branch. A guest selecting
the primary alone leaves the alternate outside the transaction.

Each branch can independently use the same RSeq and caller PRACK CSeq
as its sibling. The native owner checks the dialog tag before selecting
an INVITE transaction, then verifies the branch's socket, Contact,
generation and acknowledgment fields. PRACK retransmissions on a reused
Via must match the original request exactly. A fork winner prevents
learning from later suppressed provisional responses on either branch.

If two peers claim the same tag, neither can receive a fresh PRACK
for it. When a peer switches tags, the host records the ambiguity with
one bit. It cannot establish uniqueness for a new sibling tag after
such a switch. An already established distinct sibling remains usable
unless the observed tag actually collides. These rules preserve existing
PRACK transactions and their cached replies.

The [two-PBX lab](../../lab/prack-fork/README.md) checks both winner
directions. The [UDP wire probe](../../scripts/prack_fork_wire.py)
also covers two successful dialogs, serial launch and redirection.
The [UDP fork media profile](rtpengine.md#prack-after-an-early-answer)
also supports bodyless PRACK. Learning from a reliable 183 with SDP
waits for the committed relay rewrite. The caller request sequence
retains the highest admitted PRACK CSeq for that dialog, while the ACK
still uses the original INVITE CSeq. A sibling has its own sequence.
Drain calls using reliable provisional responses before rolling back
to a release that only handles single-backend PRACK.

## Dialog ACKs and refused media changes

A dialog records the last successfully accepted INVITE CSeq in each
direction. Zero is a valid CSeq. Matching the tags and endpoints alone
cannot authorize an ACK. Pending and failed re-INVITEs do not advance
the accepted sequence. The transaction layer consumes the matching
non-2xx ACK locally. The ACK for an accepted INVITE must address its
Contact and use the pinned route and flow.

A locally generated timeout can precede a real 2xx. While the transaction
is retained, that 2xx can still be acknowledged at its own Contact.
An older transaction cannot overwrite the targets of a later successful
refresh. The engine uses its native transaction order across directions,
since the two endpoints have independent CSeq spaces. After transaction
expiry, only the latest accepted sequence per direction remains eligible.

In the UDP media profile, KSIP refuses unsupported SDP changes with 488
on the established dialog. A matching UPDATE requires a ready relay,
a live dialog, the exact target and route, a newer CSeq and a single
UDP Via. It neither dispatches a guest nor changes the media reservation,
dialog lifetime or accepted sequence. Invalid and ambiguous messages are
dropped. The [media lab](../../lab/media/README.md) checks that neither
failed offer reaches Asterisk, that audio continues on the same ports
and that BYE releases the relay. This covers refusal of SDP changes only.
It does not implement successful renegotiation or early-dialog UPDATE.

## One authorized redirect

An operator can add `redirect_domain = "redirect.invalid"` to
`[proxy.group]`. The compiled policy must select that exact domain for the
original numeric user. Both lab policies demonstrate this for user 112.
The proxy reserves the alternate before sending the primary INVITE. The
access profile cannot grant this route.

Only a matched primary 302 with one bare or bracketed
`sip:<original-user>@<configured-alternate-IP>:<port>` can launch a second
branch. The proxy constructs the new target from trusted state. It rejects
extra contacts, SIPS, expiration fields, URI parameters, headers and changes
to the user, host or port. It never resolves a supplied hostname. The consumed
302 cannot win final selection or appear in a retransmission to the caller.
This follows the recursion rule in
[RFC 3261 section 16.7](https://www.rfc-editor.org/rfc/rfc3261.html#section-16.7).

Other redirects in this mode yield a local 502. Cancellation before launch
suppresses recursion and produces 487 when the primary redirects. A 503
does not grant another attempt. Alternate media remains staged until its
own offer completes. Existing serial and parallel policies keep their own
response handling. Multi-hop recursion, arbitrary destination discovery and
Contact preference lists remain outside this profile.

The native selection and challenge rules are described below. Forks have at most two
configured peers; no dynamic discovery or alternate after ambiguous delivery.
TCP/TLS, general route-set grammar, durable transactions and arbitrary topology
remain out of scope. Timer C starts on the first provisional, resets on 101–199,
and is 181 seconds; its expiry sends CANCEL and allows a final-response grace
period. Matched late 2xx is forwarded while the transaction remains retained.
Dialogs expire after an hour in this lab. Exhaustive RFC 6026 accepted-state
behavior still requires independent interoperability evidence.

## Forked authentication challenges

The native transaction owner implements response selection and challenge
aggregation for the [tm behavior](../../ksip-plan/KSIP_Module_Replacement_Plan/02-module-catalog.md)
under [RFC 3261 §16.7, steps 6 and 7](https://www.rfc-editor.org/rfc/rfc3261.html#section-16.7).
A 6xx has priority among negative finals. Otherwise KSIP prefers the lowest
class. Within 4xx, 401, 407, 415, 420 and 484 take precedence over other
errors because they give the caller information for a retry. Lower numeric
codes break ties, with the first received response winning equal codes.
The existing serial 503 retry policy is unchanged.

When the selected response is 401 or 407, the server keeps its tag, body,
Via chain and other fields. It appends each WWW-Authenticate and
Proxy-Authenticate field from the other challenge response, in order.
Repeated values and quoted commas are preserved. A sibling's unrelated
headers and body never join the result. A redirect or global refusal
does not inherit authentication challenges. No guest, retry or credential
provider participates in this merge.

Header count, serialized header bytes, body and total size are checked
before copying. If the combined response cannot be represented within
native limits, KSIP sends a local 502 with no partial challenge set.
The group caches the resulting final for retransmission and matching ACK.
Both original branch caches remain intact for downstream retransmission
matching. No configuration or ABI change is required.

The [fork lab](../../lab/faults/README.md) covers these cases. General
redirect Contact aggregation remains open.

## Fixed proxy stream route sets

The fixed proxy uses the double Record-Route procedure in
[RFC 5658 sections 5 and 6.2](https://www.rfc-editor.org/rfc/rfc5658.html#section-6.2)
when the ingress and egress transports differ. It inserts the egress
identity first and the ingress identity second. A matching transport
uses one entry. This keeps the destination-facing route first for a
callee and the source-facing route first when the caller reverses the
response's route set.

| Leg | URI emitted by the fixed proxy |
|---|---|
| UDP in a mixed pair | `sip:IP:port;transport=udp;lr` |
| TCP | `sip:IP:port;transport=tcp;lr` |
| Mutual TLS | `sips:IP:port;transport=tcp;lr` |
| UDP on both legs | `sip:IP:port;lr` |

The IP is the configured advertised proxy IP. UDP uses its advertised
port. TCP and TLS use the corresponding listener port if present. A
pinned outbound-only flow uses the advertised port for its route
identity. The peer must reuse that established connection. A route
identity alone neither opens a listener nor authorizes a new socket.
This profile assumes directly reachable listener ports and prearranged
mutual TLS identities. It does not provide arbitrary NAT port mapping,
connection migration or SIPS guarantees across a cleartext hop.

Native dialog handling matches the target, tags and originating peer,
then validates the recorded endpoints and strips exactly the expected
local loose routes. A partial, reordered or additional hop cannot change
dialog state or select another destination. Invalid ACKs are dropped.
Repeated headers and comma-separated values are supported for the
canonical route syntax. General URI equivalence and arbitrary proxy
chains are outside this profile. The two-branch UDP profile and the
WebSocket access service retain their existing policies.

## Upstream service unavailability

A downstream destination cannot establish that the entire proxy is
unavailable. Following [RFC 3261 §16.7 step 6](https://www.rfc-editor.org/rfc/rfc3261.html#section-16.7),
KSIP constructs a local 500 Server Internal Error when the selected
response would have been an upstream 503. The native builder verifies
the transaction fields and Via hops. It copies the selected To tag
and uses the original request's transaction headers. The downstream
Retry-After, Contact, other headers and body stay private to the branch.
A locally generated 503 still means local unavailability.

Keep the received status for branch selection. A serial group can
therefore still try its configured alternate once. A parallel group
waits for the other final and prefers other 5xx results over a 503.
Two 503s yield one 500 with the first result's tag. Existing success,
global refusal and lower-class selection rules take precedence.
No new destination is derived from response headers.

The caller cache holds the local final. Only a translated transaction
also retains its bounded downstream response after removing the proxy
Via and normalizing CSeq. This lets the branch reproduce its ACK for
an exact repeat without accepting a changed failure. A rejected late
media answer must preserve that comparison. A valid late success still
enters media processing. The extra history is bounded by transaction
count, message limits and lifetime. This change does not implement a
destination outage timer, dynamic Retry-After routing or global load
shedding.

## Downstream cancellation lifetime

An early caller CANCEL gets its own local response. The proxy waits for
a provisional response on each pending branch before sending that branch's
CANCEL. A non-100 provisional still goes to the caller until the INVITE
server transaction has a final response. A 200 to CANCEL cannot close the
INVITE. See [RFC 3261 §9.1](https://www.rfc-editor.org/rfc/rfc3261.html#section-9.1)
and [§16.7](https://www.rfc-editor.org/rfc/rfc3261.html#section-16.7).

Each first downstream CANCEL starts a 64 × T1 window (32 seconds in this
profile). The pending INVITE keeps any tighter existing deadline. Later
provisionals cannot extend that bound. Timer C expiry starts the same
grace window. A final response to CANCEL stops its UDP retries, which
otherwise cease by the end of the window even if the INVITE finished first.
Reliable transports do not retransmit. A missing INVITE final results in
a branch timeout. A winning sibling retains its 2xx and its dialog. The
completed group's response cache expires after a separate 64 × T1.

Run the real-time check inside a network-disabled Linux Docker container
with Python 3, the Alpine release binary and the validated Rust proxy guest.

```sh
python3 -Bu scripts/cancel_window_wire.py /tmp/ksip /fixtures/proxy.wasm
```

The peer sends 180, acknowledges CANCEL and emits 183 at 1, 16 and
30 seconds. The caller must receive all three, then a single 408 near
32 seconds. The proxy must ACK a late 487 without returning it to the
caller. Deterministic transaction tests check the exact millisecond
boundary and independently timed fork branches.

Registered endpoint routing uses the same engine through explicit host admission.
The host verifies the source binding and identity before dispatch and resolves
and revalidates both bindings immediately before committing a guest-approved
logical location target. The engine rechecks admission, revision, logical target,
contact URI and exact destination tuple, then pins that tuple and the dialog
contacts for the existing transaction lifetime. A stale source can be abandoned
without a reply. There is no guest-selected socket or per-pair engine. Host-side
registration policy and actual call interoperability require separate evidence.

Timer-path microbenchmark: `crates/transaction/examples/tick_bench.rs` creates
128 completed parallel groups, each with an 8192-byte cached response, and runs
2000 ticks at an unchanged time before the next deadline. In Linux Docker on an
AMD Ryzen 5 5600G (12 logical CPUs visible), Rust 1.99.1 and Forge 0.2.2, three
release runs before the timer change took 1,117,853 / 1,054,423 / 1,105,712 us;
three after took 1,624 / 978 / 1,744 us. Command inside the KSIP development
image: `forge run --offline --locked --release -p ksip-transaction --example
tick_bench`. These are synthetic idle-tick wall times with no load isolation,
not SIP throughput, latency, or production performance measurements. The
benchmark source can be copied into the baseline checkout to reproduce the
before/after comparison.
