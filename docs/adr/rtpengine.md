# RTPengine single-branch media lab

This slice uses a fixed private IPv4 RTPengine NG UDP endpoint and the NG JSON
format. Each command has a fresh cookie, one UDP send, bounded packet and
response sizes, and a bounded timeout. A response after an uncertain send is
not retried; indeterminate sessions remain retained rather than being silently
replayed. Worker queue rejection is recorded as definitely unsent. The
listener-owned session table sequences deferred deletion after an in-flight
operation and bounds retained sessions.

Only an initial trusted, single-upstream UDP INVITE with a single PCMU audio
stream is supported. The input SDP connection must match the authenticated SIP
peer IP; the returned SDP must use the configured relay IP and port range. ICE,
additional media, arbitrary codecs, non-UDP transport, guest-selected media
addresses, early-media SDP, ACK SDP and re-INVITE media renegotiation are not
supported. SDP is carried as bytes without diagnostic logging; native SIP body
replacement recomputes Content-Length.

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

The media profile is mutually exclusive with registrar, proxy groups, guest
edits, named services and signed reload. Queued work invalidated by CANCEL or
timeout must be suppressed before the worker sends it. During shutdown, queued
work is stopped rather than starting new cleanup; RTPengine's external expiry
is needed for any allocations that remain. An ambiguous delete remains in the
journal until process restart.

## Proposed bounded fork profile

Media with proxy groups remains disabled. A future opt-in may admit only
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

The implemented opt-in media journal retains up to eight tags per branch, but
the transaction engine does not yet stage forked media or support independent
per-tag answer completions. The journal's capacity is not permission to discard
an additional valid 2xx. A downstream that violates the single-dialog contract
can produce more successes than any finite local bound. The proxy cannot both
guarantee forwarding every such response with rewritten SDP and guarantee a
fixed allocation bound without another enforced upstream constraint or a
specified safe overflow mechanism. In particular, forwarding raw SDP, replaying
an uncertain relay operation, or silently dropping a valid 2xx is not an
acceptable overflow policy. Media plus forking must remain denied until native
ownership, late and simultaneous 2xx/ACK routing, loser cleanup, and the
operator contract have been validated together end to end.
