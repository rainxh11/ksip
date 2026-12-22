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
