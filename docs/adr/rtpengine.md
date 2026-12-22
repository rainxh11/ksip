# RTPengine control for the fixed proxy lab

The optional media profile uses one operator-configured private IPv4 control
endpoint, relay address and port range. It is restricted to the fixed,
trusted single-upstream proxy and is mutually exclusive with registrar, proxy
groups, guest edits, named services and signed reload. The narrow initial lab
handles a single PCMU offer and answer; it does not support media renegotiation.

SIP transaction revisions fence a bounded worker queue. The native media
session journal records an operation before its one NG datagram is sent;
duplicate SIP traffic cannot replay it. A queued operation invalidated by
CANCEL or timeout is suppressed before the worker sends it. A send already in
progress cannot be retracted; its completion is recorded and a pending delete
is sequenced after it. SDP is released to SIP only after the response has been
validated against the configured relay address and port range. NG failures do
not fall back to direct media. A delete with an ambiguous outcome is not retried
and its journal entry remains retained until process restart.

When the upstream has already accepted an INVITE but answer processing fails,
KSIP does not forward the original SDP or synthesize a 487. The unready dialog
is retained and its media cleanup is scheduled at dialog expiry, currently up
to one hour. This can leave an RTPengine allocation until then. On process
shutdown queued work is stopped rather than initiating fresh cleanup; external
RTPengine expiry is needed for any remaining allocations. These are lab
limitations and do not establish production readiness.
