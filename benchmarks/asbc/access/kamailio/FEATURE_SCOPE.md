# Feature comparison scope

This isolated Kamailio 6.0.1 profile is a synthetic benchmark fixture, not an access SBC or a claim of feature parity. It uses the existing registered account and a dedicated loopback UDP notifier on port 5091. The service token is randomly generated in the test process and substituted into a temporary config. It is stripped before NOTIFY reaches the browser. REGISTER and call routing retain their existing upstream and WebSocket ownership checks.

The wire suite covers one initial feature SUBSCRIBE and a post-final NOTIFY, wrong source, wrong tags and event, stale NOTIFY CSeq, registration revision invalidation, token redaction in observed messages and process log, plus outbound re-INVITE, UPDATE and restricted REFER. The existing dialog tests cover unrelated WS flow and wrong tags. The REFER target is limited to the synthetic dial target.

Known gaps: refresh and unsubscribe, NOTIFY before final response, termination cleanup, per-flow subscription quotas, granted-lifetime reduction, stale subscription reply races, replay and retransmission edge cases, REFER NOTIFY, full SDP/hold semantics, reverse-direction dialog control, and external SIP interoperability have not been established. Subscription htable auto-expiry does not constitute a quota. Do not include these capabilities in matching load comparisons or count them as acceptance. The fixture returns a transport-adjusted Via; it does not satisfy the byte-for-byte Via assertion of the KSIP subscription helper.

Validation: `./benchmarks/asbc/access/kamailio/run.ps1`, Linux Docker with the existing `ksip:bench-access-kamailio` image and `--network none`: exit 0, 16 tests passed. The staged scratch runner also passed 16 tests before replacement. No images were built.
