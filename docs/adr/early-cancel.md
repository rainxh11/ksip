# Early CANCEL before the first ringing response

**Approved on 2026-12-26 by the project owner** under
`KSIP-MIGRATION-EARLY-CANCEL-180-2026-12-26`. This decision applies to
the [reference lab](../../lab/reference/README.md) under the
[phase 8 migration gate](../../ksip-plan/docs/07-roadmap.md).

Keep forwarding the 180. A 200 to CANCEL completes the CANCEL transaction.
The INVITE still awaits its final response. See RFC 3261
[§9.2](https://www.rfc-editor.org/rfc/rfc3261#section-9.2) and
[§16.7](https://www.rfc-editor.org/rfc/rfc3261#section-16.7).

| Caller receives after early CANCEL | Ordered responses |
|---|---|
| Kamailio 6.0.1 | 200 CANCEL → 487 INVITE |
| KSIP | 200 CANCEL → **180 INVITE** → 487 INVITE |

The approval covers exactly one additional 180 in that position. Require
successful validators, both live probes and independent reconstruction of
the transactions on both legs. The captures and caller logs must agree.
KSIP must forward the original provisional response within the lab bound,
before the INVITE final. Cancellation after observed ringing must pass on
both sides. Retransmission, the successful answer race and timeout must
still match. Missing evidence, a repeated or reordered response, changed
identity, any other discrepancy or a failed comparison process outside
this exact mismatch fails migration acceptance.

Preserve the unchanged strict comparison, its output and its exit code.
For these traces report **3/4 strict matches, exit 1** separately from
**4/4 migration cases accepted, one by exception**. Reassess the decision
if the reference version or scenario changes. It grants no other protocol
exception or permission to deploy.
