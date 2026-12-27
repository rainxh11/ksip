# Consultation calls on a live upstream

A browser or desk phone may call a second extension before an attended
transfer. If the original PBX owns the transfer state, choosing a different
healthy PBX for the second call can break the transfer.

## Decision

For the fixed two-member UDP dispatcher, an operator can enable the
following option in the existing dispatcher table.

```toml
[dispatcher]
consultation_affinity = true
# Keep the DNS grants, health thresholds and members from the deployment.
```

The trusted ingress must authenticate the caller and replace any untrusted
consultation marker before sending a request. KSIP trusts that ingress
socket. A From header by itself proves no identity. The feature defaults
to off and the dispatcher requires the `dns-pin` build.

One `X-Consultation-Of` header on an initial INVITE carries the original
Call-ID. The supported subset is 1–200 ASCII letters, digits, dots, at
signs, underscores or hyphens. The header is consumed before the policy
receives the request. A consultation still requires an authorized relay
decision for the dialed extension. The policy cannot select a peer by IP.

The native owner matches the exact user and Call-ID, the configured local
From domain, ingress endpoint and generation. It binds a pending request
to a unique confirmed dialog using the original transaction ID. This
association survives expiration of the original INVITE transaction.
When the policy returns, KSIP checks that the dialog still exists,
is unambiguous and has no BYE pending. A second accepted tag revokes
consultation eligibility. A repeated final response after BYE still
travels back to the caller without granting consultation authority.

| Condition after the policy allows relay | Outcome |
| --- | --- |
| No marker | Normal least-loaded selection |
| Malformed, duplicate or self-referencing marker | 400 |
| Unknown, ambiguous, expired, terminating, foreign or replaced original | 481 |
| Original peer drained, unhealthy or without a current DNS pin | 503 |
| Live matching original and available member | Reserve that member and send one initial branch |

An existing dialog can end while its member is draining. New consultation
calls cannot bypass a drain or retry on another member. This profile
leaves REFER handling to the endpoints. It does not join dialogs across
nodes or provide a persistent transfer store.

[Two-Asterisk checks](../../benchmarks/asbc/dispatch/README.md) ·
[Kamailio comparison](../../benchmarks/asbc/dispatch-reference/README.md)
