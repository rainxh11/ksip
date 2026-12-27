# First-cutover desk phone subscriptions

On 2026-12-26 the operator included physical SIP phones and their
subscription routes in the first private deployment cutover. This moves the relevant
P5 behaviors into the acceptance requirements for the first deployment.
Keep the original project plan as design input.

The operator subsequently deferred private `kamailio-events` integration
and physical phone testing until they provide the production server.
Retain the first-cutover requirements and the synthetic evidence while
this work is deferred. Physical acceptance remains open.

## Decision

The [initial lab](../../lab/desk-phones/README.md) uses the existing
received-UDP registrar. A committed Digest registration establishes the
source address, exact Contact and local identity. A single registrar realm
defines the lab boundary. A watched account must exist locally even if it
has no active Contact. On an initial SUBSCRIBE the configured component
receives bounded metadata, normalized From and Event headers, and an
empty body. The existing versioned routing ABI must return a relay proposal
for the exact watched user at `events.invalid`, with no listener override.
This logical name is never resolved. Native code can send only to the
configured event provider. All other decisions fail closed. A bounded
worker queue isolates the guest from UDP ingress. Reload, cluster and
mixed transport profiles are excluded.

The host owns the dialog tags, sequences, route, expiry, observed UDP
tuple, transactions and registration revision. A pending authorization
must retain its original revision. An established watch survives a
registration refresh only while the same authenticated Contact and
observed peer stay present. Rebinding or unregistering ends its authority.
The provider can send a correlated NOTIFY before the final SUBSCRIBE
response. The same provider tag must then appear on the final response.
The host forwards the notification body without interpreting XML.
Reference semantics are SIP event subscriptions and notifications,
dialog information and the presence information data format.

## Limits and next gates

- The current provider is a synthetic test peer. The host has no subscriber
  database or feature-state service. Keep the fixed private UDP path on a
  protected network with source validation. A source tuple alone cannot
  protect exposed UDP from spoofing. The operator must verify a unicast
  endpoint on the actual subnet.
- The lab uses local SHA-256 Digest for REGISTER. The deployed ASBC instead
  uses upstream Asterisk authentication and contact confirmation. Demonstrate
  rejection, refresh rollback, contact expiry, NAT and authenticated tenant
  extension mapping with the deployment's actual account model.
- `dialog` and `presence` are narrowly scoped. `as-feature-event` stays
  disabled until each initial request, refresh, cancellation and feature
  command authenticates the subscriber and the external service can verify
  the host assertion. Do not trust a phone-supplied identity header.
  Demonstrate DND and forwarding synchronization in both directions.
- Verify actual phone model behavior, provider failover and mailbox
  notifications against the private reference. No general PUBLISH,
  out-of-dialog NOTIFY, cross-tenant watch or alternate next hop is granted.
  The web and Android results do not close these gates.
- No live subscription migration or seamless restart is promised. To roll
  back, drain the lab, remove `event_peer` and restore the prior component
  and server together. The old release rejects the new configuration key.
