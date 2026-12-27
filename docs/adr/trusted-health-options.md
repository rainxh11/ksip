# Health OPTIONS at the configured SIP domain

## Decision

The native `sip:health@localhost` probe stays unchanged. A proxy can opt in
to a second address for its trusted ingress by setting
`trusted_health_options = true` under `[proxy]`. It defaults to false.

The additional path matches an initial UDP OPTIONS to exactly
`sip:health@<application.domain>` from the configured `trusted_ingress`
address **and port**. It runs after normal UDP admission and native
transaction handling. Invalid transaction fields, a To tag, another method,
a different domain or another socket cannot select this alias. The usual
Max-Forwards and response construction checks run before the component.
An ACK cannot receive a reply.

The alias reaches the existing bounded stateless worker. The guest sees
the actual URI and can return a supported local response. A relay decision
cannot forward this probe. A successful response indicates that the local
policy answered. It does not prove upstream availability.

## Scope and rollback

Use the strict or `csharp-proxy` profile with a fixed component. External
jobs, reload and dispatcher profiles are excluded. Removing the option
and restarting restores the old behavior. Remove the key before rolling
back to a binary without this field.

See the [four-target test](../../benchmarks/asbc/README.md#domain-and-native-health-checks).
The SIPp driver checks the final code and an independent packet observer
rejects upstream OPTIONS.
