# Native transaction edit profile

When `[routing].allow_edits = true` is explicitly configured, the standalone
trusted-ingress proxy can stage a guest relay proposal. Edits remain disabled by
default. The
native transaction owner rechecks its transaction revision, pinned generation,
source authorization, logical target and message before committing a send. The
edited request URI must retain the authorized user and use the configured source
or target domain; the selected relay target must retain the same user and the
configured target domain. The configured native destination remains authoritative.

Only `X-Policy-Trace` may be appended or removed, with at most eight values of
256 printable ASCII bytes each. `X-Remove` may be removed but cannot be inserted
or changed. Every other header must retain its original value and relative order,
and the body and request method must be unchanged. The native engine adds its own
Via, Record-Route and Max-Forwards changes. Invalid proposals fail closed; stale
revisions and generations cannot commit. A valid non-relay decision discards
staged edits. This profile does not enable edits for local registrar admission,
service continuations, or forked relay proposals.
