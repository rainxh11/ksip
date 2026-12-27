# External services for trusted SIP proxy deployments

## Scope and migration

The default linker still denies network imports. The external profile is a
separate, opt-in execution mode for one application and tenant behind a
trusted UDP ingress with one fixed upstream. Leave existing configurations
unchanged to keep the legacy, scoped and fixed service adapters. The new
profile cannot be combined with those adapters, registration, browser edge,
stream listeners, dispatcher groups, message edits or media control.
Native transaction, source, destination and generation checks still apply.

For [credential rotation](../lab/external-services/sip/rotation/README.md),
stage a second process with new grant epochs, trust roots and provider
credentials. Verify a synthetic call and check provider counters. Shift
new dialogs gradually while keeping existing transactions on their original
owner. If the canary fails, send new calls back to the previous deployment.
Drain the old owner before retiring its credentials. For an emergency
revocation, invalidate the provider credential immediately and revoke the
old process grants. Reconcile unknown write outcomes before retrying.

The [conformance lab](../lab/external-services/README.md) has complete
[data-only grants](../lab/external-services/managed.toml) to append to
[the proxy settings](../lab/external-services/proxy.toml). These examples use
an internal synthetic network. Before deployment, replace the demonstration
pins, disable lab plaintext and approve each component digest through the
deployment process. Set independent limits on the remote services and
network egress. A private IP alone does not establish service identity.

| Setting | Enforcement |
| --- | --- |
| `application`, `tenant`, `components` | One deployment, tenant equals the proxy domain, one to eight approved lowercase SHA-256 digests. Use separate processes and isolated networks for different trust domains. |
| `stores`, `timeout_ms`, `bytes` | 1–16 active guest Stores, 1–450 ms per invocation, 1–64 KiB of application data per invocation. Each Store allows 32 MiB of guest memory, 48 host resources and four outbound attempts. Admission fails immediately when full. |
| `fuel` | Optional instruction budget, up to 500 million fuel units. Fuel and the wall deadline are independent. |
| `tcp`, `dns` | Explicit private IPv4 and port pairs. Names resolve only through the host's fixed table. Direct streams are opaque. Restrict the remote role and enforce transport encryption in the guest or disable TCP. |
| `http` | Exact host, port, private address and canonical GET paths. The host chooses the scheme using the configured CA, verifies the original name and ignores ambient proxies. No redirects, cookies, custom headers or query strings. |
| `service` | Unique service name, fixed endpoint and kind, credential file, positive epoch, 1–8 connections, 1–2000 ms service timeout. A raw TCP grant cannot overlap a managed or HTTP endpoint. |
| `guest_secrets` | Optional explicit WASI environment entries for direct TCP clients. A guest can read every granted value. Only dedicated files ending in `-guest` under `/run/ksip` qualify. Never use managed credentials or the host environment. |

Mount service credentials and CA bundles read-only under `/run/ksip`.
Use ordinary files, no symlinks, with a single printable credential and
no trailing newline. Keep them out of the routing JSON. The host loads
these grants at startup. It rejects invalid material, missing capability
imports, unsupported ABI versions and unauthorized component identities
before opening the listener. Startup validates configuration and bindings.
It does not guarantee that every backend is reachable or accepts its role.

## ABI and execution

The [routing ABI](../wit/router.wit) remains unchanged. The supported
standard imports are Preview 2 version 0.2.12, with WASI IO streams and
poll, outgoing HTTP, IPv4 TCP client sockets and a pinned name resolver.
Only the explicitly credentialed direct fixture receives selected environment
entries and bounded random bytes. There is no ambient filesystem, environment,
bind, accept, UDP, Preview 1, Preview 3 or general database-driver support.

The optional [managed ABI](../wit/services/services.wit) exposes typed
operations by service name. Guest code receives data and operation IDs.
It never receives native connections, passwords or arbitrary SQL access.

* HTTP GET uses an allowlisted path with no body. POST needs an approved
  path, at most 4096 body bytes and an application-supplied idempotency key.
  An HTTP error status is a response. A provider must define its business
  meaning. The host makes no automatic retry.
* PostgreSQL uses operator-approved single statements, bound parameters
  and an independent least-privilege role. Review every statement for its
  declared read or write semantics. Use a distinct role per service and
  prohibit session mutation and transaction control. Supported cells cover
  NULL, boolean, int4, int8, text, varchar, bytea and finite NUMERIC results
  as exact decimal text. Decimal input, arbitrary SQL and transaction handles
  are unsupported. The server gets a 300 ms statement timeout and 100 ms lock
  timeout, subject to any shorter deadline.
* Redis permits only the configured subset of GET, SET with expiry, DEL
  and INCR. The host prefixes restricted keys. Enforce that namespace and
  operation set separately in Redis ACLs. Do not grant access to registrar
  keys. No scripting, pipelines, cluster redirects or arbitrary commands.

A direct async wait keeps an exclusive Store. The host deadline includes
connection setup and body reads. The separate deferred path accepts one
named managed GET before any prior attempt. The first continuation byte
must be 1 and the full value must fit in 256 bytes. Completion bodies are
limited to 1024 bytes. The native owner commits a new revision before
dispatch and retains only the generation, operation identity, bounded
continuation, target and completion channel. It can service CANCEL and
retransmissions while the Store is gone. Timeout, cancellation or revocation
suppresses stale results. A valid result consumes the revision once and
resumes in a fresh Store under the pinned generation. No recursive suspension
or automatic replay on this path.

## Operating and recovering

The usual signed reload path accepts an approved, compatible component
using the same registry. Active work keeps its original generation.
A fifth retained generation is rejected until old leases drain. Roll back
by staging the approved older artifact under a new generation number.
A routing rollback cannot undo remote writes.

For planned credential, CA, permission or endpoint changes, create a new
isolated deployment with a new credential epoch. Verify it against synthetic
traffic, move new traffic on the trusted ingress, drain old transactions
and terminate the old process. The live component switch refuses a different
registry. There is no in-place credential reload. In an emergency, send
SIGUSR1 to revoke the entire external deployment, terminate access at the
provider and rotate credentials. Revocation cancels waits and drains idle
clients. It persists for the life of that process. SIGTERM stops the process
and drops outstanding futures. An operation already sent may have committed.

Use the existing native metrics endpoint. The `ksip_io_` counters report
operations, failures, deadlines, denials, cancellations and uncertain writes.
The gauges report active operations, live Stores and peak Stores. The
`ksip.wasi.*`, `ksip.service.*` and `ksip.defer.operation` spans carry SIP
correlation and numeric facts. Managed traces use a short correlation value
from the random operation ID, never a credential, URI, SQL text or Redis key.
The outcome values 1 through 6 mean success, denied, canceled, unknown,
deadline and failed. A successful connection or HTTP response alone does
not establish a business commit. HEP carries only native signaling.

Each service has its own pool. Acquisition is bounded to 40 ms with at most
twice the slot count admitted, including active calls. Three unavailable
or deadline results without an intervening success suppress new attempts
for one second. A new authorized request can then test recovery. Investigate high
deadline or denial rates before increasing capacity. Check the provider
role, endpoint, trust chain, connection limit and response sizes. A canceled
or faulty lease is discarded. No client is transferred between deployments.

The host keeps a process-local ring of 1024 recent managed intents and
outcomes. It is diagnostic state, with no crash durability. Before using a
write in an application, persist its logical identity and provider
idempotency key in an independently authorized durable store. For an
uncertain result, look up the existing reservation or durable transaction
at the provider before considering any separate compensation. Never repeat
an increment or charge based on a timeout alone. Direct socket traffic
provides no host-visible business commit semantics. Process loss also loses
live transactions, Stores, sockets and pending callbacks.

The metrics endpoint exposes `ksip_io_stores_created_total` and
`ksip_io_stores` for external guest sessions, including validation.
The live count drops after the guest's resource table is destroyed.
A managed provider connection may remain in the native pool. During
the [registration and fork test](../lab/external-services/sip/registration/README.md),
the initial and resumed sessions both ended before the registration wait.

See the [architecture decision](adr/external-io.md) and
[SIPp interoperability record](../lab/external-services/sip/README.md).
