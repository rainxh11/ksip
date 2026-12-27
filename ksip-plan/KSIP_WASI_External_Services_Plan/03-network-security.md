# 03 — Capability-based networking and security

## 1. Trust model

Routing artifacts are authorized application code but not ambiently trusted OS processes. A network permission grants communication to a specified endpoint, not permission to access a tenant's data, all machines on a subnet, or execute arbitrary SQL. Keep native transport/registration/media/control plane and observer pipelines separate from guest networking.

### Permission subjects

Use authenticated deployment identity / component digest, application ID, tenant derived by host ingress policy, execution context (request/background), routing generation and current policy/revocation epoch. Guest cannot provide an arbitrary tenant ID or self-upgrade authority. Subject is attached to every Store/operation and every managed handle. Effective permission = configured subject policy intersected with tenant, instance quota, current revocation and deployment network guardrails. Never silently expand old generation privileges on reload. Reject candidate with unauthorized imports; deny denied operations before network I/O. Default disabled for direct network, DNS, UDP, incoming sockets, filesystem, env and privileged jobs unless specifically approved.

## 2. Operation matrix

| Operation | Baseline policy |
|---|---|
| DNS lookup | Explicitly enable; restrict names to allowed exact hostnames (or reviewed suffix); bounded resolver, rate, time, response size. |
| TCP connect | Explicit allowlist of destination IP/CIDR + port, transport, context and actual address after resolution. |
| TCP bind/listen/accept | Deny guest listeners/server by default. Allow necessary ephemeral local bind for outbound connection only under verified runtime semantics; no privileged fixed port or accept path. |
| UDP datagrams | Disabled initial release; if added, inspect every destination even on unconnected send-to, socket bind, multicast/broadcast and receive from unexpected peer, enforce datagram/rate/bytes. |
| Standard outgoing HTTP | Explicit schemes/authority/port, method/path where policy requires, redirects, resolved actual connection, headers/body limits, TLS. |
| TLS over raw TCP | Guest TLS library validates remote cert/hostname if compatible; host cannot inspect encrypted application payload. |
| Host-managed services | Named resource authorization and operation-level permissions; provider egress separately constrained. |
| SIP transport access | Only native SIP WIT for core routing; no direct access to core listener or transaction state. |
| Files/env | No inherited host env/filesystem; pass explicitly permitted config values or preopens, ideally no filesystem. |
| Raw sockets/processes | Not supported in default profiles. |

### Concrete egress rules

Use typed rule model (family-normalized IP/CIDR, exact port/range max bounded, operation, scheme, subject, optional scoped hostname rule). Deny overrides allow. Block localhost, link-local and cloud metadata, unspecified, multicast, broadcast, internal admin, Unix socket/Docker and core SIP ports unless a narrowly scoped approved deployment rule justifies an exception. Do not blanket ban private-address CIDRs: real internal billing/Redis/Postgres often use them; explicitly allow intended endpoint IP/CIDR+port and only those. Normalize IPv4-mapped IPv6, reject ambiguous host textual forms, validate IPv6 zone IDs; policy on actual numeric address. Guard OS/network namespace egress as defense in depth, e.g. firewall or service proxy; no unrestricted host network.

### DNS and raw sockets: important subtlety

A WASI socket address callback often sees a SocketAddr, not the original DNS name. A hostname allowlist alone is insufficient. Separate direct TCP permission from name resolution:
1. Prefer explicit endpoint IP/CIDR + port and independent allowed DNS names for raw sockets. This grants address-level access, not application-level hostname identity. Avoid broad shared hosting CIDRs where name-level identity is required.
2. For dynamic services, trusted host resolver may maintain per-subject approved concrete answer sets (including TTL and alias checks) for configured hostname/port. At connect, require matching current answer AND allowed address scope; handle races by pinning checked numeric address and revocation/TTL. No guest arbitrary raw-IP escape through DNS API. Shared IP can serve unrelated names; raw TCP cannot attest which application hostname is used. For true name/path restrictions use host HTTP/proxy/TLS policy or dedicated address and remote auth.
3. If pinned standard DNS implementation only offers on/off and cannot enforce allowed names, don't advertise per-name restriction; either permit explicitly scoped resolver under approved broader policy or withhold DNS import / implement compatible checked resolver. No fallback to unrestricted DNS. Prevent resolver side-channel/exfil where tenant threat model requires restricted names.
4. Revalidate CNAME/aliases and final resolved addresses, IPv4/IPv6, TTL, port and actual dial; never re-resolve untrusted hostname separately after check. Deny rebinding to unapproved addresses. Resolve each retry/redirect under policy (cached answer allowed only within policy/TTL). Apply to both HTTP and direct sockets and managed client connection establishment. DNS result exposure can itself be sensitive; not every lookup result should be returned.
5. Deny arbitrary proxy/CONNECT/tunneling and environment proxy inheritance unless separately authorized. Endpoint permitted to act as a proxy is a distinct trust decision.

## 3. HTTP-specific policy

WASI HTTP is distinct from a guest-run HTTP library over direct TCP. For WASI HTTP/managed HTTP enforce scheme (HTTPS production by default, explicit lab HTTP), canonical authority, port, method and optional normalized path restrictions, headers/body size, response/decompressed size, number of redirects, connection reuse scope. Reject user-info/ambiguous URLs, unsafe authority override, mismatched Host/TLS SNI, conflicting length/transfer semantics, explicit CONNECT and unapproved upgrades. No redirect by default; if allowed evaluate every destination, method changes, credentials stripped cross-origin, max hops and same deadline. Use exact origin/base service identity and safe URL construction, not string prefix comparisons. Deny DNS-resolved metadata/loopback and unexpected IP. Pin approved address for connection and verify TLS hostname using original authority; respect certificate trust and validity. Pool keys must separate origin/auth/tenant/trust config; avoid unsafe HTTP2 origin coalescing or cross-tenant request context. Enforce streaming body byte budget and timeout for slow headers/body, decompression bomb and response read not completed. Never assume blocking HTTP import is safe merely because it is provided by WASI.

For arbitrary HTTP over raw TCP, KSIP cannot enforce method/path/read-only policy from IP+port alone (and cannot inspect guest-encrypted bytes). Only enable TCP when that is acceptable; use server-side ACL or enforce through protocol-aware proxy. If HTTP-only profile, don't include arbitrary TCP permission for same endpoint that bypasses method/path checks.

## 4. Credentials and data authorization

| Mode | Secret handling |
|---|---|
| Managed HTTP | Named service credential reference; host attaches authorized auth/TLS identity; guest cannot read credential. |
| Managed SQL/Redis | Native pool using secret refs, dedicated least-privilege remote role/ACL per trust scope; no DSN returned to guest. |
| Direct client | Explicitly expose only needed short-lived/scoped test or production credential via narrowly authorized config/secret capability; guest can read and send it to what it is allowed to reach. |
| Guest no secret | Preferred for anonymous public/approved service or mTLS proxy; still enforce egress. |

Do not copy host process environment wholesale, and never serialize secrets in continuation state or traces. Use deployment secret provider or mounted runtime secrets. Rotate via credential epoch; old pool and direct sockets drain/revoke as policy. Remote server roles enforce allowed DB/schema/table/row rules (separate tenant principals or verified RLS), read-only/query privilege where required; do not use naive SQL keyword check. Redis ACL user/key/command rules and namespace; avoid dangerous commands and cross-tenant credentials. Direct TCP read-only cannot be proved by host. A user can build arbitrary protocol even if named endpoint "read-only"; depend on real remote enforcement and explicit policy.

## 5. Resource accounting and deadlines

Track quotas at global/node, application, tenant, Store, invocation and service levels. Admission fails typed quota/unavailable (standard WASI error as applicable); avoid denial starving unrelated tenants. Hierarchical permits acquired before operation starts; release exactly once after buffers, handles and tasks finished. Example budgets (see TOML): retained Stores, guest memory, sockets/streams/pollables/futures, direct connections, concurrent connect/DNS, in-flight HTTP, bytes per request/response/body/rate, pending host jobs and wait queue, native pool bounds, CPU and wall time. Separate DNS, TCP/TLS establishment, connection acquire, request/read/write/idle, total operation and transaction deadline. Use monotonic time; use minimum of remaining transaction, invocation and service caps. Cancel when owner no longer permits operation; no new network call after cancellation/deadline. For WASI standard implementation verify which limits can actually be enforced (e.g. resource table quotas vs network byte counting); implement wrappers or isolate with deployment constraints, do not claim hypothetical hooks suffice.

Resource exhaustion: reject promptly with bounded error; keep core ingress/transaction executor capacity reserved. Bound any returned row/response data, resource handles and guest allocation. Do not buffer unknown-size payload in memory; stream within quotas. Direct background tasks/listeners disabled; no unbounded polling subscriptions or lingering sockets across invocation. Isolation tests check multiple tenant workloads, one guest intentionally holds pool handles or loops.

## 6. Audit and negative tests

Audit deploy, permission changes, revocations and denied operation counts with sanitized service/policy ID and error category. Never log raw headers, URLs with user info/query, DSNs, SQL bind values, Redis keys/values, auth tokens or actual subscriber identities by default. Verify bad host, port, literal IP, IPv4-mapped IPv6, rebind, redirect, proxy, loopback/metadata/admin, DNS egress, bind/listen, UDP loopholes, stale credential, cross-tenant handle, timeout and quota behavior using isolated synthetic lab and OS-level attempted connection observation. Test control-plane/observer services inaccessible unless explicitly granted.
