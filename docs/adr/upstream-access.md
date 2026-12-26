# Upstream-confirmed access on an isolated network

## Decision

An opt-in `[access]` profile owns one configured UDP socket toward a trusted
PBX. It has a separate event loop in the `browser-edge` build. A local
password registrar, a general proxy, transport overrides and reload cannot
share this profile. The profile has no arbitrary guest network interface.
The [control-plane lab](../../lab/access-server/README.md) exercises the
binary with a compiled policy, a synthetic identity service and a PBX.

The host checks the configured domain, allowed alias, introspection response
and native flow. It submits sanitized requests to a fixed-target WASM policy.
Before sending a REGISTER or answering a Digest challenge it checks a fresh
protected credential snapshot. It commits the location and device proof
only after a correlated PBX success. The effective lifetime is bounded by
the requested interval, the grant in the matching Contact or Expires header,
and the authorization lifetime. Closing the transport invalidates the live
binding. This can leave a PBX contact until its own expiry.

## Deployment boundaries

- Use a private, isolated network for plain SIP, WS and HTTP. Restrict the
  PBX socket by network policy. Exact source address matching provides no
  cryptographic authentication. A public deployment needs independent
  transport and identity review.
- Keep the policy component and credential file beside the TOML file.
  Snapshot format version 1 has a Unix `created_at_unix` timestamp and an
  `accounts` array of exact authorized usernames and passwords. The file
  must be regular, owned by the service UID and inaccessible to group and
  others. Atomically replace it from a trusted credential source before
  the declared maximum age, at most 300 seconds. Mount the directory so
  the replacement is visible to the refresh worker. No fallback extends
  an expired credential.
- An empty `dial_users` list disables ordinary calls. A populated list
  authorizes only the named extensions and requires a configured advertised
  route for each enabled WS or WSS listener. Header-supplied destinations
  do not expand this list. This profile uses direct PBX WebRTC media.
- Mobile push is single-tenant. `parking_host` names the PBX parking contact
  authority. Bindings, refreshes, removal and call events retain the exact
  qualified mobile address `sip:m-user.tenant-code@domain`. Android checks
  this address against the signed-in account before showing a call. The
  administrative introspection header is independent of that routing code.
  Existing clients must register again when migrating unqualified bindings.
- Give the process a private writable directory (0700) for the 0600
  effect journal. The writer reserves up to 4,096 IDs before transmission.
  A reserved ID remains consumed after a crash. A full, locked or corrupt
  journal fails closed. Gateway acceptance cannot prove handset delivery.
  Operators still need a reconciliation and retention procedure.

## Consequences

The single-owner model keeps policy decisions separate from SIP timers,
transport identity and committed effects. It also means process loss
discards active dialogs, live registrations, inactive device references
and parked calls. The journal prevents blind resubmission of the same
effect ID. It cannot restore call state. Cross-node recovery, rolling
upgrades, production capacity and complete mobile interoperation remain
open gates in the [replacement ledger](../replacement-progress.md).
