# Local routing fixture

Mount lab.toml and the chosen compiled component in the same read-only
directory as server.toml and router.wasm. Start KSIP with
`--config /lab/server.toml`. The fixed health URI remains native. Requests
to `sip:route@sip.lab.invalid` use the component. The lab has no relay
capability. Use only trusted, locally built components in this phase.

The closed format requires server, routing and application tables. Reject
duplicate and unknown keys, invalid UTF-8, configs over 64 KiB and missing
required settings. The numeric listener has a nonzero UDP port. Workers range
from 1 to 16 and queue capacity from 1 to 256. The component is a single
relative .wasm filename, a regular file up to 8 MiB, with no symlinks or
directory traversal. The optional allow_edits flag defaults to false.
Edits remain private to each invocation and cannot change protected headers.

Only the application table goes to the guest. The host's typed validation
implements the closed schema in application.schema.json. Use lowercase ASCII
DNS labels of 1 to 63 characters with no leading or trailing hyphens and a
total length of at most 253. Serialize as compact UTF-8 JSON. The lowercase
hex SHA-256 digest covers those bytes only. Both generation and state schema
start at 1. No host paths or worker settings cross the ABI.

This format supports one local lab deployment. General application schemas,
signed packages, named services and reload semantics are later gates.

# Proxy configuration fixture

The optional `[proxy]` table is host-only; it is not included in the guest JSON snapshot or its digest. Omit it to leave proxy forwarding unconfigured. When present all fields are required and unknown fields are rejected:

```toml
[proxy]
advertised = "172.29.83.10:5060"
trusted_ingress = "172.29.83.12:5060"
upstream = "172.29.83.11:5060"
target_domain = "target.lab.invalid"
```

Endpoints must be numeric unicast IP addresses with nonzero ports and pairwise distinct; IPv4-mapped IPv6 addresses are normalized. The upstream may not equal the advertised endpoint or a specifically bound listener. For a wildcard listener, an upstream on the same port is permitted, so deployment must ensure it is not another address of the local host. A target domain is a lowercase DNS name, not an IP literal. Validation does not itself enable forwarding or establish authorization. The example addresses are synthetic.

An optional `[proxy.group]` table defines a fixed alternate endpoint and two logical service names. All fields are required when it is present:

```toml
[proxy.group]
alternate = "172.29.83.13:5060"
serial_domain = "serial.lab.invalid"
parallel_domain = "parallel.lab.invalid"
```

The alternate uses the same unicast and nonzero-port checks and must differ from all other proxy endpoints and a specific local listener. The serial and parallel domains must be distinct lowercase DNS names, different from the primary target and local application domain. The primary target must also differ from the local domain. The alternate shares the primary target domain; group settings remain host-only and do not themselves enable forwarding. To use `[media]` with a group, set `media_single_dialog = true` in `[proxy.group]` only when both direct endpoints are known to create at most one dialog per branch. This is an operator assertion, not a property KSIP can verify. The RTPengine control endpoint must differ from the alternate and all other SIP endpoints. The WebRTC media bridge cannot be combined with a group. In this profile KSIP uses a host-derived `ksip-fork-` Call-ID for each RTPengine branch; ordinary SIP Call-IDs beginning with that prefix are rejected by media admission to prevent collisions.

An optional `[registrar]` table enables the restricted native REGISTER fixture:

```toml
[registrar]
credentials = "users.ha1"
nonce_ttl_seconds = 30
advertised = "172.29.85.10:5060"
```

`users.ha1` must be a bounded regular file alongside the configuration, with no symlink or traversal. Each nonempty line contains `username:realm:ha1`, where the realm exactly matches the application domain and HA1 is lowercase hexadecimal SHA-256 of `username:realm:password`. Provision this file separately, mount it read-only, and never commit or log it. Usernames are ASCII letters, digits, hyphen, underscore or period. Nonce TTL is 1–300 seconds. The registrar fixture cannot be combined with `[proxy]` or the C# clock profile. The application JSON and digest do not include any registrar settings or credentials.
