# 04 — Privacy, security, access and retention

SIP often contains subscriber identifiers, dialed numbers, IP addresses, digest credentials, private topology, push parameters and SDP/media security material. HEP is not anonymization or secure storage. Default HEP disabled; enabled production profile sanitized, encrypted or isolated trusted links, restricted access, short retention. Never enable unrestricted packet/body capture because the UI can display it.

## Threat model

| Threat | Control |
|---|---|
| Compromised guest attempts raw capture/security override | Host-only capture policy, no arbitrary export endpoint or privileged trace API exposed to WASM. |
| Credentials and tokens in SIP headers/body | Case-insensitive structured redaction including repeated headers, compact aliases, URI parameters and folded/malformed input; fail closed for capture. |
| Exporter connection interception | TLS with certificate verification or explicitly trusted private network; HEP auth chunk is not encryption; no insecure fallback. |
| Spoofed HEP producer | Collector ingress ACL/firewall, authenticated/encrypted transport where supported, trusted agent IDs inventory; capture ID alone is not authentication. |
| Cross-tenant historical searches | Enforce server-side isolation, not UI filters; separate HOMER deployments/storage/network scopes when pinned version lacks proven tenant RBAC. |
| URL/trace exposure | Authorize lookup, encode Call-ID, bounded time range, no token in link; avoid external referer leakage. |
| Retention/backups leak data | TTL, disk limits, catalog cleanup, backup expiry/encryption, access/audit and deletion verification. |
| Collector saturation or payload amplification | Size caps, rate, byte queue, retention/ingest tuning, isolated resources. |

## Redaction pipeline

Parse and select bounded capture copy without changing network message. Remove entire Authorization and Proxy-Authorization values (and Authentication-Info/Proxy-Authentication-Info), custom auth/cookie/API-key headers, configured sensitive headers, sensitive URI parameters including pn-prid/pn-param or provider-specific tokens, SDP ICE passwords, crypto key parameters and other sensitive body data. Avoid logging auth challenge secrets, raw nonce and token material unless separately reviewed. P-Asserted-Identity, From, To, Contact and Call-ID can disclose identities; decide policy per environment. Header names case-insensitive, compact forms/duplicates, multiple Contact values, URI and display-name fields. Preserve enough structure for SIP parsing. Do not rely on substring regex alone. For malformed/unknown nested multipart data drop body or whole capture. Strip body entirely by default (including MESSAGE or SIPREC media metadata); recompute Content-Length of sanitized copy and ensure valid framing. If SDP allowed, parse and redact sensitive attributes or omit body on parse failure; allowlist required fields rather than blindly forward. Pseudonymization optional via scoped keyed HMAC for identity fields; preserve consistent correlation where intended, key rotation/version and cross-node compatibility. A pseudonymous capture is still sensitive. Do not claim exact payload if modified.

Test actual queue content and HEP datagrams, logs, traces, API results and exported PCAP for synthetic sentinel secret absence. Inspect repeated header case, compact headers, URI escaping, folded invalid values, multipart bodies, compressed/unusual content, authorization challenge responses, malformed SIP and redaction overflow. Fail-closed capture policy should increment bounded metric but not affect actual call. Auth HEP key is intentionally used on transport and must be protected separately; don't log full HEP frame.

## Access and tenant policy

Only authorized operator role may enable/disable capture, modify destination or inspect raw-ish traces. Audit configuration changes, read/export and retention changes where available. Use TLS on UI/API, SSO/least-privilege roles where supported, change defaults immediately; no default credentials committed. Restrict ingest to trusted producers; admin/API network separate. Do not expose HEP ports or DuckLake/Parquet catalog publicly. Validate HOMER edition/release authorization features through negative tests. If query/API can't enforce tenant isolation, deploy separate HOMER per trust domain or restrict to trusted central operations only; never offer cross-tenant self-service. Treat downstream trace store similarly.

## Retention and lifecycle

Set explicit time retention and disk/object storage budgets for raw/sanitized HEP, trace/log data, CDRs (independent policy), catalog and backups. Start e.g. 7 days sanitized dev/ops capture, adjust based on requirements and capacity, not assumed regulatory compliance. Configure HOMER 11 storage policy/retention using pinned schema; verify actual data/partition deletion and backup lifecycle rather than rely only on UI no-result. Maintain disk alerts and protect SIP host from collector disk exhaustion by external service isolation. Encrypt at rest where platform supports and protect catalog credentials. Document sample rate and drop windows in troubleshooting runbook, avoid capture during sensitive sessions where policy requires.

Host privacy policy is independent of routing generation. Tightening must stop admitting prohibited captures immediately and discard incompatible queued records; never retroactively promise already exported records erased. If destination trust scope changes discard prior queue rather than forward it. Log audit metadata only.
