# Security boundaries for operators

This review covers the repository source. Features depend on the build and
profile. Verify the exact binary, component, configuration and infrastructure
together before using the [migration results](../STATUS.md) to plan a rollout.
Production cutover remains open.

## Privilege and trust matrix

| Principal / boundary | Authority and controls in this tree | Operator obligation / residual risk |
|---|---|---|
| Untrusted SIP and browser clients | Native parsing and admission precede policy (`crates/sip/src/lib.rs`, `crates/ksip/src/admission.rs`). Digest and registration checks are native (`crates/registrar/src/auth.rs`, `crates/ksip/src/access/registration.rs`). Browser origin checks are explicit (`crates/ws-edge/src/native.rs`). Transactions, ACK and CANCEL remain native (`crates/transaction/src/lib.rs`). | Configure actual trusted upstreams, credentials, TLS/WSS and exact browser origins. Origins are not client authentication. Prevent open relay at the network and host policy boundaries. Verify the chosen profile with unauthenticated and spoofed traffic. UDP source addresses can be spoofed. Per-process limits require upstream DDoS protection (`docs/udp-admission.md`). |
| Operator-deployed guest component | Versioned `wit/router.wit`, `wit/scoped/router.wit` and `wit/deferred/policy.wit` expose typed decisions and invocation-scoped host resources. `crates/runtime/src/lib.rs` and `crates/runtime/src/scoped.rs` enforce limits and grants. Host validates decisions and destinations (`crates/ksip/src/app.rs`, `crates/ksip/src/proxy.rs`). Deferred append is constrained by native binding revalidation. | Treat component authors and the host/runtime supply chain as trusted. Isolate hostile tenants in separate processes even with Wasm sandboxing. Grant only needed capabilities. Test denial and resource exhaustion for the actual profile. Never place credentials in guest configuration. |
| Local operator / deployer | Optional signed SIGHUP reload is restricted to supported profiles (`crates/config/src/reload.rs`, `crates/ksip/src/reload.rs`). Startup bootstrap and host configuration are operator-controlled. The dispatcher control socket accepts drain/resume commands in an effective-UID-owned `0700` directory, with socket mode `0600` (`crates/ksip/src/dispatcher/control.rs`). | Protect the process UID, configuration, bootstrap, signing key, reload files and directory ancestors. Socket access is filesystem-based, with no per-actor RBAC or audit in that control path. Do not expose it through a network proxy. Signed reload does not authenticate initial bootstrap or prove equivalent authorization for fallback. Keep fallback disabled unless equivalence is reviewed (`docs/adr/signed-reload.md`). |
| Storage and secrets | Host-owned registration snapshots and credential loading are in `crates/registrar/src/persistence.rs` and `crates/ksip/src/access/secrets.rs`. Push and accounting use separate journals/ledgers (`crates/ksip/src/push/journal.rs`, `crates/ksip/src/outbox.rs`). | Restrict secrets, private directories, ancestors, backups and filesystem access to the service identity. Protect environment references and rotations. Verify local filesystem durability, capacity, recovery and backup/restore. CDR delivery uses at-least-once semantics and local deduplication. Billing consumers must account for duplicates and incomplete event creation (`docs/adr/cdr-delivery.md`). |
| Observability reader | `crates/ksip/src/logging.rs` bounds and redacts fields and supports `NO_COLOR`. `crates/ksip/src/server.rs` emits operational counters. | Restrict log access, retention and downstream exports. Redaction is not proof that arbitrary messages, external collectors or captures contain no sensitive data. Inspect the real process and deployment logging pipeline. Do not use SIP identifiers as public metric labels. |
| External services and effects | Native code owns destinations and effects. The phase-six broker is a fixed-address, bounded lab facility (`crates/ksip/src/services.rs`). Access introspection/push settings are host-owned (`crates/config/src/access.rs`). Media and push are native (`crates/ksip/src/media.rs`, `crates/ksip/src/push/worker.rs`). Continuations recheck state (`crates/ksip/src/continuations.rs`). | Restrict egress and service reachability. Authenticate and protect each real service link, including any cleartext segment. Network isolation alone does not authenticate a peer. Reconcile ambiguous effects. Do not blindly replay sends or assume exactly-once delivery. The lab broker does not establish general production SQL/REST security. |

## Existing negative-test pointers

The following tests cover specific failure modes in the source. Run the
appropriate release gates and retain command, image and result evidence.

| Boundary | Examples |
|---|---|
| Ingress and authorization | `crates/registrar/src/auth.rs`: `authorization_parser_rejects_ambiguity_and_injection`, `bound_source_expiry_and_failed_digest_consumption`. `crates/ws-edge/src/policy.rs`: `unknown_target_foreign_route_and_unsolicited_final_fail_closed`. `crates/ws-edge/src/native.rs`: `browser_origins_require_explicit_exact_allowlist`. `crates/ksip/src/admission.rs`: `full_source_table_fails_closed_and_expires_idle_entries`. |
| Guest and lifecycle | `crates/runtime/src/lib.rs`: `rejects_real_component_with_wasi_import`, `credential_headers_are_denied_for_reads_and_edits`, `fuel_exhaustion_is_not_guest_unreachable`. `crates/ksip/src/app.rs`: `unsafe_guest_reply_and_action_are_rejected`. `crates/ksip/src/continuations.rs`: `cancelled_operation_cannot_finish`, `revocation_rejects_target_and_finishes_held_operation_once`. |
| Management and persistence | `crates/ksip/src/dispatcher/control.rs`: `rejects_unsafe_directories_existing_entries_and_preserves_replacements`. `crates/ksip/src/access/secrets.rs`: `safe_open_rejects_world_readable_symlinks_and_oversize`. `crates/registrar/src/persistence.rs`: `stale_generation_clock_corruption_and_unauthorized_snapshot_fail_atomically`. `crates/ksip/src/outbox/integration_tests.rs`: `store_schema_confusion_and_corrupt_files_fail_closed`. |
| Logging and effects | `crates/ksip/src/logging.rs`: `plain_snapshot_redaction_and_fields`, `redacts_sip_identifiers_and_formats_rate`. `crates/ksip/src/services.rs`: `unapproved_operation_is_rejected_before_queueing`, `timeout_is_bounded_and_does_not_retry`. `crates/ksip/src/push/worker.rs`: `failed_send_is_not_replayed_and_wrong_tenant_never_queued`. `crates/transaction/src/parked_native.rs`: `cancel_timeout_and_decline_prevent_late_branch`. |

## Release obligations and missing evidence

- Run as a non-root service with minimal privileges, resource limits, protected
  mounts, private service networks and explicit ingress/egress rules. Check
  effective permissions and actual listener bindings in the chosen deployment.
- Independently bind the release image, binary, lockfile, components and
  configuration to trusted provenance. `docs/release-inventory.md` describes
  an inventory, but caller-supplied image/revision and matching hashes do not
  establish build attestation, signature trust or license approval.
- Complete the security review and profile-specific negative, concurrency,
  overload, credential rotation, recovery and rollback drills against the
  same release. Validate logs from the real process, service authentication,
  filesystem assumptions and external effect reconciliation. Source tests
  and isolated synthetic labs do not demonstrate these deployment properties.
- Keep the lab separate from production. Use synthetic lab identities and
  isolated storage. Private copies, credentials and captures stay outside Git
  and distribution. Credit KSIP only for calls routed by the candidate. `STATUS.md` tracks remaining single-release interop, capacity,
  provenance and rollback gates. Do not infer production readiness from this
  matrix.
