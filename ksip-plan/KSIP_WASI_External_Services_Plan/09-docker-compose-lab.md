# 09 — Docker Compose integration lab

This document specifies a lab extension to existing KSIP integration test stack. It is a template, not a verified runnable Compose configuration: actual KSIP binary, configuration keys, component fixtures, service versions/images and test runner must be implemented or adapted in target repository. Use Docker Compose validated with pinned images, synthetic data, no real outbound Internet services. No new language SDK projects; minimal conformance fixtures and test-only native server/mock tooling are allowed.

## 1. Lab topology

```mermaid
flowchart LR
    U[SIPp UAC / mobile fixture] --> K[KSIP]
    K --> A[Asterisk 01]
    K --> A2[Asterisk 02 optional]
    K -->|WASI HTTP / managed HTTP| H[HTTP fixture]
    K -->|WASI TCP / managed SQL| P[PostgreSQL]
    K -->|WASI TCP / managed Redis| R[Redis]
    K -. prohibited .-> X[Deny / redirect target fixture]
    K -. existing deferred suite .-> J[Push mock]
    K -. optional HEP .-> M[HOMER 11]
    K -. optional OTLP .-> O[Collector]
    T[Test runner] --> U
    T --> K
    T --> H
    T --> P
    T --> R
```

Extend original Module Replacement Plan lab (SIPp + Asterisk, optional RTPEngine, Redis, Postgres, push mock, reference Kamailio). Reuse or isolate existing stores; **do not grant routing guest credential for native registrar or transaction storage**. Add dedicated synthetic business DB/cache roles and external I/O services. Existing HOMER addendum optional observability profile, not dependency for basic network tests.

Use private signaling network and dedicated internal services network (separate observer network if existing). Explicit approved addresses or trusted controlled DNS resolution for test profiles, no broad internet network. Test denial with separate sink on same lab network; assert it received no requests from denied attempts. Use isolated project namespace and disposable secrets; do not publish DB/Redis/HTTP fixture or core ports publicly. Test runner can inspect synthetic DB values with separate admin/test credentials, not guest principal. No privileged network capture; if network fault injection requires proxy or controlled kernel capabilities, isolate test service and document least privilege. Prefer Toxiproxy/test mock delay/drop over privileged host changes.

## 2. Compose override template

Merge with actual base `deploy/lab/compose.yaml`. Existing service keys, mounts, entrypoints/networks may differ; verify with docker compose config. Set image variables to qualified pinned tag/digest (no latest). Subnet below illustrative; change if conflict; static addresses simplify exact destination policy tests, not recommended hardcoded production IP. Use lab config matching actual service endpoints and explicit credentials/permissions. Set base signaling network as appropriate; compose merge preserves existing networks if properly specified.

```yaml
services:
  ksip:
    networks:
      default: {}
      external-io: {}
    # Use actual base image/entrypoint. Mount validated lab config and fixtures.
    # Explicitly authorize selected direct endpoints/managed services only.
    # Supply lab credential references through actual deploy secret mechanism.

  business-http:
    image: "${KSIP_HTTP_FIXTURE_IMAGE:?Set built pinned test fixture image}"
    networks:
      external-io:
        ipv4_address: 172.29.77.10
        aliases: ["billing.internal"]
    expose: ["8080"]
    # Test-only server exposing control, query, idempotency and delay endpoints.

  business-postgres:
    image: "${POSTGRES_IMAGE:?Set pinned PostgreSQL image}"
    environment:
      POSTGRES_DB: ksip_lab
      POSTGRES_USER: lab_admin
      POSTGRES_PASSWORD: "${LAB_DB_BOOTSTRAP_PASSWORD:?Set disposable lab password}"
    volumes:
      - "./external-io/postgres-init:/docker-entrypoint-initdb.d:ro"
      - "business-db-data:/var/lib/postgresql/data"
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U lab_admin -d ksip_lab"]
      interval: 2s
      timeout: 2s
      retries: 30
    networks:
      external-io:
        ipv4_address: 172.29.77.11
        aliases: ["postgres.internal"]

  business-redis:
    image: "${REDIS_IMAGE:?Set pinned Redis image}"
    command: ["redis-server", "/usr/local/etc/redis/redis.conf"]
    volumes:
      - "./external-io/redis/redis.conf:/usr/local/etc/redis/redis.conf:ro"
      - "./external-io/redis/users.acl:/usr/local/etc/redis/users.acl:ro"
    networks:
      external-io:
        ipv4_address: 172.29.77.12
        aliases: ["redis.internal"]
    # Use authenticated readiness command or runner probe; no default no-auth.

  denied-target:
    image: "${KSIP_HTTP_FIXTURE_IMAGE:?Set built pinned test fixture image}"
    networks:
      external-io:
        ipv4_address: 172.29.77.13
    expose: ["8080"]

  test-runner:
    networks:
      default: {}
      external-io: {}

networks:
  external-io:
    internal: true
    ipam:
      config:
        - subnet: 172.29.77.0/24

volumes:
  business-db-data:
```

Postgres volume path shown for conventional image layout; verify selected image version (major versions can differ), entrypoint seed semantics, healthcheck availability. Redis ACL file generated from disposable lab secret values with protected permissions, no real credentials in repository. Actual HTTP fixture image should be built from appropriate existing test fixture server or minimal Rust/native service, not a routing SDK. Add TLS fixtures with synthetic CA, correct/incorrect hostname, optional mTLS if supported. For raw WASI TCP DNS tests, verify aliases/address checks. For HTTP Standard WASI test profile set explicitly authorized HTTP (lab only) origin http://billing.internal:8080 and exact CIDR 172.29.77.10/32; production TLS required as configured. PostgreSQL/Redis TLS optional lab suite, qualify actual libraries.

## 3. Fixture contracts

### HTTP mock, independent counters

| Endpoint (synthetic) | Behavior |
|---|---|
| GET /v1/customers/alice | Return synthetic verified customer, balance/routing group. |
| GET /v1/customers/blocked | Return denied account. |
| GET /v1/slow?delay_ms=N | Sleep controlled bounded duration then response, deterministic barrier option. |
| GET /v1/oversize | Stream more than configured response cap. |
| GET /v1/error | Return 500/503, no side effect. |
| GET /v1/redirect | Redirect to denied-target:8080 or unauthorized address/port. |
| POST /v1/reservations | Idempotency key recognized; persist mock operation count/record; optionally commit then close connection to simulate unknown. |
| GET /v1/reservations/{id} | Return prior operation outcome for explicit reconciliation. |
| Lab-control metrics/barriers | Test-runner-only listener or authenticated endpoint, not guest-accessible via business method/path; assert request/effect counts and timestamps. |

Test fixtures never expose production services or real phone numbers. For unsafe direct TCP protocol tests, include separate echo/custom test endpoint and denied-target, verify network-level permission. DNS rebind test via controlled DNS fixture or injected host resolver with deterministic changes; no attacks on real systems. Test HTTP Host/authority mismatch and redirects safely with internal mock. Fault injection server configurable for repeatable barriers; use real network but no uncontrolled external queries.

### PostgreSQL synthetic schema and roles

```sql
CREATE TABLE customers (
    id bigint PRIMARY KEY,
    username text UNIQUE NOT NULL,
    balance numeric(12,2) NOT NULL,
    routing_group text NOT NULL
);
INSERT INTO customers VALUES
  (1, 'alice', 100.00, 'primary'),
  (2, 'blocked', 0.00, 'denied');

CREATE TABLE test_reservations (
    operation_id text PRIMARY KEY,
    customer_id bigint NOT NULL REFERENCES customers(id),
    amount numeric(12,2) NOT NULL
);
```

Create distinct login roles via synthetic secret provisioning, grant only required schema/table privileges (read-only role SELECT customers, write test role INSERT/SELECT reservations as needed), revoke unwanted PUBLIC/DDL/admin privileges, don't use bootstrap role in guest. For tenant isolation add scoped roles/schema or validated RLS fixture. Test prepared named query with bound username and injection-like literal. Test slow statement using safe fixture controlled pg_sleep or lock on test rows, connection acquire saturation, cancellation, confirmed commit followed by guest trap. Assert row counts, correct balance precision/null, no duplicate reservation ID; no assumption write retry safe unless explicit unique key/provider handling. Use PostgreSQL version-specific statements and driver timeout behavior.

### Redis seed/ACL

Seed `app:routing:alice` -> "primary", `app:routing:counter` -> "0", TTL test key. Dedicated allowed user with key pattern `app:routing:*` and only GET/SET/DEL/INCR plus required connection handshake commands; separate test-runner admin/inspection principal. Disable default unrestricted user, no broad command privileges for guest. Actual ACL syntax/version and auth handshake verify. Test wrong namespace, blocked command, expiration, atomic increment under concurrency, response size, ambiguous write and reattempt; native registrar store separate and forbidden to business profile.

## 4. SIP routing conformance scenarios

Use minimal contract-compatible WASM test artifacts, not new SDKs. For each mode (direct standard WASI HTTP, direct TCP Redis/Postgres and managed HTTP/SQL/Redis) exercise real operation and native route outcome. A basic test flow: SIPp sends INVITE alice; guest checks external account/cache; allowed routes to Asterisk primary; blocked returns legal failure policy; Asterisk answers, ACK/BYE complete. Compare actual wire signaling, external effect count, result interpretation and cleanup. For raw database client: minimal fixture must negotiate real protocol/query or qualified existing compatible library; echo alone proves sockets not driver compatibility. If driver incompatible, document and mark that specific client unsupported, not fake support. Test standard HTTP/managed HTTP same endpoint with separate profile (no direct TCP bypass), raw TCP distinct protocol fixture. Include parallel calls with slow operations and CANCEL.

For deferred flow use existing TSILO/registration fixture or push mock. Start external operation then return native defer, wait for result, resume old generation, verify native branch. For direct short async scenario maintain one Store till completion; send CANCEL while waiting and verify no later forwarding. Retransmission during wait should not create duplicate I/O. Guest trap after remote write should not trigger blind fallback. Record SIPp assertions and independent mock counters/SQL/Redis values.

## 5. Runner and evidence

Implement repository files:
```text
deploy/lab/
  compose.yaml
  compose.external-io.yaml
  config/external-io.toml
  external-io/
    http-fixture/
    postgres-init/
    redis/
    tls/
  run-tests.sh
tests/external-io/
  fixtures/
  unit/
  integration/
  faults/
  performance/
```

Proposed commands to adapt (not executed here):
```bash
docker compose -f deploy/lab/compose.yaml \
  -f deploy/lab/compose.external-io.yaml config
docker compose -f deploy/lab/compose.yaml \
  -f deploy/lab/compose.external-io.yaml up -d --build
# Runner polls actual authenticated readiness and performs fixture seed.
docker compose -f deploy/lab/compose.yaml \
  -f deploy/lab/compose.external-io.yaml run --rm test-runner --suite external-io
docker compose -f deploy/lab/compose.yaml \
  -f deploy/lab/compose.external-io.yaml down
```

Use distinct Compose project per test run; only remove disposable project volumes via explicit runner teardown. Fixture controller records actual network access and effect counters; include independent host socket/egress assertion that denied targets not contacted. Use bounded readiness waits, test deadlines, nonzero failed required scenarios, extract sanitized packet traces/results/logs before cleanup. Run reference basic SIP suite (with no external I/O) and previous HOMER optional suite to detect regressions. Include storage/network/service unavailable, invalid config and hot reload. Record qualified versions and actual commands/results, not just successful Compose syntax.
