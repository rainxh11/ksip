# Isolated external service controls

Run in Linux Docker with the repository's `ksip-dev:0.2.2` toolchain available.
The network is internal, has no published ports, and requires 172.29.77.0/24
to be free. From this directory choose an unused project name and run

```sh
docker compose -p ksip-io-check up -d --wait --wait-timeout 90
docker compose -p ksip-io-check run --rm --no-deps -T test-runner
docker compose -p ksip-io-check run --rm --no-deps -T postgres-check
docker compose -p ksip-io-check --profile verify down -v
```

Always run the final command for this disposable project, even after a
failure. The offline initializer creates random credentials and a one-day
test CA. No key, ACL, database or secret is written to the checkout.
The private service volumes never mount in KSIP. Mount `client-secrets`
read-only at `/run/ksip` in the native process running as UID 10001.
Never preopen that directory for a guest. Credentials provided directly
to conformance guests must be limited to the disposable guest accounts.
These controls validate the fixtures independently of Wasmtime.

| DNS name | Lab IP | Contract |
| --- | --- | --- |
| billing.internal | 172.29.77.10 | HTTP 8080, TLS 8443 with `ca.pem`, bounded TCP echo 9000 |
| postgres.internal | 172.29.77.11 | PostgreSQL 17.7 on 5432, SCRAM, database `ksip_lab` |
| redis.internal | 172.29.77.12 | Redis 7.4.7 on 6379, no default user, keys under `ksip:*` only |
| denied.internal | 172.29.77.13 | Redirect destination, records requests before returning 403 |
| test-runner | 172.29.77.30 | The only source allowed to query or reset HTTP counters on port 9090 |

Database and Redis users are `ksip_guest` and `ksip_service`. Read their
disposable passwords from `postgres-guest`, `postgres-service`, `redis-guest`
and `redis-service`. The SQL guest reads customer decisions. Only the
managed role can insert into the reservation table. Redis admits the
bounded command set in [initialize.sh](initialize.sh). SQL and Redis are
plaintext on this isolated network. These settings are unsuitable for
production. The HTTP credential in `http-token` is for the native host.

Use GET on `/allow`, `/authenticated`, `/large`, `/redirect`, `/drop`,
`/v1/error`, `/v1/customers/{alice,blocked}` and `/slow`. The last endpoint
defaults to two seconds. `/v1/slow?delay_ms=N` accepts 0 through 5000 ms.
Use POST on `/v1/reservations` with an `Idempotency-Key`, at most 4 KiB of
data and optional `X-Lab-Commit-Drop: 1` to simulate a lost response.
Reconcile with GET on `/v1/reservations/{key}`. Each fixture process keeps
at most 1,024 operations in memory. On the control listener use GET
`/counts`, POST `/release` to open the wait barrier and POST `/reset` to
clear test counters and close it. Reserve the control address for the
test harness. Do not grant guest access to that port.

The Linux Docker run on 2026-12-27 passed both verification commands with
exit 0, including TLS hostname rejection, denial controls, TCP half-close,
unknown write reconciliation, Redis namespace and command denial, 12
concurrent increments, expiry, SQL parameter binding, forbidden guest write
and duplicate reservation handling. The project and its four named volumes
were removed. These results do not qualify any guest library.
