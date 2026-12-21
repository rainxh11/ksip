# Isolated named-service lab

This synthetic lab uses an internal Docker network `172.29.89.0/24`, with KSIP `.10`, SIPp UAS `.11`, trusted probe `.20`, fixed REST `.30`, PostgreSQL adapter `.31`, MariaDB adapter `.32`, and private database servers `.41` and `.42`. No ports are published. Build a KSIP image that supports the `[services]` configuration and a test-only `artifacts/services.wasm`, then from the repository root on a Linux Docker host run:

```sh
sh lab/services/run.sh
# Optional alternate packaged image:
KSIP_SERVICES_IMAGE=ksip:review-services sh lab/services/run.sh
```

The script builds the lab image, waits for real database and adapter health, checks allow/deny rows and counters, proves each application role cannot INSERT, stops each database and checks its adapter returns 503, then restores databases using `--no-deps`. Adapters restart to reset counters before the SIPp test. It explicitly builds the probe and runs it with `--no-deps`. The EXIT handler captures logs and removes the internal network and ephemeral volumes. Do not run another lab with the same project name or subnet at the same time. Synthetic traces, pcap and reports go under ignored `artifacts/services/`; no credential files are committed or intentionally logged.

The database containers are pinned to PostgreSQL 17.7-bookworm and MariaDB 11.8.5 by image digest. Each database and its read-only application role receive separately generated random test-only credentials through dedicated ephemeral volumes. The adapters receive only their own application credential, never an administrator credential. PostgreSQL psycopg2 `2.9.10-1+b1` and PyMySQL `1.1.1-2` are pinned Debian packages in the lab image, not KSIP dependencies. The adapters issue only parameterized `SELECT decision FROM routes WHERE extension = %s`, apply connection/query limits and return only bounded `allow` or `deny` plaintext. `/health` and `/metrics` do not count as route lookups. `/metrics` records route arrivals and completed DB reads separately.

REST allows 100, denies 103, delays 106 for 1.2 seconds and 107 for 2.7 seconds, and returns 503 for 108. PostgreSQL allows 101 and denies 104; MariaDB allows 102 and denies 105. A cancellation cannot retract an HTTP request already in flight; the relevant guarantee is that a late completion cannot trigger a SIP relay. Adapter tests and database grants demonstrate this isolated setup only; integration, authorization policy, durable operation journals and production readiness require separate evidence.
