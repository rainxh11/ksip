# Phase 2 isolated routing lab

Build the Rust and Go fixture components with their documented SDK build
scripts, then from the repository root run:

```sh
docker build -t ksip:lab .
docker compose -f lab/routing/compose.yml up --build --abort-on-container-exit --exit-code-from probe
docker compose -f lab/routing/compose.yml logs --no-color > artifacts/routing/containers.log
docker compose -f lab/routing/compose.yml down --volumes
```

Both services use the same non-root Alpine image. The synthetic configuration
and each guest component are mounted read-only; the Docker network is internal.
The probe waits for native health, drives SIPp OPTIONS and unknown-method traffic,
and checks decisions, failures, private staged edits, ACK silence, and recovery
for each component. Reports, synthetic response traces, and SIPp logs are placed
in `artifacts/routing/`. This is a restricted stateless routing lab, not evidence
of transactions, forwarding, media, or production readiness.
