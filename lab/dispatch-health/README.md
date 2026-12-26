# Dispatcher health lab

This isolated Docker lab uses synthetic UDP DNS and SIP responders. It verifies health selection, a 503 when neither target is available, and operator drain: a pending transaction stays on A while a new INVITE selects B. It does not test Asterisk, media or production readiness.

Build the KSIP multi-stage image with `--build-arg KSIP_FEATURES=dns-pin -t ksip:dispatch`, create `artifacts/proxy.wasm`, then run `sh lab/dispatch-health/run.sh` from the repository root. The lab creates a dedicated temporary volume for the operator socket and removes it during cleanup.

To opt in, set `control_dir` under `[dispatcher]` to an existing absolute Linux directory owned by the KSIP effective UID with mode `0700`. Its ancestors must be owned by that UID or root and not be writable by other users, except root-owned sticky directories such as `/tmp`. The server creates `dispatcher.sock` with mode `0600`, rejects an existing path, and removes only the socket it created on clean shutdown. A stale socket after an unclean shutdown requires operator inspection and removal.

A local authorized client can connect to `dispatcher.sock` and send exactly `drain <member-id>\n` or `resume <member-id>\n`. A valid command returns `OK\n`; invalid or unknown members return `ERR\n`. Draining prevents new reservations but does not terminate or move in-flight transactions or established dialogs. Health checks continue during drain. This local control channel has no network listener, authentication protocol, status query, persistence or remote administration; access relies on the private directory and socket permissions.
