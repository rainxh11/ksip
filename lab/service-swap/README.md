# Service continuation across routing activation

This isolated `.90` lab holds one REST lookup for user 100, activates a signed
new routing component using SIGHUP, and releases the response only after the
server reports generation 2. The old guest must resume the original pinned
operation and produce one upstream INVITE, 200, ACK, BYE and 200; a new INVITE
must receive 403 from generation 2. The REST adapter and upstream UAS each
assert exactly one request, and the UAS rejects a request before release. The
signing key is confined to an unnetworked signer container. The lab does not
exercise PostgreSQL or MariaDB, fallback, media, or production durability.

With the integrated image and `artifacts/services.wasm` plus
`artifacts/phase5-deny.wasm` built, run from the repository root on Linux:

```sh
sh lab/service-swap/run.sh
```

`sh lab/service-swap/run.sh revoke` signs the same lookup component again
so that both generations would normally relay. After activation, the lab
sends SIGUSR1 and waits for the native service-revocation log
before releasing the held response. The held call and a new call must receive
403, the service must record one lookup, and the independent bound upstream
must observe no requests through a post-response grace period. This tests
revocation of an in-flight read-only lookup. Bytes already sent cannot be
recalled. Results go to `artifacts/service-revoke`.
