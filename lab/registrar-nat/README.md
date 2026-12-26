# Received UDP registrar lab

Run from the repository root after building the KSIP multistage image as `ksip:nat-lab` and the existing location-lab component as `artifacts/location.wasm` with the pinned SDK and Forge 0.2.2:

```sh
sh lab/registrar-nat/run.sh
```

The private subnet 172.29.85.0/24 is shared with `lab/registrar`; do not run those suites concurrently. Disposable credentials are generated in a private volume. The clients register synthetic Contact addresses that deliberately differ from their observed source tuples. A fresh Digest-authenticated rebind to another UDP source port must replace the previous flow; an old-source cached retransmission, wrong source, wrong account, bad password and a mismatch without bare rport must fail. The client checks that the echoed rport and received address come from the actual source and that replies do not exceed their request size. The existing real SIPp target then verifies an INVITE, ACK and BYE, followed by registration-expiry denials. The suite stores fixed markers only and removes its own containers and credential volume.

This simulates private Contact versus observed tuple; it does not create a NAT gateway or test NAT traversal, public Internet behavior, media, persistence, or production readiness.
