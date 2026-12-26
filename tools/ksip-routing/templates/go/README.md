# KSIP Go routing starter

Edit `policy/policy.go` to change the policy. This example replies to OPTIONS, relays only the exact lab INVITE, drops ACK/CANCEL, and rejects other methods or destinations. The host remains responsible for authorization and SIP transaction behavior.

Build and run the native policy tests with Docker (Linux x86-64):

```sh
docker build --output type=local,dest=out .
```

The result is `out/policy.wasm`, a `ksip:routing/router@0.1.0` component. Docker downloads pinned toolchains and dependencies on the first build. No KSIP image or repository is required. Do not edit the staged `wit` contract without coordinating an ABI change.
