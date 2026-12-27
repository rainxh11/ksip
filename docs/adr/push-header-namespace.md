# Mobile push header names

The public access profile uses `X-Ksip-` for mobile REGISTER controls and
gateway authentication. This changes the default wire names for deployments
that previously used a vendor prefix. Configure the host before upgrading
those deployments. No private client identifiers belong in the public build.

| Direction | Headers |
| --- | --- |
| Device to KSIP | `X-Ksip-Push-Wake`, `X-Ksip-Push-Decline`, `X-Ksip-Push-Revoke` |
| KSIP to push gateway | `X-Ksip-Timestamp`, `X-Ksip-Nonce`, `X-Ksip-Signature` |

For example, set `KSIP_PUSH_HEADER_NAMESPACE=Edge2` in the **server**
environment to use `X-Edge2-Push-Wake` and `X-Edge2-Signature` with the
same suffixes throughout. Supply the middle segment alone, 1 to 32 ASCII
letters or digits. An invalid override fails closed. The value is selected
once per process. Keep the signing secret separate and retain the existing
authentication, nonce, signature and tenant checks.

Deploy the same namespace at the client, server and gateway. The parser
rejects controls from other namespaces, including requests that mix prefixes.
A wake token alone gives no routing authority. To change the namespace,
drain calls and restart with the matching environment. For rollback restore
the previous image, client and gateway configuration together. Keep local
overrides and secrets out of source control.

## Verify with synthetic credentials

Follow the [access build instructions](../../benchmarks/asbc/access/README.md#build).
From the repository root, this PowerShell command runs the Rust component,
the real host and a synthetic gateway on loopback. The gateway fixture reads
its own expected namespace independently of the host. It checks request
signatures, wake correlation, expiry and cancellation.

```powershell
docker run --rm --network none --memory 1g --read-only `
    --tmpfs /tmp:rw,nosuid,nodev,size=128m,mode=1777 `
    -v "${PWD}/scripts:/scripts:ro" `
    -v "${PWD}/benchmarks/asbc/results/access/rust.wasm:/policy.wasm:ro" `
    -e KSIP_PUSH_HEADER_NAMESPACE=Edge2 -e KSIP_TEST_PUSH_NAMESPACE=Edge2 `
    ksip:bench-access /scripts/parking_wire.py /usr/local/bin/ksip /policy.wasm
```
