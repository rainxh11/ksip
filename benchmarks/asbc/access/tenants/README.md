# Two tenants on the same upstream

Two WebSocket connections register through one access router. Alice belongs
to the blue tenant and Bob to green. Both send REGISTER before the test
PBX responds to either. The PBX verifies each SHA-256 Digest response
against a different generated password and the expected transaction.
The credentials live only in the isolated trial.

After the [access build](../README.md#build), run these commands from
the repository root with PowerShell 7 and Linux Docker.

```powershell
./benchmarks/asbc/access/tenants/reference.ps1
foreach ($target in 'rust','go','csharp') {
    ./benchmarks/asbc/access/tenants/run.ps1 -Target $target
}
```

The [KSIP probe](probe.py) and [Kamailio reference](reference.py) run
with `--network none`. Each must reject a token used for the other SIP
user before contacting the registrar. Once both bindings are confirmed,
each of the following calls must reach only the intended WebSocket.

| Upstream destination | Expected result |
| --- | --- |
| `m-alice.blue` | Alice receives INVITE, ACK and BYE |
| `m-bob.green` | Bob receives INVITE, ACK and BYE |
| `m-alice.green` | Rejection, neither device rings |
| `m-bob.blue` | Rejection, neither device rings |

On 2026-12-27 all four targets passed all five checks, including eight
answered dialogs with BYE confirmation in total. The reference rerun
with separate passwords also passed. The Kamailio challenge uses a fixed
test nonce and its HTTP helper computes the response. KSIP uses random
nonces and a per-account credential snapshot. All service addresses are
loopback. This checks distinct SIP usernames, which KSIP requires across
tenants. It does not cover a shared username, live credential rotation,
multiple upstreams or expiry during a call.
