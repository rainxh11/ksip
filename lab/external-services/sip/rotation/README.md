# Isolated tenants and HTTPS credential replacement

Use a separate KSIP process and provider grant for each trust domain. This
lab starts two such processes on the internal `172.29.77.0/24` subnet.
It then reuses the second slot to test a replacement for the first process.
Each proxy has a 384 MiB cgroup limit, two pooled connections and eight
guest Stores. Only the fixture can mint the short-lived test roots and
tokens. No credential is written to the checkout.

## Run

Use the [pinned conformance images](../../README.md) and the shared
offline registry. Run from the repository root in PowerShell 7. Keep the
external-services subnet free. The server uses the shared Forge target and
the managed test component uses a separate disposable volume. Check that no
other job owns that volume before running.

```powershell
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$common = @('--rm','--network','none','-v',"${PWD}:/workspace:ro",
    '-v','ksip-cache:/cache','-v','ksip-registry:/cache/cargo','-e','CARGO_BUILD_JOBS=1')
docker run @common ksip-dev:0.2.2 forge build --offline --locked -p ksip --bin ksip
docker run @common -v ksip-io-rotation-target:/cache/forge-target ksip-rust-sdk:0.1.0 sh lab/external-services/build-guest.sh managed
./lab/external-services/sip/rotation/run.ps1
docker volume rm ksip-io-rotation-target
```

The script removes its own Compose project and credentials on exit.
The lab derives a component digest for convenience. Use independently
approved digests and signed deployments outside the lab.

## Results on 2026-12-27

The first startup omitted required configuration and component imports.
The corrected fixture pins the echo socket, DNS and direct HTTPS origin
required by this test component in addition to managed HTTPS. Both full
rotation runs exited 0. The final run added the first check and process
limits. All six assertions passed.

| Check | Independent observation |
| --- | --- |
| CPU and handle exhaustion | Two hostile invocations failed with no provider requests. Both processes subsequently relayed calls. |
| Pool saturation | Twelve slow jobs occupied both connections in A. B reached the SIP sink through authenticated HTTPS in under 300 ms. A recovered after all twelve errors. |
| Old trust root | The candidate returned 503, zero application requests reached the new provider and no INVITE escaped. The original still routed. |
| Old bearer token and new trust root | Exactly one HTTP request reached the new provider. The candidate returned 503 with no branch. The original still routed. |
| Canary | Both old and replacement grants allowed INVITE, a synthetic upstream 486 and both ACKs. |
| Promotion | After stopping the original process and provider, a new call followed the same path through the replacement. |

The probe selects the destination process explicitly. A real rollout also
needs ingress steering, draining of existing dialogs, a rollback window and
revocation of obsolete provider credentials. This run exercises process
isolation and replacement. It does not move sockets, held transactions or
live Stores, or establish fairness inside a shared process.
