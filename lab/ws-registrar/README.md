# Native WS/WSS registrar wire lab

Run both commands from the repository root on a Linux Docker host.

```sh
KSIP_OUTBOUND_WIRE=1 sh lab/ws-registrar/run.sh
KSIP_WS_CALLS=1 sh lab/ws-registrar/run.sh
```

The lab uses `ksip-dev:0.2.2`, the warmed `ksip-registry` and `ksip-cache`
volumes, and previously built `artifacts/rust-production.wasm` and
`artifacts/location.wasm`. Forge builds the browser-edge server offline.
The runner uses Docker with networking disabled. Each invocation creates
throwaway SHA-256 Digest credentials and a TLS certificate for localhost.

| Invocation | Cases | Assertions |
|---|---:|---|
| No flags | 19 | OPTIONS, authentication, connection-bound nonces, ownership, refresh, disconnect, denied INVITE and listener health |
| `KSIP_OUTBOUND_WIRE=1` | 19 + 8 | Also checks negotiated replacements, stale CSeq, principal checks, old connection close, sibling reg-ids, removal and legacy ownership |
| `KSIP_WS_CALLS=1` | 8 | Uses the location guest with `registrar_calls=true`. Checks successful dialogs, moving a registration during a call, subsequent routing, q preference, removal, CANCEL, forged and stale callers |

Run the commands separately. The first profile deliberately denies call
relay. The second uses live client sockets for both ends of a call and
checks the original dialog's BYE and the next INVITE on different sockets.
Both profiles exercise WS and certificate-verified WSS. See the
[deployment limits](../../docs/adr/registered-websocket.md). Run the browser
and PBX labs separately for SIP.js, media and upstream interoperation.
