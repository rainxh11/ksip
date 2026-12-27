[KSIP](../README.md) / [Write a policy](writing-a-policy.md) / **API** / [Route comparison](kamailio-comparison.md) / [Module map](module-map.md)

# Routing API and component ABI

The KSIP routing API passes SIP request data to a WebAssembly component
and returns a proposed action to the Rust host. The host checks the
policy's permissions and the current transaction before it acts.

The [canonical WIT](../wit/router.wit) defines which values can cross
that boundary. Its package is `ksip:routing@0.1.0` and its world is
`router`. The selected host profile determines which operations the
component can request.

For example, a `relay` value can be well-formed, pass component validation
and still be refused because the user changed or a CANCEL arrived while
the policy was running.

## Choose an integration level

| Level | Input | Result | Use it for |
| --- | --- | --- | --- |
| Generated Rust, Go or C# policy | Method and request URI | Local reply, logical relay or drop | Exact-number dial plans and unit tests |
| Generated TypeScript or Dart policy | Immutable metadata object | Synchronous decision | Experimental JavaScript-based policies |
| Generated bindings for the complete world | Initialization, borrowed context and events | WIT result with a decision or typed error | Reading permitted headers, authorized edits or supported service completions |
| Native server | Validated proposals, transport and transaction state | SIP packets and state changes | Admission, routing, timers, registration and commit |

A new toolchain must produce a component matching the imports and exports.
Plain core WASM, a WASI executable and a component importing unrestricted
network or filesystem access do not satisfy the strict profile.
Validate the import list, instantiate in Wasmtime and exercise both positive
and negative requests. See the [ABI notes](../docs/adr/component-abi.md)
and [starter checks](../docs/routing-starters.md).

## Exports and lifetime

The following signatures are from the router world. The surrounding
`use` declarations and record definitions live in the WIT file.

```wit
export initialize: func(config: initialization) -> result<_, host-error>;
export on-request: func(ctx: borrow<context>) -> result<decision, host-error>;
export on-event: func(ctx: borrow<context>, ev: event) -> result<decision, host-error>;
```

1. The [runtime](../crates/runtime/src/lib.rs) instantiates a fresh store
   and calls `initialize` before dispatch. Initialization must tolerate
   repetition. Validate the application schema here and avoid external
   effects.
2. The host enables a borrowed context for the handler. Read or stage
   only the fields needed for this decision. A context expires on return.
3. The host validates the result. The selected native path then checks
   admission, the requested target and transaction state. An obsolete
   result cannot grant a new branch.
4. A supported completion gets another invocation. Keep only bounded
   continuation data. A saved context handle, guest pointer or global
   variable cannot recover the previous store.

### Initialization

| Field | Type | Meaning |
| --- | --- | --- |
| `generation` | `u64` | Identity of the selected deployment |
| `config-json` | `list<u8>` | Application snapshot as UTF-8 JSON |
| `config-digest` | `string` | Digest of the application bytes in the TOML configuration path |
| `state-schema` | `u32` | State compatibility version. The Rust, Go and C# starters reject zero |

In the [configuration fixture](../config/README.md) the application
snapshot looks like `{"domain":"sip.lab.invalid"}`. The SHA-256 digest
covers those compact bytes. Host listener addresses, credential files and
proxy grants are outside it. Comparing that digest alone cannot establish
that two servers have the same relay permissions.

### Request metadata

| WIT field | Type | How to interpret it |
| --- | --- | --- |
| `method` | `string` | SIP method token. Handle unknown methods explicitly |
| `request-uri` | `string` | Entire request URI, distinct from the network next hop |
| `source-address` | `string` | Source observed by the host. Treat it as transport metadata |
| `listener` | `string` | Local listener supplied by the host |
| `protocol` | `transport` | `udp`, `tcp`, `tls`, `ws` or `wss`. Availability varies by profile |
| `transaction-id` | `option<string>` | Opaque correlation value when available. Never construct one from Call-ID |
| `revision` | `u64` | Version of the snapshot used for this invocation |

The [TypeScript](../sdks/typescript/src/index.ts) and [Dart](../sdks/dart/lib/ksip.dart)
adapters expose `method`, `uri`, `source`, `listener`, `transport`,
`transactionId`, `revision`, `generation` and `stateSchema`. Revision
and generation use decimal strings to retain integer precision. Both
SDKs are pre-alpha and experimental. Their [bridge](../docs/adr/js-routing.md)
has no access to headers, edits, configuration bytes or service operations.

## Host calls

All context methods return a WIT `result`. Read errors separately from
empty values. Each operation charges the invocation budget.

| Call | Success | Restrictions in the router runtime |
| --- | --- | --- |
| `ctx.request-metadata()` | `metadata` | Only during the active handler |
| `ctx.headers(name)` | `list<header>` | Case-insensitive lookup, repeated fields in order, raw byte values. An absent field yields an empty list |
| `ctx.body()` | `list<u8>` | Copies bytes and spends copy budget. No generic body setter |
| `ctx.set-request-uri(uri)` | Unit | Edit grant, validated SIP or SIPS URI, at most 2,048 bytes |
| `ctx.append-header(value)` | Unit | Edit grant, valid name and value, available header and byte capacity |
| `ctx.remove-header(name)` | Unit | Edit grant, removes all matching unprotected fields |
| `host.log(level, message)` | No successful implementation here | Charged, then returns `unsupported`. Use host diagnostics |

Authentication, proxy authentication, challenge and authentication-info
headers are blocked from guest reads. Edits also protect routing and
identity fields such as Via, From, To, Call-ID, CSeq, Max-Forwards,
Contact, Route, Record-Route, Content-Length, Content-Type and their
supported compact names. Reject CR/LF injection and fail on a denied edit.

A staged change is private to the invocation. In the staged proxy API
a rejected edit invalidates the whole proposal. Valid edits are discarded
on a non-relay decision. A relay still needs authorization of both edited
request and target. The [proxy implementation](../crates/ksip/src/proxy.rs)
applies additional restrictions, including unchanged messages for group
routes. Reading your own staged header is insufficient evidence that it
appears on the wire.

## Decisions

| Variant | Payload | What happens |
| --- | --- | --- |
| `respond` | `status: u16`, optional reason | Propose a local final response. ACK cannot receive a reply |
| `relay` | URI and optional listener | Requires relay permission, a valid URI and **no listener override** in the current router runtime |
| `drop` | None | Available at the ABI boundary. The fixed INVITE proxy treats it as a failed routing decision |
| `continue-native` | None | Representable by WIT and some adapters. Rejected by the current router dispatch path |
| `suspend` | Named operation and continuation | Only the initial request in an enabled service path can request suspension |

The runtime accepts response statuses 200–699, reasons up to 256 bytes
and no control characters except horizontal tab. The fixed INVITE proxy
narrows the list to **403, 404, 405, 480, 486, 500, 503 and 603**.
A supplied reason there must contain 1–128 printable ASCII bytes. An
absent one defaults to `Response`. This explains why a unit-test OPTIONS
200 is useful while a guest cannot answer an INVITE as a PBX.

### Follow a relay to its destination

For the [group fixture](../config/proxy-group.toml), a trusted request
for `sip:110@sip.lab.invalid` admits a numeric user. Here is what different
guest proposals mean for **that same request**.

| Proposed target | Host interpretation |
| --- | --- |
| `sip:110@asterisk-a.invalid` | Single configured upstream |
| `sip:110@serial.invalid` | A first, B eligible only on explicit 503 |
| `sip:110@parallel.invalid` | Both configured branches up front |
| `sip:100@asterisk-a.invalid` | User mismatch, refused |
| `sip:110@172.29.83.11:5060` | Raw endpoint outside the logical grant, refused |
| `sip:110@serial.invalid;transport=udp` | Extra URI parameter breaks exact matching, refused |

The target domain and both group selectors are host data. Removing
`[proxy.group]` removes the two group choices. In a different profile
the native registrar can resolve a logical target to a current binding.
See [registered calls](../lab/registrar/call-README.md).

## Named service operations

See [Built-in services](built-in-services.md) for both profiles. The
named operations below use HTTP adapters, including the MariaDB reader.
The separate external profile exposes [typed managed operations](../wit/services/services.wit)
for PostgreSQL, Redis and HTTP, plus [restricted TCP](built-in-services.md#tcp-with-a-fixed-peer).
Choose one profile when configuring the host.

The [service profile](../docs/adr/named-services.md) allows one bounded
lookup for the admitted user. With the matching grants a policy could
propose the following operation record.

```text
decision       suspend
  service      route-postgres
  method       GET
  path         /route/101
  headers      []
  body         []
  timeout-ms   800
  continuation [1, 101]
```

The service must be `route-rest`, `route-postgres` or `route-mariadb`.
The user has 1–16 decimal digits and must match the request. No custom
headers or body are allowed. The timeout is 1–2,000 ms, the continuation
at most 256 bytes. Use your own versioned encoding for those bytes.
The SQL adapters own credentials and parameterized read-only queries.

An `io-complete` event carries an operation ID, the continuation and a
success or failure outcome. The runtime caps response bodies at 1,024
bytes. Check both the HTTP result and the application answer. A timeout,
cancelled call or stale completion must never become an allow decision.
The WIT event enum includes `cancelled` and `timer`. The named-service
dispatcher shown here calls the guest with `io-complete`. It grants no
general timer scheduler or second suspension.

## Errors and execution limits

| WIT error code | Policy response |
| --- | --- |
| `invalid-input`, `invalid-phase` | Check metadata and whether this operation is valid here |
| `unauthorized`, `unsupported` | Stop. Check grants, profile and actual host implementation |
| `stale-resource`, `conflict`, `cancelled` | Discard obsolete work. Do not replay the call |
| `limit-exceeded`, `timeout`, `unavailable` | Fail closed and record the host-side cause |

A guest error is distinct from a SIP denial and from a runtime trap.
The host sanitizes guest error detail. Returning a 403 is a completed
policy choice. See the [recovery lab](../lab/recovery/README.md) for the
narrow signed fallback path after an eligible precommit trap.

| Current router limit | Strict | C# profile |
| --- | --- | --- |
| Component bytes | 8 MiB | 8 MiB |
| Aggregate linear memory | 32 MiB | 128 MiB |
| Fuel | 10 million | 100 million |
| Epoch budget at 10 ms per tick | 10 ticks | 50 ticks |
| Input accounting and separate copy budget | 64 KiB each | 64 KiB each |
| Host call budget | 128 | 128 |
| Request headers | 256 | 256 |

The [runtime](../crates/runtime/src/lib.rs) enforces these budgets.
Measure latency and throughput separately. Transport and configuration limits also apply.
The [C# profiles](../docs/adr/csharp.md) permit a restricted monotonic
clock. The diagnostic profile cannot proxy. The generated proxy component
uses the UDP profile. Access components need extra exports.

## Other worlds

[Scoped routing](../wit/scoped/router.wit) defines `ksip:scoped@0.2.0`
and a separate `handle` export. [Deferred policy](../wit/deferred/policy.wit)
defines `ksip:deferred@0.1.0` with typed admission and resumption. These
are separate contracts. Changing the package name in a starter will not
supply the required handlers or enable a host feature.

For a practical example, compare the [three complete guest policies](kamailio-comparison.md).
For native facilities outside this world, use the [module map](module-map.md).
