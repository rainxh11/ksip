[KSIP](../README.md) / [Write a policy](writing-a-policy.md) / [API](routing-api.md) / **Equivalent syntax** / [Route examples](kamailio-comparison.md) / [Module map](module-map.md)

# Kamailio syntax in KSIP Rust, Go and C# policies

In a KSIP starter, read the SIP method and request URI from function
arguments, use ordinary Rust, Go or C# control flow and return a routing
decision. The host manages the SIP transaction. Use the
[0.1.0 starters](writing-a-policy.md#generate-a-project) to try the
equivalents below.

| I want to… | Look here |
| --- | --- |
| Read `$rm` or `$ru`, write a condition, or call a named route | [Inputs and control flow](#inputs-and-control-flow) |
| Reply, stop processing or relay a call | [Terminal decisions](#terminal-decisions) |
| Set `$du`, retry on 503 or ring two PBXs | [Destinations and branches](#destinations-and-branches) |
| Inspect a source address, a header or the message body | [Beyond the two arguments](#beyond-the-two-arguments) |
| Port transaction logic, shared state or module calls | [No starter equivalent](#no-starter-equivalent) |

The tables compare **policy decisions**. The generated adapter calls a
function with two strings. KSIP checks its result against the active host
profile and transaction. A returned target alone cannot authorize a relay.

## Inputs and control flow

These are the editable entry points for a generated project.

| Language | File | Signature |
| --- | --- | --- |
| [Rust](../tools/ksip-routing/templates/rust/src/lib.rs) | `src/lib.rs` | `pub fn route(method: &str, uri: &str) -> Decision` |
| [Go](../tools/ksip-routing/templates/go/policy/policy.go) | `policy/policy.go` | `func Route(method, uri string) Decision` |
| [C#](../tools/ksip-routing/templates/csharp/Policy/Policy.cs) | `Policy/Policy.cs` | `public static Decision Route(string method, string uri)` on `Starter.Policy` |

Each row shows an expression or fragment inside that entry point. In the
helper example, define `desk` or `Desk` to return a decision. The
[complete listings](kamailio-comparison.md) show the surrounding types.

| Kamailio | Rust | Go | C# |
| --- | --- | --- | --- |
| `request_route` | `route` | `policy.Route` | `Policy.Route` |
| `$rm` | `method` | `method` | `method` |
| `$ru` (read) | `uri` | `uri` | `uri` |
| `is_method("INVITE")` | `method == "INVITE"` | `method == "INVITE"` | `method == "INVITE"` |
| `!is_method("INVITE")` | `method != "INVITE"` | `method != "INVITE"` | `method != "INVITE"` |
| `$ru == "sip:100@sip.lab.invalid"` | `uri == "sip:100@sip.lab.invalid"` | `uri == "sip:100@sip.lab.invalid"` | `uri == "sip:100@sip.lab.invalid"` |
| `is_method("INVITE") && $ru == $var(line)` | `method == "INVITE" && uri == line` | `method == "INVITE" && uri == line` | `method == "INVITE" && uri == line` |
| `$var(line) = $ru;` | `let line = uri;` | `line := uri` | `var line = uri;` |
| `route(DESK); exit;` | `return desk(uri);` | `return desk(uri)` | `return Desk(uri);` |
| `# comment` | `// comment` | `// comment` | `// comment` |

Method tests here compare literal strings. The incoming `uri` includes
any port and URI parameters. Exact equality intentionally rejects
`sip:100@sip.lab.invalid;transport=udp` when the rule names only
`sip:100@sip.lab.invalid`. Use a SIP URI parser if you need general URI
equivalence. A local variable lasts for the current call
to the function. It cannot retain a value for the next SIP message.

## Terminal decisions

For the Kamailio column, assume a request route and an `exit;` after the
action. The other columns show **values to return**. Go uses the starter's
`sip` import. C# uses `Ksip.Sdk` and the starter's `Drop` record.

| Intent | Kamailio | Rust | Go | C# |
| --- | --- | --- | --- | --- |
| Reject a call | `sl_send_reply("403", "Forbidden");` | `Decision::Reply(403, "Forbidden")` | `Decision{Reply: sip.Reply{Status: 403, Reason: "Forbidden"}}` | `new Respond(new Reply(403, "Forbidden"))` |
| Report a busy line | `sl_send_reply("486", "Busy Here");` | `Decision::Reply(486, "Busy Here")` | `Decision{Reply: sip.Reply{Status: 486, Reason: "Busy Here"}}` | `new Respond(new Reply(486, "Busy Here"))` |
| Forward to an authorized target | `t_relay();` after target selection | `Decision::Relay(target)` | `Decision{Target: target}` | `new Relay(target)` |
| Propose no response | `drop;` in a request route | `Decision::Drop` | `Decision{Drop: true}` | `new Drop()` |

- **Reply.** The starter has one reply shape. It does not expose the
  choice between Kamailio's `sl_send_reply` and `t_reply`. The fixed
  INVITE proxy allows **403, 404, 405, 480, 486, 500, 503 and 603**.
  The `OPTIONS` 200 in a starter test does not let it answer a call.
- **Relay.** A successful return completes policy evaluation. Observe the
  transaction separately to learn whether delivery succeeded. The
  [Rust adapter](../sdks/rust/starter.rs) requires `&'static str` for
  both targets and reasons. Use literals or a static lookup table.
- **One decision.** The [Go adapter](../tools/ksip-routing/templates/go/cmd/policy/main.go)
  checks `Drop`, then a nonempty `Target`, then `Reply`. Populate one
  field. An empty struct yields an invalid status. The [C# SDK](../sdks/csharp/Sdk/Router.cs)
  has an optional listener argument on `Relay`. Leave it unset.
- **Exit and drop differ.** After a Kamailio reply, `exit;` stops the
  script. In KSIP, return the reply itself. Returning `Drop` instead loses
  that reply. The fixed INVITE proxy treats a drop as a routing failure.
  Keep ACK and CANCEL handling with the transaction owner.

## Destinations and branches

For an admitted INVITE to `sip:110@sip.lab.invalid`, suppose the
[host group](../config/proxy-group.toml) has A as the primary and B as
the alternate. Here are three choices for that **same** request.

| Kamailio intent | Rust | Go | C# |
| --- | --- | --- | --- |
| Set `$rd` and `$du` for A, then `t_relay()` | `Decision::Relay("sip:110@asterisk-a.invalid")` | `Decision{Target: "sip:110@asterisk-a.invalid"}` | `new Relay("sip:110@asterisk-a.invalid")` |
| Arm `t_on_failure` and try B on 503 | `Decision::Relay("sip:110@serial.invalid")` | `Decision{Target: "sip:110@serial.invalid"}` | `new Relay("sip:110@serial.invalid")` |
| Add B with `append_branch()` before relaying | `Decision::Relay("sip:110@parallel.invalid")` | `Decision{Target: "sip:110@parallel.invalid"}` | `new Relay("sip:110@parallel.invalid")` |

The group names are configuration values. The host sends the same user
at the configured target domain to the selected socket or sockets.
It checks the original user, trusted peer and allowed domains. Changing
`110` to `100`, adding a port, or choosing a group absent from the host
configuration fails authorization. There is no guest setter for `$du`.

The serial group requires an explicit 503 from A before opening B. Busy,
silence and cancellation do not authorize that step. Parallel selection
requests two branches immediately. Neither choice installs a custom
failure handler. See the [group design](../docs/adr/proxy-groups.md) and
[examples with packet checks](kamailio-comparison.md#independent-routing-recipes).

## Beyond the two arguments

The following operations have **no direct syntax in any of the three
starter functions**. The [router WIT](../wit/router.wit) describes a
wider interface. Using it requires adapter changes and an appropriate
host profile. The middle column uses WIT names.

| Kamailio | Closest host interface | Boundary |
| --- | --- | --- |
| `$si`, `$sp`, `$proto` | `request-metadata()` → `source-address`, `protocol` | Observed transport metadata. The fixed proxy checks `trusted_ingress` itself |
| `$rU`, `$rd`, `$rp` | `request-metadata()` → `request-uri` | Whole string only. Use a SIP URI parser for general component extraction |
| `$hdr(User-Agent)`, `is_present_hf("User-Agent")` | `headers("User-Agent")` | Ordered byte values. Distinguish an empty list from a host error |
| `$ci`, `$fu`, `$tu` | `headers("Call-ID")`, `headers("From")`, `headers("To")` | Raw field values require parsing. A Call-ID cannot substitute for a transaction handle |
| `$rb` | `body()` | Bounded bytes. No general body setter |
| `$ru = ...` | `set-request-uri(...)` | Staged edit subject to grants and relay validation. Distinct from next-hop selection |
| `append_hf(...)`, `remove_hf(...)` | `append-header(...)`, `remove-header(...)` | Staged structured edits. Protected fields and quotas apply. The group fixture disables edits |

Read the [host call restrictions](routing-api.md#host-calls) before
porting a mutation. A staged edit can still be discarded at commit.

## No starter equivalent

| Kamailio construct | What to do in KSIP |
| --- | --- |
| `t_check_trans()`, `t_is_canceled()`, `mf_process_maxfwd_header(...)` | Leave matching, cancellation and hop handling to the native host. Test retransmissions and races with real messages |
| `record_route()`, `loose_route()`, `has_totag()` | Use native dialog routing. Test ACK and BYE on the established route set |
| `branch_route`, `onreply_route`, `failure_route`, `$rs` | No generic response callback in the starter. The router world's `on-event` has no SIP response event |
| `$avp(...)`, `$dlg_var(...)`, `$sht(...)` | Local variables cannot implement transaction, dialog or shared storage. Select a supported state service and define scope and expiry |
| `save("location")`, `lookup("location")` | Use a [registrar profile](../lab/registrar/README.md). Returning 200 cannot create a binding |
| `xlog(...)` | Use native diagnostics. The router world's `log` import currently returns `unsupported` |
| `loadmodule`, `modparam`, `#!define` | Configure supported host services in TOML and compile policy as code. No module loader or configuration preprocessor |

For more mappings see the [module guide](module-map.md). The Kamailio
6.0 references cover [pseudo-variables](https://www.kamailio.org/wikidocs/cookbooks/6.0.x/pseudovariables/),
[transaction handling](https://www.kamailio.org/docs/modules/6.0.x/modules/tm.html),
[stateless replies](https://www.kamailio.org/docs/modules/6.0.x/modules/sl.html),
[branches](https://www.kamailio.org/docs/modules/6.0.x/modules/corex.html)
and [route sets](https://www.kamailio.org/docs/modules/6.0.x/modules/rr.html).
