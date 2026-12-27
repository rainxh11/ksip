[KSIP](../README.md) / [Write a policy](writing-a-policy.md) / [API](routing-api.md) / **Route comparison** / [Module map](module-map.md)

# One dial plan in Kamailio, Rust, Go and C#

A support desk has two PBXs. Test calls need predictable destinations.
An operator wants a busy extension, a line that rings until cancelled,
a backup queue and a hunt group. Finance has temporarily closed one line.
Everything outside the dial plan should fail closed.

Start with the [Kamailio example](#kamailio), or jump to
[Rust](#rust), [Go](#go), [C#](#c), the [syntax table](#syntax-and-gaps)
or the [packet checks](#what-to-check-on-the-wire).

## The routing contract

The lab admits new calls from a single test endpoint at `172.29.83.20:5061`.
The proxy listens on `172.29.83.10:5060`. PBXs A and B use
`172.29.83.11:5060` and `172.29.83.12:5060`. All addresses are private
fixtures. Keep this topology on an isolated network.

| Initial INVITE to `sip:<number>@sip.lab.invalid` | Policy | Expected observation |
| --- | --- | --- |
| 100 | Direct to A | A answers, caller ACKs, BYE ends the call |
| 101 | Direct to A | A is busy. No second branch |
| 102 | Direct to A | A rings. Caller can cancel before the answer |
| 110 | Serial A then B | Only an explicit 503 from A opens B |
| 111 | Parallel A and B | Two branches immediately, each with its own Via branch |
| 120 | Closed by policy | 480 and no upstream INVITE |
| 190 | Restricted | 403 and no upstream INVITE |
| Other local numeric users | No entry | 404 and no upstream INVITE |

These are **proposed decisions for new work**. A host may reject an
unauthorized source or malformed URI before the function runs. The
[PBX dial plans](../lab/asterisk/extensions.conf) implement 100–102, and
[A](../lab/asterisk/extensions-a.conf) and [B](../lab/asterisk/extensions-b.conf)
specialize 110. Use [controlled peers](../lab/faults/README.md) for
parallel answers or the separate [two-Asterisk PRACK scenario](../lab/prack-fork/README.md).
Extension 111 has no answering service in the basic PBX files.

## Kamailio

This original, lab-only configuration makes the transaction work visible.
It targets the Debian module layout used in the [reference lab](../lab/reference/README.md).
It uses a fixed source rule for initial requests and a small set of peers
for in-dialog traffic. It omits subscriber authentication, NAT traversal,
rate control and comprehensive dialog authorization. Never expose it to
untrusted networks. The reference lab runs its own, smaller configuration.

```cfg
#!KAMAILIO
fork=no
log_stderror=yes
listen=udp:172.29.83.10:5060
mpath="/usr/lib/x86_64-linux-gnu/kamailio/modules/"

loadmodule "tm.so"
loadmodule "sl.so"
loadmodule "pv.so"
loadmodule "textops.so"
loadmodule "siputils.so"
loadmodule "rr.so"
loadmodule "maxfwd.so"
loadmodule "corex.so"

request_route {
    # The two PBXs may originate in-dialog traffic.
    if (!(($si == "172.29.83.20" && $sp == 5061) ||
          ($si == "172.29.83.11" && $sp == 5060) ||
          ($si == "172.29.83.12" && $sp == 5060))) {
        exit;
    }

    if (is_method("CANCEL")) {
        if (t_check_trans()) {
            t_relay();
        } else {
            sl_send_reply("481", "No Matching Transaction");
        }
        exit;
    }
    if (is_method("ACK") && t_check_trans()) {
        t_relay();
        exit;
    }
    if (!mf_process_maxfwd_header("10")) {
        if (!is_method("ACK")) sl_send_reply("483", "Too Many Hops");
        exit;
    }

    if (has_totag()) {
        if (loose_route()) {
            route(FORWARD);
        } else if (!is_method("ACK")) {
            sl_send_reply("481", "Dialog Not Found");
        }
        exit;
    }
    if (is_method("ACK")) exit;
    t_check_trans();

    if ($si != "172.29.83.20" || $sp != 5061 || is_present_hf("Route")) {
        sl_send_reply("403", "Forbidden");
        exit;
    }
    if (is_method("OPTIONS") && $ru == "sip:health@localhost") {
        sl_send_reply("200", "OK");
        exit;
    }
    if (!is_method("INVITE")) {
        append_to_reply("Allow: INVITE, ACK, CANCEL, BYE, OPTIONS\r\n");
        sl_send_reply("405", "Method Not Allowed");
        exit;
    }
    route(DESK);
}

route[DESK] {
    if ($ru == "sip:120@sip.lab.invalid") {
        sl_send_reply("480", "Temporarily Unavailable");
        exit;
    }
    if ($ru == "sip:190@sip.lab.invalid") {
        sl_send_reply("403", "Forbidden");
        exit;
    }
    if ($ru == "sip:100@sip.lab.invalid" ||
        $ru == "sip:101@sip.lab.invalid" ||
        $ru == "sip:102@sip.lab.invalid") {
        $rd = "asterisk-a.invalid";
        $du = "sip:172.29.83.11:5060";
    } else if ($ru == "sip:110@sip.lab.invalid") {
        $ru = "sip:110@asterisk-a.invalid";
        $du = "sip:172.29.83.11:5060";
        t_on_failure("TRY_BACKUP");
    } else if ($ru == "sip:111@sip.lab.invalid") {
        # Capture the B destination in an extra branch, then select A.
        $ru = "sip:111@asterisk-a.invalid";
        $du = "sip:172.29.83.12:5060";
        append_branch();
        $du = "sip:172.29.83.11:5060";
    } else {
        sl_send_reply("404", "Not Found");
        exit;
    }
    record_route();
    route(FORWARD);
}

route[FORWARD] {
    if (!t_relay()) {
        if (!is_method("ACK")) sl_reply_error();
    }
    exit;
}

failure_route[TRY_BACKUP] {
    if (t_is_canceled()) exit;
    if (!t_check_status("^503$")) exit;
    $ru = "sip:110@asterisk-a.invalid";
    $du = "sip:172.29.83.12:5060";
    if (!t_relay()) t_reply("500", "Backup Unavailable");
    exit;
}
```

The request URI identifies the called party. The destination URI selects
a physical next hop. Keeping them separate lets both PBXs receive the same
logical user and domain. See the Kamailio 6.0 documentation for
[pseudo-variables](https://www.kamailio.org/wikidocs/cookbooks/6.0.x/pseudovariables/),
[transaction callbacks](https://www.kamailio.org/docs/modules/6.0.x/modules/tm.html),
[branch creation](https://www.kamailio.org/docs/modules/6.0.x/modules/corex.html)
and [route sets](https://www.kamailio.org/docs/modules/6.0.x/modules/rr.html).
A syntax check alone cannot establish branch order or wire equivalence.

## The KSIP host configuration

The three guest examples below share [proxy-group.toml](../config/proxy-group.toml).
For the C# component use [the C# profile](../lab/csharp/proxy-asterisk.toml).
The relevant host-only settings are shown here.

```toml
[proxy]
advertised = "172.29.83.10:5060"
trusted_ingress = "172.29.83.20:5061"
upstream = "172.29.83.11:5060"
target_domain = "asterisk-a.invalid"

[proxy.group]
alternate = "172.29.83.12:5060"
serial_domain = "serial.invalid"
parallel_domain = "parallel.invalid"
```

The host translates `sip:110@serial.invalid` into a call for
`sip:110@asterisk-a.invalid` with an eligible second branch. For 111,
`parallel.invalid` selects both branches. These group names are local
selectors. The guest never resolves them, opens a socket or schedules a
timer. Without the group configuration the proposal fails authorization.

Each listing replaces the indicated **policy source** in a fresh
[generated project](writing-a-policy.md). Keep the generated adapter and
update its tests to the table above. In particular, the stock examples
deny 101 and return 405 for unknown INVITEs. The expanded examples allow
101 and distinguish 404 from 405.

## Rust

Replace `src/lib.rs`. Every returned URI is a static string because the
[starter decision type](../sdks/rust/starter.rs) borrows static data.
The enum makes the two kinds of group selection explicit in the policy.

```rust
mod sdk;
use sdk::Decision;

#[derive(Clone, Copy)]
enum Desk {
    Echo,
    Busy,
    Ring,
    Backup,
    Hunt,
}

impl Desk {
    fn destination(self) -> &'static str {
        match self {
            Self::Echo => "sip:100@asterisk-a.invalid",
            Self::Busy => "sip:101@asterisk-a.invalid",
            Self::Ring => "sip:102@asterisk-a.invalid",
            Self::Backup => "sip:110@serial.invalid",
            Self::Hunt => "sip:111@parallel.invalid",
        }
    }
}

pub fn route(method: &str, uri: &str) -> Decision {
    match method {
        "ACK" | "CANCEL" => return Decision::Drop,
        "OPTIONS" => return Decision::Reply(200, "OK"),
        "INVITE" => {}
        _ => return Decision::Reply(405, "Method Not Allowed"),
    }
    let line = match uri {
        "sip:100@sip.lab.invalid" => Desk::Echo,
        "sip:101@sip.lab.invalid" => Desk::Busy,
        "sip:102@sip.lab.invalid" => Desk::Ring,
        "sip:110@sip.lab.invalid" => Desk::Backup,
        "sip:111@sip.lab.invalid" => Desk::Hunt,
        "sip:120@sip.lab.invalid" => {
            return Decision::Reply(480, "Temporarily Unavailable");
        }
        "sip:190@sip.lab.invalid" => return Decision::Reply(403, "Forbidden"),
        _ => return Decision::Reply(404, "Not Found"),
    };
    Decision::Relay(line.destination())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn group_selection_and_denials() {
        for (number, target) in [
            ("100", "sip:100@asterisk-a.invalid"),
            ("101", "sip:101@asterisk-a.invalid"),
            ("102", "sip:102@asterisk-a.invalid"),
            ("110", "sip:110@serial.invalid"),
            ("111", "sip:111@parallel.invalid"),
        ] {
            let uri = format!("sip:{number}@sip.lab.invalid");
            assert_eq!(route("INVITE", &uri), Decision::Relay(target));
        }
        assert_eq!(route("INVITE", "sip:120@sip.lab.invalid"),
                   Decision::Reply(480, "Temporarily Unavailable"));
        assert_eq!(route("INVITE", "sip:190@sip.lab.invalid"),
                   Decision::Reply(403, "Forbidden"));
        for uri in ["sip:999@sip.lab.invalid", "sip:110@sip.lab.invalid.evil",
                    "sip:110@sip.lab.invalid;transport=udp"] {
            assert_eq!(route("INVITE", uri), Decision::Reply(404, "Not Found"));
        }
        for method in ["ACK", "CANCEL"] {
            assert_eq!(route(method, "sip:110@sip.lab.invalid"), Decision::Drop);
        }
    }
}
```

## Go

Replace `policy/policy.go`. The [generated adapter](../tools/ksip-routing/templates/go/cmd/policy/main.go)
looks at `Drop` first, then a nonempty `Target`, then `Reply`. Construct
exactly one. A zero-value decision becomes an invalid reply.

```go
package policy

import "ksip.dev/router-go/sip"

type Decision struct {
    Reply  sip.Reply
    Target string
    Drop   bool
}

func reply(status uint16, reason string) Decision {
    return Decision{Reply: sip.Reply{Status: status, Reason: reason}}
}

func Route(method, uri string) Decision {
    switch method {
    case "ACK", "CANCEL":
        return Decision{Drop: true}
    case "OPTIONS":
        return reply(200, "OK")
    case "INVITE":
        return desk(uri)
    default:
        return reply(405, "Method Not Allowed")
    }
}

func desk(uri string) Decision {
    switch uri {
    case "sip:100@sip.lab.invalid":
        return Decision{Target: "sip:100@asterisk-a.invalid"}
    case "sip:101@sip.lab.invalid":
        return Decision{Target: "sip:101@asterisk-a.invalid"}
    case "sip:102@sip.lab.invalid":
        return Decision{Target: "sip:102@asterisk-a.invalid"}
    case "sip:110@sip.lab.invalid":
        return Decision{Target: "sip:110@serial.invalid"}
    case "sip:111@sip.lab.invalid":
        return Decision{Target: "sip:111@parallel.invalid"}
    case "sip:120@sip.lab.invalid":
        return reply(480, "Temporarily Unavailable")
    case "sip:190@sip.lab.invalid":
        return reply(403, "Forbidden")
    default:
        return reply(404, "Not Found")
    }
}
```

Replace `policy/policy_test.go`. Structural equality also catches a
decision containing both a target and a reply.

```go
package policy

import (
    "testing"

    "ksip.dev/router-go/sip"
)

func TestDesk(t *testing.T) {
    cases := []struct {
        method, uri string
        want        Decision
    }{
        {"INVITE", "sip:100@sip.lab.invalid", Decision{Target: "sip:100@asterisk-a.invalid"}},
        {"INVITE", "sip:101@sip.lab.invalid", Decision{Target: "sip:101@asterisk-a.invalid"}},
        {"INVITE", "sip:102@sip.lab.invalid", Decision{Target: "sip:102@asterisk-a.invalid"}},
        {"INVITE", "sip:110@sip.lab.invalid", Decision{Target: "sip:110@serial.invalid"}},
        {"INVITE", "sip:111@sip.lab.invalid", Decision{Target: "sip:111@parallel.invalid"}},
        {"INVITE", "sip:120@sip.lab.invalid", Decision{Reply: sip.Reply{Status: 480, Reason: "Temporarily Unavailable"}}},
        {"INVITE", "sip:190@sip.lab.invalid", Decision{Reply: sip.Reply{Status: 403, Reason: "Forbidden"}}},
        {"INVITE", "sip:111@sip.lab.invalid.evil", Decision{Reply: sip.Reply{Status: 404, Reason: "Not Found"}}},
        {"ACK", "sip:111@sip.lab.invalid", Decision{Drop: true}},
        {"CANCEL", "sip:111@sip.lab.invalid", Decision{Drop: true}},
    }
    for _, c := range cases {
        if got := Route(c.method, c.uri); got != c.want {
            t.Errorf("%s %s: got %+v, want %+v", c.method, c.uri, got, c.want)
        }
    }
}
```

## C#

Replace `Policy/Policy.cs`. Preserve the starter's `Drop` record. The
[SDK](../sdks/csharp/Sdk/Router.cs) supplies the other two decisions.
The generated bridge matches these types explicitly.

```csharp
using Ksip.Sdk;

namespace Starter;

public sealed record Drop : Decision;

public static class Policy
{
    public static Decision Route(string method, string uri) => method switch
    {
        "ACK" or "CANCEL" => new Drop(),
        "OPTIONS" => RejectOrAnswer(200, "OK"),
        "INVITE" => Desk(uri),
        _ => RejectOrAnswer(405, "Method Not Allowed")
    };

    private static Respond RejectOrAnswer(ushort status, string reason) =>
        new Respond(new Reply(status, reason));

    private static Decision Desk(string uri) => uri switch
    {
        "sip:100@sip.lab.invalid" => new Relay("sip:100@asterisk-a.invalid"),
        "sip:101@sip.lab.invalid" => new Relay("sip:101@asterisk-a.invalid"),
        "sip:102@sip.lab.invalid" => new Relay("sip:102@asterisk-a.invalid"),
        "sip:110@sip.lab.invalid" => new Relay("sip:110@serial.invalid"),
        "sip:111@sip.lab.invalid" => new Relay("sip:111@parallel.invalid"),
        "sip:120@sip.lab.invalid" => RejectOrAnswer(480, "Temporarily Unavailable"),
        "sip:190@sip.lab.invalid" => RejectOrAnswer(403, "Forbidden"),
        _ => RejectOrAnswer(404, "Not Found")
    };
}
```

Replace `Tests/Program.cs`. The test project runs these checks before
the build produces the component.

```csharp
using System;
using Ksip.Sdk;
using Starter;

var cases = new (string Method, string Uri, Decision Expected)[]
{
    ("INVITE", "sip:100@sip.lab.invalid", new Relay("sip:100@asterisk-a.invalid")),
    ("INVITE", "sip:101@sip.lab.invalid", new Relay("sip:101@asterisk-a.invalid")),
    ("INVITE", "sip:102@sip.lab.invalid", new Relay("sip:102@asterisk-a.invalid")),
    ("INVITE", "sip:110@sip.lab.invalid", new Relay("sip:110@serial.invalid")),
    ("INVITE", "sip:111@sip.lab.invalid", new Relay("sip:111@parallel.invalid")),
    ("INVITE", "sip:120@sip.lab.invalid", new Respond(new Reply(480, "Temporarily Unavailable"))),
    ("INVITE", "sip:190@sip.lab.invalid", new Respond(new Reply(403, "Forbidden"))),
    ("INVITE", "sip:999@sip.lab.invalid", new Respond(new Reply(404, "Not Found"))),
    ("INVITE", "sip:110@sip.lab.invalid;transport=udp", new Respond(new Reply(404, "Not Found"))),
    ("OPTIONS", "sip:health@localhost", new Respond(new Reply(200, "OK"))),
    ("ACK", "sip:100@sip.lab.invalid", new Drop()),
    ("CANCEL", "sip:110@sip.lab.invalid", new Drop())
};

foreach (var (method, uri, expected) in cases)
{
    var actual = Policy.Route(method, uri);
    if (actual != expected)
        throw new InvalidOperationException($"{method} {uri} returned {actual}");
}
Console.WriteLine($"{cases.Length} routing cases passed");
```

## Syntax and gaps

| Kamailio idiom | Rust | Go | C# | Boundary |
| --- | --- | --- | --- | --- |
| `request_route` | `route` | `Route` | `Policy.Route` | The starter handles selected requests. Native events may bypass it |
| `is_method("INVITE")` | `match method` | `switch method` | `method switch` | Exact method strings in these functions |
| `$ru` | `uri: &str` | `uri string` | `string uri` | Entire URI. Suffixes, ports and URI parameters change an exact match |
| `$rU`, `$rd` | Compare allowed URIs | Same | Same | No parsed user or domain argument in these starters. Avoid naive splitting |
| `route[DESK]` | Function or enum | Function | Private method | Pass values explicitly |
| `sl_send_reply` / `t_reply` | `Decision::Reply` | `Decision{Reply: …}` | `new Respond(…)` | Host selects legal response handling |
| `$du` + `t_relay()` | `Decision::Relay` | `Decision{Target: …}` | `new Relay(…)` | Host maps an authorized logical target to a socket |
| `exit` | `return` | `return` | `return` | Returning a decision ends guest work. `drop` has separate semantics |
| `$si`, `$sp`, `$hdr(...)` | WIT context | WIT context | WIT context | Requires binding work outside the two-string function |
| `append_branch`, `failure_route` | Select a group | Select a group | Select a group | Fixed host semantics. No arbitrary callback in the starter |
| `has_totag`, `loose_route`, `t_check_trans` | Native | Native | Native | No guest transaction table or reimplementation of ACK/CANCEL |
| `$avp`, `$dlg_var`, `htable` | Local variables only | Same | Same | Guest globals cannot provide shared or durable state |

The examples share **initial INVITE policy**. Other packet responses
can differ. A guest unit test can see `OPTIONS` or `ACK` directly.
The server answers its fixed health URI natively and owns correlated
ACK/CANCEL. An unmatched CANCEL in the Kamailio listing gets 481.
A starter returning `Drop` in a synthetic test is no instruction to
discard the downstream CANCEL in a real call.

## What to check on the wire

1. **Direct** — Send the same INVITE twice with the same branch. Count
   logical branches separately from UDP retransmissions. Verify no B leg.
2. **Busy** — Observe the negative final response and transaction ACK.
   A 486 must never open the backup queue.
3. **Cancelled** — Wait for ringing, then CANCEL. Verify the CANCEL
   response separately from the INVITE final response and ACK.
4. **Serial** — Require A's 503 before B's INVITE. Repeat with a silent A.
   There must be no B branch on silence.
5. **Parallel** — Observe both branches. Exercise a late 2xx crossing a
   CANCEL. Keep distinct accepted dialogs and verify their teardown.
6. **Denied** — Try 120, 190, an unknown number, an extra URI parameter
   and an untrusted socket. No denied call should reach either PBX.

Use the [Asterisk](../lab/asterisk/README.md) and [fault](../lab/faults/README.md)
scenarios as a starting point. Their default commands use repository
fixtures. To check your own code, [override the component mount](writing-a-policy.md#make-a-call-through-two-pbxs).
For the complete Go example, the group probe covers 110. Repeat with
`LAB_TARGET=a` to check 100–102, PCMU echo and the absence of an
unintended INVITE to B.

The separate
[reference comparison](../lab/reference/README.md) documents an early
CANCEL race in which KSIP can forward an additional 180. The migration
gate permits that specific difference while strict comparison still fails.

Continue with the [module map](module-map.md) for registration, authentication,
media, service calls and deferred work.
