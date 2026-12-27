[KSIP](../README.md) / [Write a policy](writing-a-policy.md) / [API](routing-api.md) / **Route comparison** / [Module map](module-map.md)

# SIP routing examples in Kamailio, Rust, Go and C#

To port a Kamailio route, express the call decision in Rust, Go or C#
and configure the allowed destinations in the KSIP host. The
[support desk example](#the-routing-contract) shows the same dial plan
in all four languages, including the host settings and checks.

The smaller examples isolate individual decisions. The external service
examples show where client libraries belong when a decision depends on
a database, an API or a mobile device.

## Example index

| Recipe | Routing decision |
| --- | --- |
| [Support desk](#the-routing-contract) | Full [Kamailio](#kamailio), [Rust](#rust), [Go](#go) and [C#](#c) listings, [host settings](#the-ksip-host-configuration) and tests |
| [Call barring](#call-barring) | Block a restricted number range and admit one internal line |
| [Do not disturb](#do-not-disturb) | Distinguish busy, temporarily closed and unknown extensions |
| [Backup queue](#backup-queue) | Retry only after an explicit 503 |
| [Simultaneous ringing](#simultaneous-ringing) | Fork a shared line while keeping a private line on one PBX |
| [Hash table lookup](#hash-table-lookup) | Compare Kamailio shared memory with invocation-local maps |
| [Built-in services](built-in-services.md) | Query [MariaDB](built-in-services.md#mariadb-through-a-named-lookup), [PostgreSQL](built-in-services.md#postgresql-by-customer), [Redis](built-in-services.md#redis-by-extension), [REST](built-in-services.md#authenticated-rest-get) or a [TCP peer](built-in-services.md#tcp-with-a-fixed-peer) |
| [Named services](#routing-with-external-data) | Follow a lookup from a guest to a trusted adapter and [validate the destination](#validate-the-destination-once) |
| [SQL by destination URI](#sql-by-destination-uri) | Filter a PostgreSQL route table with SQLx, sqlc or Entity Framework Core |
| [Redis Cluster](#redis-cluster) | Look up a scoped route decision with redis-rs, go-redis or StackExchange.Redis |
| [HTTP API](#http-api) | Read a bounded verdict from a fixed HTTPS endpoint |
| [Firebase push](#firebase-push) | Look up a private device token by destination URI and wake a parked call |
| [Packet checks](#what-to-check-on-the-wire) | Distinguish a policy test from signaling evidence |

For a specific operator, pseudo-variable or callback, see the
[equivalent syntax guide](equivalent-syntax.md).

## The routing contract

A support desk has two PBXs. Test calls need predictable destinations.
An operator wants a busy extension, a line that rings until cancelled,
a backup queue and a hunt group. Finance has temporarily closed one line.
Everything outside the dial plan should fail closed.

Start with the [Kamailio example](#kamailio), or jump to
[Rust](#rust), [Go](#go), [C#](#c), the [syntax guide](equivalent-syntax.md)
or the [packet checks](#what-to-check-on-the-wire).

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
    desk(uri)
}

fn desk(uri: &str) -> Decision {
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

## Independent routing recipes

Choose **one** recipe at a time. Each starts after the method, peer,
transaction and dialog checks in the [support desk](#kamailio).
The examples change initial INVITEs only. Keep the same host configuration.

| Language | Replace in the complete listing above | Keep |
| --- | --- | --- |
| Kamailio | `route[DESK]` | `request_route`, `route[FORWARD]` and, for the backup queue, `failure_route[TRY_BACKUP]` |
| Rust | `fn desk` | `mod sdk`, `use sdk::Decision` and `route`. Remove the unused `Desk` enum and its `impl` |
| Go | `func desk` | `Decision`, `reply` and `Route` in package `policy` |
| C# | `private static Decision Desk` | `Policy.Route`, `RejectOrAnswer` and the `Drop` record |

Replace the original test cases with the checks for the chosen recipe.
In every policy, test a different domain, an extra URI parameter and
a leading zero. None should select a target. On the wire, also send
from a different port and check that neither PBX receives the INVITE.

### Call barring

A training phone can dial the internal echo line at 100. Numbers 900–999
are reserved and should get a definite 403. Return 404 for anything else.
Here the restricted range is exactly three ASCII digits. The match covers
the entire URI so a suffix cannot turn a different domain into a local one.

**Kamailio**

```cfg
route[DESK] {
    if ($ru =~ "^sip:9[0-9][0-9]@sip[.]lab[.]invalid$") {
        sl_send_reply("403", "Forbidden");
        exit;
    }
    if ($ru != "sip:100@sip.lab.invalid") {
        sl_send_reply("404", "Not Found");
        exit;
    }
    $rd = "asterisk-a.invalid";
    $du = "sip:172.29.83.11:5060";
    record_route();
    route(FORWARD);
}
```

**Rust**

```rust
fn desk(uri: &str) -> Decision {
    let suffix = uri.strip_prefix("sip:9")
        .and_then(|s| s.strip_suffix("@sip.lab.invalid"));
    if suffix.is_some_and(|s| s.len() == 2 && s.bytes().all(|b| b.is_ascii_digit())) {
        return Decision::Reply(403, "Forbidden");
    }
    match uri {
        "sip:100@sip.lab.invalid" => Decision::Relay("sip:100@asterisk-a.invalid"),
        _ => Decision::Reply(404, "Not Found"),
    }
}
```

**Go** · Add `import "strings"` to the imports.

```go
func desk(uri string) Decision {
    tail, prefix := strings.CutPrefix(uri, "sip:9")
    digits, domain := strings.CutSuffix(tail, "@sip.lab.invalid")
    if prefix && domain && len(digits) == 2 &&
        digits[0] >= '0' && digits[0] <= '9' &&
        digits[1] >= '0' && digits[1] <= '9' {
        return reply(403, "Forbidden")
    }
    if uri == "sip:100@sip.lab.invalid" {
        return Decision{Target: "sip:100@asterisk-a.invalid"}
    }
    return reply(404, "Not Found")
}
```

**C#** · The regular expression is fixed and anchored. Use the fully
qualified name or import `System.Text.RegularExpressions`.

```csharp
private static Decision Desk(string uri)
{
    if (System.Text.RegularExpressions.Regex.IsMatch(
            uri, @"\Asip:9[0-9]{2}@sip[.]lab[.]invalid\z"))
        return RejectOrAnswer(403, "Forbidden");
    return uri == "sip:100@sip.lab.invalid"
        ? new Relay("sip:100@asterisk-a.invalid")
        : RejectOrAnswer(404, "Not Found");
}
```

**Check** 900 and 999 return 403. Both 99 and 9000 return 404. Try
`sip:9a0@sip.lab.invalid` in a unit test to catch a loose wildcard.
Only 100 gets a branch. The proxy can reject a nonnumeric user earlier.

### Do not disturb

During a shift change, line 101 has do not disturb enabled and line 102
is offline. Play the appropriate indication immediately. Keep 100 open.
This is a static policy snapshot. A subscriber toggle would need a
trusted, up-to-date source of subscriber preferences.

**Kamailio**

```cfg
route[DESK] {
    if ($ru == "sip:101@sip.lab.invalid") {
        sl_send_reply("486", "Busy Here");
        exit;
    }
    if ($ru == "sip:102@sip.lab.invalid") {
        sl_send_reply("480", "Temporarily Unavailable");
        exit;
    }
    if ($ru != "sip:100@sip.lab.invalid") {
        sl_send_reply("404", "Not Found");
        exit;
    }
    $rd = "asterisk-a.invalid";
    $du = "sip:172.29.83.11:5060";
    record_route();
    route(FORWARD);
}
```

**Rust**

```rust
fn desk(uri: &str) -> Decision {
    match uri {
        "sip:101@sip.lab.invalid" => Decision::Reply(486, "Busy Here"),
        "sip:102@sip.lab.invalid" => Decision::Reply(480, "Temporarily Unavailable"),
        "sip:100@sip.lab.invalid" => Decision::Relay("sip:100@asterisk-a.invalid"),
        _ => Decision::Reply(404, "Not Found"),
    }
}
```

**Go**

```go
func desk(uri string) Decision {
    switch uri {
    case "sip:101@sip.lab.invalid":
        return reply(486, "Busy Here")
    case "sip:102@sip.lab.invalid":
        return reply(480, "Temporarily Unavailable")
    case "sip:100@sip.lab.invalid":
        return Decision{Target: "sip:100@asterisk-a.invalid"}
    default:
        return reply(404, "Not Found")
    }
}
```

**C#**

```csharp
private static Decision Desk(string uri) => uri switch
{
    "sip:101@sip.lab.invalid" => RejectOrAnswer(486, "Busy Here"),
    "sip:102@sip.lab.invalid" => RejectOrAnswer(480, "Temporarily Unavailable"),
    "sip:100@sip.lab.invalid" => new Relay("sip:100@asterisk-a.invalid"),
    _ => RejectOrAnswer(404, "Not Found")
};
```

**Check** the upstream INVITE count as well as the response. Both this
recipe and the full desk can produce 486 for 101. Here it is local, so A
must receive zero calls to 101. Line 102 should never ring and 103 gets 404.

### Backup queue

Route only the support queue at 110. The primary may have processed a
call even if its response was lost. Authorize a second attempt only when
A replies 503 and the transaction is still eligible.

**Kamailio** · Keep [the failure route](#kamailio) named `TRY_BACKUP`.
It checks cancellation and status before relaying to B.

```cfg
route[DESK] {
    if ($ru != "sip:110@sip.lab.invalid") {
        sl_send_reply("404", "Not Found");
        exit;
    }
    $rd = "asterisk-a.invalid";
    $du = "sip:172.29.83.11:5060";
    t_on_failure("TRY_BACKUP");
    record_route();
    route(FORWARD);
}
```

**Rust**

```rust
fn desk(uri: &str) -> Decision {
    if uri == "sip:110@sip.lab.invalid" {
        return Decision::Relay("sip:110@serial.invalid");
    }
    Decision::Reply(404, "Not Found")
}
```

**Go**

```go
func desk(uri string) Decision {
    if uri == "sip:110@sip.lab.invalid" {
        return Decision{Target: "sip:110@serial.invalid"}
    }
    return reply(404, "Not Found")
}
```

**C#**

```csharp
private static Decision Desk(string uri) =>
    uri == "sip:110@sip.lab.invalid"
        ? new Relay("sip:110@serial.invalid")
        : RejectOrAnswer(404, "Not Found");
```

**Check** 100 now gets 404. Use the [group probe](writing-a-policy.md#make-a-call-through-two-pbxs)
for 110. Observe A's 503, its transaction ACK and a fresh branch to B.
Repeat with controlled peers returning 486, staying silent, or receiving
CANCEL before the final response. None of those runs should open B.
A policy crash is a separate failure and cannot authorize retrying a sent call.

### Simultaneous ringing

A shared line, 111, rings on both PBXs. A private line, 102, rings only
on A. Use [controlled peers](../lab/faults/README.md) to exercise both
answers because the basic PBX fixture does not answer 111.

**Kamailio**

```cfg
route[DESK] {
    if ($ru == "sip:111@sip.lab.invalid") {
        $rd = "asterisk-a.invalid";
        $du = "sip:172.29.83.12:5060";
        if (!append_branch()) {
            sl_send_reply("500", "Branch Failed");
            exit;
        }
    } else if ($ru == "sip:102@sip.lab.invalid") {
        $rd = "asterisk-a.invalid";
    } else {
        sl_send_reply("404", "Not Found");
        exit;
    }
    $du = "sip:172.29.83.11:5060";
    record_route();
    route(FORWARD);
}
```

**Rust**

```rust
fn desk(uri: &str) -> Decision {
    let target = match uri {
        "sip:111@sip.lab.invalid" => "sip:111@parallel.invalid",
        "sip:102@sip.lab.invalid" => "sip:102@asterisk-a.invalid",
        _ => return Decision::Reply(404, "Not Found"),
    };
    Decision::Relay(target)
}
```

**Go**

```go
func desk(uri string) Decision {
    switch uri {
    case "sip:111@sip.lab.invalid":
        return Decision{Target: "sip:111@parallel.invalid"}
    case "sip:102@sip.lab.invalid":
        return Decision{Target: "sip:102@asterisk-a.invalid"}
    default:
        return reply(404, "Not Found")
    }
}
```

**C#**

```csharp
private static Decision Desk(string uri) => uri switch
{
    "sip:111@sip.lab.invalid" => new Relay("sip:111@parallel.invalid"),
    "sip:102@sip.lab.invalid" => new Relay("sip:102@asterisk-a.invalid"),
    _ => RejectOrAnswer(404, "Not Found")
};
```

**Check** both initial branches for 111 carry the same Request-URI and
distinct Via branch IDs. Answer on A while B rings. Check cancellation
on B, then repeat with B answering just as CANCEL arrives. The caller
must ACK each accepted dialog and end unwanted dialogs with BYE.
Repeat with 102 and verify that B sees nothing.

### Hash table lookup

A small maintenance list maps **exact destination URIs** to local
responses. Treat every other request as unknown. A real operator could
change Kamailio's shared [htable](https://kamailio.org/docs/modules/6.0.x/modules/htable.html)
while it runs. The three guest maps below are fixed within one invocation.
Use a versioned snapshot or a lookup service for changes across calls.

**Kamailio** · Add the module and initialization at the top level, then
replace `route[DESK]`. Only the dedicated table for this lab tenant is read.

```cfg
loadmodule "htable.so"
modparam("htable", "htable", "desk_lab=>size=4;")

event_route[htable:mod-init] {
    $sht(desk_lab=>sip:101@sip.lab.invalid) = "busy";
    $sht(desk_lab=>sip:102@sip.lab.invalid) = "offline";
}

route[DESK] {
    $var(state) = $sht(desk_lab=>$ru);
    if ($var(state) == "busy") {
        sl_send_reply("486", "Busy Here");
    } else if ($var(state) == "offline") {
        sl_send_reply("480", "Temporarily Unavailable");
    } else {
        sl_send_reply("404", "Not Found");
    }
    exit;
}
```

**Rust**

```rust
fn desk(uri: &str) -> Decision {
    let mut lines = std::collections::HashMap::from([
        ("sip:101@sip.lab.invalid", Decision::Reply(486, "Busy Here")),
        ("sip:102@sip.lab.invalid", Decision::Reply(480, "Temporarily Unavailable")),
    ]);
    lines.remove(uri).unwrap_or(Decision::Reply(404, "Not Found"))
}
```

**Go**

```go
func desk(uri string) Decision {
    lines := map[string]Decision{
        "sip:101@sip.lab.invalid": reply(486, "Busy Here"),
        "sip:102@sip.lab.invalid": reply(480, "Temporarily Unavailable"),
    }
    if decision, found := lines[uri]; found {
        return decision
    }
    return reply(404, "Not Found")
}
```

**C#**

```csharp
private static Decision Desk(string uri)
{
    var lines = new System.Collections.Generic.Dictionary<string, Decision>(
        System.StringComparer.Ordinal)
    {
        ["sip:101@sip.lab.invalid"] = RejectOrAnswer(486, "Busy Here"),
        ["sip:102@sip.lab.invalid"] = RejectOrAnswer(480, "Temporarily Unavailable")
    };
    return lines.TryGetValue(uri, out var decision)
        ? decision : RejectOrAnswer(404, "Not Found");
}
```

**Check** 101 returns 486, 102 returns 480, and 100 returns 404.
No request creates an entry. A missing key must never reuse the result
of the previous call. For two entries a simple match is usually clearer.

## Routing with external data

For guest code that calls KSIP directly, start with the
[built-in service examples](built-in-services.md). They cover managed
PostgreSQL, Redis and HTTP, restricted WASI TCP, and the MariaDB adapter.
The following comparison uses the separate named-service profile so
the backend can use ordinary Rust, Go or C# client libraries.

Suppose a tenant has a database of destinations allowed on a trunk.
A worker must decide whether `sip:101@sip.lab.invalid` can use it. The
database can answer **allow** or **deny**. It cannot supply a new SIP
URI, an IP address or credentials to the caller.

```text
Initial INVITE  ─▶  KSIP transaction owner  ─▶  service-aware component
                         │   ▲                      │
                         │   └── suspend for one GET┘
                         ▼
                  private route adapter  ─▶  SQL, Redis or an HTTPS API
                         │
                  allow / deny / failure
                         ▼
                 host checks live revision  ─▶  component completion
                         ▲                             │
                         └── validate relay or reply ──┘
```

**Where the following examples run**

| Location | Responsibility | Existing implementation |
| --- | --- | --- |
| Kamailio | A route invokes a configured module and consumes its result | Fragments below assume the module, connections, limits and trusted ingress are configured |
| KSIP component | Request a named lookup and decide what to do with its answer | [Rust service fixture](../sdks/rust/src/lib.rs), separate from all three two-argument starters |
| KSIP native host | Admit the request, run bounded HTTP, correlate completion and enforce the final grant | [Service configuration](../lab/services/server.toml) and [contract](../docs/adr/named-services.md) |
| Trusted adapter process | Hold driver pools and credentials, validate parameters and return a small verdict | The [lab](../lab/services/README.md) uses its own adapters. SQLx, sqlc, EF Core, Redis and HTTPS examples below are alternative implementations |
| Trusted push gateway | Store private device bindings and submit wake messages | A [separate native path](../crates/ksip/src/push.rs) with a synthetic [parking lab](../lab/parking/README.md) |

**Do not paste client libraries into a routing guest.** Any of the three
adapter languages can serve the Rust service fixture. The Go and C# starter
functions cannot suspend or consume events. Go would need a service-aware
binding and handlers. The C# clock profile is incompatible with this service
profile. Proxy groups, registrar and guest edits are also excluded here.

### A named lookup from KSIP

In this profile the host grants exactly `route-rest`, `route-postgres`
and `route-mariadb`. A trusted initial INVITE can request **one**
`GET /route/<user>`, where the user is the original 1–16 ASCII digits.
No custom headers, request body, arbitrary URL or chained lookup is allowed.
The adapter knows the fixed tenant and domain from deployment configuration.

Here is the shape of the **Rust service fixture's WIT binding** for 101.
It uses the generated WIT decision type inside the component, distinct
from `sdk::Decision` in the starter. The [source](../sdks/rust/src/lib.rs)
constructs the operation from a validated `ServicePlan`.

```rust
use ksip::routing::types::{Decision, HttpOperation, Suspension};

fn lookup_101() -> Decision {
    Decision::Suspend(Suspension {
        operation: HttpOperation {
            service: "route-postgres".into(),
            method: "GET".into(),
            path: "/route/101".into(),
            headers: vec![],
            body: vec![],
            timeout_ms: 1700,
        },
        continuation: b"101".to_vec(),
    })
}
```

A fresh invocation handles `io-complete`. The host checks the pending
operation, generation and revision. The fixture verifies the original
method, URI and saved user before considering the answer.

| Adapter outcome | Result for an eligible call to 101 |
| --- | --- |
| HTTP 200 and exactly `allow` | Propose `sip:101@asterisk-a.invalid`. Host authorization still applies |
| HTTP 200 and exactly `deny` | Reply 403 locally |
| Invalid payload, non-200 or failed operation delivered to the fixture | Reply 503 locally |
| Native transaction deadline expires | Native 504 on expiry |
| CANCEL wins before completion | Discard the obsolete result, even if it says `allow` |

A Go or C# service can answer the HTTP request without changing the
component. Return an HTTP/1.1 response with one explicit `Content-Length`
and the exact bytes `allow` (5) or `deny` (4). Omit a trailing newline,
compression, redirects and chunked encoding. On dependency errors return
503 without backend details. The host caps the body at 1 KiB and the
operation at two seconds or the remaining transaction deadline, whichever
is shorter. The example adapters use tighter budgets.

### Validate the destination once

The adapter accepts only the exact route path, with no query or extra
segment. Reject encoded separators and alternate spellings before the
framework normalizes the path. Keep leading zeros. Build the full URI
from trusted configuration and the validated text. Use a separate
adapter or authenticated route to isolate each tenant. A SIP header
must never select the database, tenant or service address.

These helper types are local to the adapter examples. The handler supplies
the validated `destination` to the next sections. It rejects any parse
failure without contacting a backend.

**Kamailio** · Apply this guard to the initial INVITE before any lookup.
It restricts both the user grammar and domain. In the SQL example the
query is further restricted to a literal destination.

```cfg
if (!($ru =~ "^sip:[0-9]{1,16}@sip[.]lab[.]invalid$")) {
    sl_send_reply("403", "Forbidden");
    exit;
}
```

**Rust**

```rust
struct Destination {
    user: String,
    uri: String,
}

fn destination(user: &str) -> Option<Destination> {
    if !(1..=16).contains(&user.len()) || !user.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(Destination {
        user: user.into(),
        uri: format!("sip:{user}@sip.lab.invalid"),
    })
}
```

**Go**

```go
type destination struct{ user, uri string }

func parseDestination(user string) (destination, bool) {
    if len(user) < 1 || len(user) > 16 {
        return destination{}, false
    }
    for i := 0; i < len(user); i++ {
        if user[i] < '0' || user[i] > '9' {
            return destination{}, false
        }
    }
    return destination{user, "sip:" + user + "@sip.lab.invalid"}, true
}
```

**C#**

```csharp
sealed class Destination
{
    public string User { get; }
    public string Uri => $"sip:{User}@sip.lab.invalid";
    private Destination(string user) => User = user;

    public static Destination? Parse(string user) =>
        user.Length is >= 1 and <= 16 && user.All(char.IsAsciiDigit)
            ? new Destination(user) : null;
}
```

For Kamailio, the SQL and Redis examples share one final route.
Each sets `$var(verdict)` on this request, then calls `route(VERDICT)`.
The route uses the admitted request's user unchanged. A missing, malformed
or stale result never selects the upstream.

```cfg
route[VERDICT] {
    if ($var(verdict) == "allow") {
        $rd = "asterisk-a.invalid";
        $du = "sip:172.29.83.11:5060";
        record_route();
        route(FORWARD);
        exit;
    }
    if ($var(verdict) == "deny") {
        sl_send_reply("403", "Forbidden");
    } else {
        sl_send_reply("503", "Service Unavailable");
    }
    exit;
}
```

### SQL by destination URI

Suppose the same number is open for one tenant and closed for another.
Index the **tenant and full original Request-URI** together. This
PostgreSQL example extends the [lab's extension lookup](../lab/services/README.md).
It needs its own schema and read-only role. Keep the pool in the adapter,
cap connections and queue depth, and set a database statement timeout in
addition to the 150 ms caller budget. Treat an absent row as a denial
and a failed query as service unavailability.

```sql
CREATE TABLE route_permission (
    tenant text NOT NULL,
    destination_uri text NOT NULL,
    allowed boolean NOT NULL,
    PRIMARY KEY (tenant, destination_uri)
);

INSERT INTO route_permission (tenant, destination_uri, allowed) VALUES
    ('desk',  'sip:101@sip.lab.invalid', true),
    ('desk',  'sip:104@sip.lab.invalid', false),
    ('night', 'sip:101@sip.lab.invalid', false);
```

**Kamailio** · With [sqlops](https://www.kamailio.org/docs/modules/6.0.x/modules/sqlops.html)
and the read-only connection `routes`, this example deliberately uses
only a literal query. Restrict the request to that exact URI first.
For arbitrary admitted numbers use the parameterized adapter approach.
Never splice `$ru` into SQL.

```cfg
if ($ru != "sip:101@sip.lab.invalid") {
    sl_send_reply("403", "Forbidden");
    exit;
}
$var(verdict) = "error";
if (sql_query("routes", "SELECT CASE WHEN allowed THEN 'allow' ELSE 'deny' END FROM route_permission WHERE tenant='desk' AND destination_uri='sip:101@sip.lab.invalid'", "perm")) {
    if ($dbr(perm=>rows) == 0) {
        $var(verdict) = "deny";
    } else if ($dbr(perm=>rows) == 1) {
        $var(verdict) = $dbr(perm=>[0,0]);
    }
}
sql_result_free("perm");
route(VERDICT);
```

**Rust adapter** · [SQLx](https://docs.rs/sqlx/latest/sqlx/fn.query_scalar.html)
with PostgreSQL and Tokio. `Ok(true)` and `Ok(false)` produce `allow`
and `deny`. In these Rust excerpts `Err(())` means a sanitized 503.

```rust
async fn sql_allowed(pool: &sqlx::PgPool, d: &Destination) -> Result<bool, ()> {
    let lookup = sqlx::query_scalar::<_, bool>(
        "SELECT allowed FROM route_permission WHERE tenant = $1 AND destination_uri = $2"
    ).bind("desk").bind(&d.uri).fetch_optional(pool);
    let row = tokio::time::timeout(std::time::Duration::from_millis(150), lookup)
        .await.map_err(|_| ())?.map_err(|_| ())?;
    Ok(row.unwrap_or(false))
}
```

**Go adapter** · Give [sqlc](https://docs.sqlc.dev/en/latest/howto/select.html)
the schema and this named query. Generate a `db` package for PostgreSQL
with `sql_package: "database/sql"` and the default field naming. The generated
`RouteAllowedParams` has two string fields. Let the driver bind both.

```sql
-- name: RouteAllowed :one
SELECT allowed FROM route_permission
WHERE tenant = $1 AND destination_uri = $2;
```

```go
func sqlAllowed(ctx context.Context, q *db.Queries, d destination) (bool, error) {
    ctx, cancel := context.WithTimeout(ctx, 150*time.Millisecond)
    defer cancel()
    ok, err := q.RouteAllowed(ctx, db.RouteAllowedParams{
        Tenant: "desk", DestinationUri: d.uri,
    })
    if errors.Is(err, sql.ErrNoRows) {
        return false, nil
    }
    return ok, err
}
```

Use the boolean only when `err == nil`. A pgx-native sqlc target needs
its own no-rows error type. Check the generated field spelling when
customizing initialisms.

**C# adapter** · Use [Entity Framework Core](https://learn.microsoft.com/en-us/ef/core/miscellaneous/async)
with a PostgreSQL provider, a fresh context per request and a mapped
`RoutePermission` entity. Map `Tenant`, `DestinationUri` and `Allowed`
to the three columns above and configure the composite primary key.
Let the adapter's error handler convert cancellation and provider
exceptions into a failed lookup.

```csharp
static async Task<bool> SqlAllowed(
    DbContext db, Destination d, CancellationToken request)
{
    using var limit = CancellationTokenSource.CreateLinkedTokenSource(request);
    limit.CancelAfter(TimeSpan.FromMilliseconds(150));
    return await db.Set<RoutePermission>().AsNoTracking()
        .Where(r => r.Tenant == "desk" && r.DestinationUri == d.Uri)
        .Select(r => r.Allowed)
        .SingleOrDefaultAsync(limit.Token);
}
```

**Check** 101 allows only for `desk`. User 104, missing 999 and 0101 all
deny. Test a database outage and a pool with no free connection. Neither
path may open a branch. The repository's [service runner](../lab/services/run.sh)
checks its own database fixtures, not these alternative implementations.

### Redis Cluster

Use Redis as the source of a short-lived authorization decision. In the
adapter, form `route:v1:desk:sip:101@sip.lab.invalid` from a fixed scope
and the validated URI. The writer stores only `allow` or `deny` with a
short expiry. Restrict the reader to this prefix and read from primaries.
Use distinct credentials and prefixes for push bindings. Each lookup is
one key, so no cross-slot operation or cluster-wide scan is needed.

Treat a missing entry as a denial. Treat invalid content, a connection
failure or a redirect that the client cannot resolve in time as an error.
Keep the client open across requests. Bound reconnects, redirections,
pool waits, read and write timeouts as well as the outer 100 ms budget.

**Kamailio** · Use [ndb_redis](https://www.kamailio.org/docs/modules/6.0.x/modules/ndb_redis.html)
with a configured `routes` server. Set the module parameters at startup.
Use the URI guard above before executing the route fragment. The
`%s` argument sends the key as a single command argument.

```cfg
modparam("ndb_redis", "cluster", 1)
modparam("ndb_redis", "connect_timeout", 100)
modparam("ndb_redis", "cmd_timeout", 100)
```

```cfg
$var(key) = "route:v1:desk:" + $ru;
$var(verdict) = "error";
if (redis_cmd("routes", "GET %s", "$var(key)", "perm")) {
    if ($redis(perm=>type) == $redisd(rpl_nil)) {
        $var(verdict) = "deny";
    } else if ($redis(perm=>type) == $redisd(rpl_str)) {
        $var(verdict) = $redis(perm=>value);
    }
}
redis_free("perm");
route(VERDICT);
```

The two reply types used here are NIL and STRING. An error
reply cannot grant access. The module's individual timeouts do not
guarantee an end-to-end deadline across cluster redirections.

**Rust adapter** · Enable the [redis-rs async cluster client](https://docs.rs/redis/latest/redis/cluster/struct.ClusterClient.html)
and Tokio support. Initialize `ClusterClient` with trusted seed URLs and
await `get_async_connection()` once. Pass a per-request clone of that
connection. The same bounded read helper is useful in a separate gateway
with its own connection and ACL.

```rust
use redis::{AsyncCommands, cluster_async::ClusterConnection};

async fn read_value(c: &mut ClusterConnection, key: &str) -> Result<Option<String>, ()> {
    let result: redis::RedisResult<Option<String>> =
        tokio::time::timeout(std::time::Duration::from_millis(100), c.get(key))
            .await.map_err(|_| ())?;
    result.map_err(|_| ())
}

async fn redis_allowed(c: &mut ClusterConnection, d: &Destination) -> Result<bool, ()> {
    let key = format!("route:v1:desk:{}", d.uri);
    match read_value(c, &key).await?.as_deref() {
        Some("allow") => Ok(true),
        Some("deny") | None => Ok(false),
        _ => Err(()),
    }
}
```

**Go adapter** · [go-redis/v9](https://redis.io/docs/latest/develop/clients/go/connect/)
uses `redis.NewClusterClient` with a `redis.ClusterOptions` value. Set
`Addrs` from trusted seeds, enable `ContextTimeoutEnabled`, set socket
timeouts and configure TLS for the deployed cluster.

```go
func redisAllowed(ctx context.Context, client *redis.ClusterClient, d destination) (bool, error) {
    ctx, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
    defer cancel()
    value, err := client.Get(ctx, "route:v1:desk:"+d.uri).Result()
    if errors.Is(err, redis.Nil) {
        return false, nil
    }
    if err != nil {
        return false, err
    }
    switch value {
    case "allow", "deny":
        return value == "allow", nil
    default:
        return false, errors.New("invalid route decision")
    }
}
```

**C# adapter** · Use one [StackExchange.Redis connection multiplexer](https://redis.io/docs/latest/develop/clients/dotnet/connect/)
configured with the cluster endpoints. Supply `mux.GetDatabase(0)` and
configure the client's own timeouts. `WaitAsync` bounds the caller's
wait even if an enqueued read finishes later.

```csharp
static async Task<bool> RedisAllowed(
    IDatabase db, Destination d, CancellationToken request)
{
    var value = await db.StringGetAsync("route:v1:desk:" + d.Uri)
        .WaitAsync(TimeSpan.FromMilliseconds(100), request);
    if (value.IsNull || value == "deny") return false;
    if (value == "allow") return true;
    throw new InvalidDataException("Invalid route decision");
}
```

**Check** expire a valid allow, insert an unexpected value, move the key's
slot and stop the reachable primary. Require denial or an error whenever
the current value cannot be established. No `route-redis` grant exists.
A trusted adapter can implement this policy behind `route-rest`.

### HTTP API

A trusted adapter may delegate a read-only decision to a fixed HTTPS
service. For example, `GET https://policy.invalid/route/100` returns
exactly `allow` or `deny`. The `.invalid` host is a placeholder for a
configured, authenticated service. Use a pooled client with certificate
verification, no automatic redirects, a response header limit and a
250 ms deadline for this lookup. Never take the origin from a SIP URI.

**Kamailio** · [http_async_client](https://www.kamailio.org/docs/modules/6.0.x/modules/http_async_client.html)
can suspend an existing transaction. Start this fragment **after** the
URI guard, before any upstream branch. It creates the transaction, so
use `t_reply` for failures. The callback examines the body only after
the HTTP operation succeeds. Bound the response upstream as well, since
the callback runs after the module has received it.

```cfg
route[CHECK_API] {
    if (!t_newtran()) exit;
    $http_req(all) = $null;
    $http_req(method) = "GET";
    $http_req(timeout) = 250;
    $http_req(follow_redirect) = 0;
    if (http_async_query("https://policy.invalid/route/$rU", "API_DONE") < 0) {
        t_reply("503", "Service Unavailable");
    }
    exit;
}

route[API_DONE] {
    if (t_is_canceled()) exit;
    if (!$http_ok || $http_rs != 200) {
        t_reply("503", "Service Unavailable");
    } else if ($http_bs == 5 && $http_rb == "allow") {
        $rd = "asterisk-a.invalid";
        $du = "sip:172.29.83.11:5060";
        record_route();
        if (!t_relay()) t_reply("500", "Relay Failed");
    } else if ($http_bs == 4 && $http_rb == "deny") {
        t_reply("403", "Forbidden");
    } else {
        t_reply("503", "Invalid Decision");
    }
    exit;
}
```

**KSIP** · The `route-rest` service can itself supply a verdict. Use
one of the next three handlers inside that adapter only when it must
call a second, external API. The guest still makes one named request.
These clients refuse a sixth byte, including a trailing newline.

**Rust adapter** · Build [reqwest](https://docs.rs/reqwest/latest/reqwest/struct.Response.html)
with `Client::builder().redirect(reqwest::redirect::Policy::none())`
and keep the resulting client. The request timeout covers the body.

```rust
async fn api_allowed(client: &reqwest::Client, d: &Destination) -> Result<bool, ()> {
    let mut response = client.get(format!("https://policy.invalid/route/{}", d.user))
        .timeout(std::time::Duration::from_millis(250))
        .send().await.map_err(|_| ())?;
    if response.status() != reqwest::StatusCode::OK { return Err(()); }
    let mut body = Vec::with_capacity(5);
    while let Some(chunk) = response.chunk().await.map_err(|_| ())? {
        if chunk.len() > 5 - body.len() { return Err(()); }
        body.extend_from_slice(&chunk);
    }
    match body.as_slice() {
        b"allow" => Ok(true),
        b"deny" => Ok(false),
        _ => Err(()),
    }
}
```

**Go adapter** · Use [net/http](https://pkg.go.dev/net/http) with a
`CheckRedirect` function returning `http.ErrUseLastResponse`. Limit the
reader to six bytes so an oversized response cannot match a valid prefix.

```go
func apiAllowed(ctx context.Context, client *http.Client, d destination) (bool, error) {
    ctx, cancel := context.WithTimeout(ctx, 250*time.Millisecond)
    defer cancel()
    req, err := http.NewRequestWithContext(ctx, http.MethodGet,
        "https://policy.invalid/route/"+d.user, nil)
    if err != nil {
        return false, err
    }
    res, err := client.Do(req)
    if err != nil {
        return false, err
    }
    defer res.Body.Close()
    if res.StatusCode != http.StatusOK {
        return false, errors.New("policy unavailable")
    }
    body, err := io.ReadAll(io.LimitReader(res.Body, 6))
    if err != nil {
        return false, err
    }
    switch string(body) {
    case "allow":
        return true, nil
    case "deny":
        return false, nil
    default:
        return false, errors.New("invalid policy response")
    }
}
```

**C# adapter** · Set `AllowAutoRedirect = false` on the handler of a
reused [HttpClient](https://learn.microsoft.com/en-us/dotnet/api/system.net.http.httpclient.sendasync).
Pass the same token to each stream read after headers arrive.

```csharp
static async Task<bool> ApiAllowed(
    HttpClient client, Destination d, CancellationToken request)
{
    using var limit = CancellationTokenSource.CreateLinkedTokenSource(request);
    limit.CancelAfter(TimeSpan.FromMilliseconds(250));
    using var response = await client.GetAsync(
        $"https://policy.invalid/route/{d.User}",
        HttpCompletionOption.ResponseHeadersRead, limit.Token);
    if (response.StatusCode != System.Net.HttpStatusCode.OK)
        throw new HttpRequestException("Policy unavailable");
    await using var stream = await response.Content.ReadAsStreamAsync(limit.Token);
    byte[] data = new byte[6];
    int n = 0;
    while (n < data.Length)
    {
        int read = await stream.ReadAsync(data.AsMemory(n), limit.Token);
        if (read == 0) break;
        n += read;
    }
    if (data.AsSpan(0, n).SequenceEqual("allow"u8)) return true;
    if (data.AsSpan(0, n).SequenceEqual("deny"u8)) return false;
    throw new InvalidDataException("Invalid policy response");
}
```

**Check** split `allow` across two reads, then try `allow` followed by a
newline, HTTP 302 to another origin, an empty 200 and a stalled body.
Only the first case may allow. Cancel the INVITE while waiting and let
an otherwise valid answer arrive late. No upstream branch should appear.

### Firebase push

A mobile user has a valid device binding but no reachable SIP flow.
Park the INVITE, send one wake for the selected device, then wait for an
authenticated registration. **Firebase acceptance is not registration,
SIP authorization or proof that the phone rang.**

This recipe uses the native [push gateway contract](../crates/ksip/src/push.rs)
and the [offline parking flow](../lab/parking/README.md). It is separate
from the read-only service profile. The repository lab has a synthetic
gateway. The Redis and Firebase code below illustrates a gateway an
operator could build. It does not claim live cloud integration.

| Step | Owner | What crosses the boundary |
| --- | --- | --- |
| Bind | Authenticated native registration path → private gateway | `PUT /internal/v1/push-bindings` carries the tenant, address of record, device, provider, private resource ID and expiry information |
| Park | Native transaction owner | Commit a bounded wait for the selected contact, pin the routing generation and journal the wake effect |
| Wake | Native worker → private gateway | Signed `POST /internal/v1/call-events` with the invite event and callee address. The gateway verifies the sender and resolves the binding |
| Notify | Gateway → FCM | Device token and an opaque, expiring wake identifier. No SIP body, caller information or credentials in the application data |
| Resume | Native registration and transaction owners | Recheck the live transaction, tenant, intended device, generation, revision and policy before appending a branch |
| Cancel | Native worker → private gateway | A cancel event retires the wake. Suppress unsent work and ignore a late registration for that cancelled call |

#### Store the binding

For this **single-device, Android-only** example, map an authenticated
address of record to the same canonical URI as the original destination.
Keep the tenant in the key and the device token only in the value. A
trusted binding writer uses a positive TTL no longer than the remaining
session lifetime. Reject a missing or expired session. Use a TLS-protected
cluster with isolated ACLs. Disable command tracing and payload logging
for this path. The following is a parameterized command sketch. Bind
values through the client library, never through shell interpolation.

```text
key   = push:v1:desk:sip:101@sip.lab.invalid
value = private FCM registration token

SET <key> <value> EX <remaining-seconds>
GET <key>
```

Refresh or replace the value only after verifying device ownership and
the latest binding revision. A delayed logout or invalid-token response
must delete only the matching version. Use an atomic compare-and-delete
against the original token and revision. For multiple devices, give each
device a separate scoped binding and expiry. One unqualified `SET` would
overwrite a sibling. Never include a real token in a route, a log, a
SIP header, a URL, a component continuation or a test artifact.

#### Submit a wake

**Kamailio** · Use an authenticated private gateway for the same job.
This fragment assumes a transaction is already parked and a trusted
service has issued an opaque, single-use `wake_id` bound to that wait.
The sample gateway accepts a form with only validated ASCII values.
This small HTTP interface is an example for Kamailio, separate from
KSIP's signed JSON contract. Configure mutual TLS with the gateway.
Neither the route nor the device receives a Firebase server credential.

```cfg
route[NOTIFY_DEVICE] {
    if ($ru != "sip:101@sip.lab.invalid") exit;
    if ($avp(wake_id) == $null) exit;
    if (!($avp(wake_id) =~ "^[a-zA-Z0-9_-]{24,64}$")) exit;
    $http_req(all) = $null;
    $http_req(method) = "POST";
    $http_req(timeout) = 300;
    $http_req(follow_redirect) = 0;
    $http_req(suspend) = 0;
    $http_req(hdr) = "Content-Type: application/x-www-form-urlencoded";
    $http_req(body) = "user=101&wake=" + $avp(wake_id);
    if (http_async_query("https://wake.invalid/desk/events", "WAKE_DONE") < 0) {
        xlog("L_WARN", "Wake submission failed\n");
    }
}

route[WAKE_DONE] {
    if (!$http_ok || $http_rs != 202) {
        xlog("L_WARN", "Wake acceptance unconfirmed\n");
    }
    exit;
}
```

The callback records only a fixed diagnostic. The parking owner still
handles expiry, registration and cancellation. Load `xlog` for those two
messages. No callback here sends a second INVITE.

**Gateway prerequisites for Rust, Go and C#** · Verify the signed event,
look up the matching active wait and claim a unique delivery record before
calling these helpers. Deduplicate by tenant, wait, device and event kind.
Pass the already validated destination and a short random wake ID from
that record. Recheck cancellation before submission. Use separate Redis
credentials from the route reader, a provider client with bounded retries
and a deadline clipped to the remaining wait. The examples assume at least
one second remains. They request an Android [TTL of zero](https://firebase.google.com/docs/cloud-messaging/customize-messages/setting-message-lifespan)
so FCM does not queue a wake for an offline device. This trades reachability
for avoiding obsolete rings. Use another reviewed policy for other platforms.

**Rust gateway** · Reuse `read_value` from [Redis Cluster](#redis-cluster).
Enable the `json` feature of `reqwest` and include `serde_json`.
Use [FCM HTTP v1](https://firebase.google.com/docs/cloud-messaging/auth-server)
with a short-lived OAuth access token from the server's credential provider.
Configure the project ID at deployment. Use a redirect-disabled client
and never expose the request, response body or authorization header.
`Ok(false)` means no binding. `Err(())` means acceptance was unconfirmed.

```rust
async fn wake(
    redis: &mut ClusterConnection, client: &reqwest::Client,
    project: &str, access_token: &str, d: &Destination, wake_id: &str,
) -> Result<bool, ()> {
    let key = format!("push:v1:desk:{}", d.uri);
    let Some(token) = read_value(redis, &key).await? else { return Ok(false); };
    if token.is_empty() || token.len() > 1024 { return Err(()); }
    let payload = serde_json::json!({
        "message": {
            "token": token,
            "data": {"kind": "wake", "id": wake_id},
            "android": {"ttl": "0s"}
        }
    });
    let response = client.post(format!(
        "https://fcm.googleapis.com/v1/projects/{project}/messages:send"))
        .bearer_auth(access_token)
        .timeout(std::time::Duration::from_millis(750))
        .json(&payload).send().await.map_err(|_| ())?;
    if response.status() != reqwest::StatusCode::OK { return Err(()); }
    Ok(true)
}
```

**Go gateway** · Use the [Firebase Admin Go SDK](https://firebase.google.com/docs/cloud-messaging/send/admin-sdk)
with `firebase.google.com/go/v4/messaging`. Supply an initialized server
client using application default credentials. Return only sanitized
failures to the worker.

```go
func wake(ctx context.Context, cache *redis.ClusterClient, fcm *messaging.Client,
    d destination, id string) (bool, error) {
    ctx, cancel := context.WithTimeout(ctx, 850*time.Millisecond)
    defer cancel()
    read, stop := context.WithTimeout(ctx, 100*time.Millisecond)
    token, err := cache.Get(read, "push:v1:desk:"+d.uri).Result()
    stop()
    if errors.Is(err, redis.Nil) {
        return false, nil
    }
    if err != nil || len(token) == 0 || len(token) > 1024 {
        return false, errors.New("binding unavailable")
    }
    ttl := time.Duration(0)
    _, err = fcm.Send(ctx, &messaging.Message{
        Token: token,
        Data: map[string]string{"kind": "wake", "id": id},
        Android: &messaging.AndroidConfig{TTL: &ttl},
    })
    if err != nil {
        return false, errors.New("wake acceptance unconfirmed")
    }
    return true, nil
}
```

**C# gateway** · Use [FirebaseAdmin.Messaging](https://firebase.google.com/docs/reference/admin/dotnet/class/firebase-admin/messaging/firebase-messaging)
and StackExchange.Redis. Handle exceptions at the worker boundary.
Forbid logging exception bodies or serialized messages.

```csharp
static async Task<bool> Wake(
    IDatabase cache, FirebaseMessaging fcm, Destination d,
    string id, CancellationToken wait)
{
    using var limit = CancellationTokenSource.CreateLinkedTokenSource(wait);
    limit.CancelAfter(TimeSpan.FromMilliseconds(850));
    var value = await cache.StringGetAsync("push:v1:desk:" + d.Uri)
        .WaitAsync(TimeSpan.FromMilliseconds(100), limit.Token);
    if (value.IsNull) return false;
    string token = value.ToString();
    if (token.Length == 0 || System.Text.Encoding.UTF8.GetByteCount(token) > 1024)
        throw new InvalidDataException("Invalid binding");
    await fcm.SendAsync(new FirebaseAdmin.Messaging.Message
    {
        Token = token,
        Data = new Dictionary<string, string> { ["kind"] = "wake", ["id"] = id },
        Android = new AndroidConfig { TimeToLive = TimeSpan.Zero }
    }, limit.Token);
    return true;
}
```

#### Test delivery failures separately

| Inject | Required observation |
| --- | --- |
| Missing token or another tenant's mapping | No provider request and no branch |
| Duplicate INVITE or duplicate gateway event | One claimed wake for this wait and device |
| Provider accepts, but the SIP user never reconnects | Wait expires without a branch |
| Timeout after transmitting the push | Record an ambiguous outcome. Do not blindly submit another push |
| FCM [UNREGISTERED](https://firebase.google.com/docs/cloud-messaging/error-codes) for an old token | A provider-specific handler checks the exact error and binding version before removal. Preserve a newly rotated token |
| CANCEL during lookup or a late device registration | No late branch. An already sent notification cannot be retracted |
| Correct device registers while the wait is live | Reauthorize, append once, then verify final response, ACK and BYE |

The send helpers deliberately collapse provider errors. They do not
implement token eviction, durable deduplication or transaction parking.
Add those controls in the gateway and transaction owner. Use a fake
provider and synthetic tokens for tests, then verify delivery and the
resulting SIP flow separately on an authorized device.

## Syntax and gaps

See the [syntax crosswalk](equivalent-syntax.md) for expressions,
decision values, host calls and cases without an SDK equivalent.
This summary applies to the original support desk.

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
