using Ksip.Sdk;

namespace Starter;

// Replace this with your own policy. The host still authorizes every relay.
public static class Policy
{
    public static Decision Route(string method, string uri) => (method, uri) switch
    {
        ("ACK" or "CANCEL", _) => new Drop(),
        ("OPTIONS", _) => new Respond(new Reply(200, "OK")),
        ("INVITE", "sip:100@sip.lab.invalid") => new Relay("sip:100@asterisk-a.invalid"),
        _ => new Respond(new Reply(405, "Method Not Allowed"))
    };
}

public sealed record Drop : Decision;
