using Ksip.Sdk;

namespace RouterWorld.Exports;

// The host independently enforces trusted ingress and handles dialog traffic.
public static class BenchmarkPolicy
{
    public static Decision Route(string method, string uri)
    {
        if (method == "INVITE" && uri == "sip:100@sip.lab.invalid")
            return new Relay("sip:100@asterisk-a.invalid");
        if (method == "OPTIONS" && (uri == "sip:health@sip.lab.invalid" || uri == "sip:health@localhost"))
            return new Respond(new Reply(200, "OK"));
        return new Respond(new Reply(403, "Forbidden"));
    }
}
