namespace Ksip.Sdk;

/// <summary>A request provider, backed by a host resource or native mock.</summary>
public interface IRequest
{
    string Method();
}

/// <summary>A local reply subject to native host validation.</summary>
public sealed record Reply(ushort Status, string Reason);

/// <summary>A decision to be validated and applied by the native host.</summary>
public abstract record Decision;
public sealed record Respond(Reply Reply) : Decision;
public sealed record Relay(string Uri, string? Listener = null) : Decision;

public static class Router
{
    public static Reply Route(IRequest request) => request.Method() == "OPTIONS"
        ? new Reply(200, "OK")
        : new Reply(405, "Method Not Allowed");

    /// <summary>Exact, synthetic proxy-lab routes; all other requests are denied.</summary>
    public static Decision RouteProxyLab(string method, string uri)
    {
        if (method == "OPTIONS") return new Respond(new Reply(200, "OK"));
        if (method == "INVITE")
        {
            var target = uri switch
            {
                "sip:100@sip.lab.invalid" => "sip:100@asterisk-a.invalid",
                "sip:101@sip.lab.invalid" => "sip:101@asterisk-a.invalid",
                "sip:102@sip.lab.invalid" => "sip:102@asterisk-a.invalid",
                "sip:110@sip.lab.invalid" => "sip:110@serial.invalid",
                "sip:111@sip.lab.invalid" => "sip:111@parallel.invalid",
                "sip:112@sip.lab.invalid" => "sip:112@redirect.invalid",
                _ => null
            };
            if (target is not null) return new Relay(target);
        }
        return new Respond(new Reply(403, "Forbidden"));
    }
}
