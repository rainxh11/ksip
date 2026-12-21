namespace Ksip.Sdk;

/// <summary>A request provider, backed by a host resource or native mock.</summary>
public interface IRequest
{
    string Method();
}

/// <summary>A local reply subject to native host validation.</summary>
public sealed record Reply(ushort Status, string Reason);

public static class Router
{
    public static Reply Route(IRequest request) => request.Method() == "OPTIONS"
        ? new Reply(200, "OK")
        : new Reply(405, "Method Not Allowed");
}
