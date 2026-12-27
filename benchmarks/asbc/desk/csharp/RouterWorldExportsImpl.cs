using RouterWorld;
using Types = RouterWorld.wit.Imports.ksip.routing.v0_1_0.ITypesImports;
using Host = RouterWorld.wit.Imports.ksip.routing.v0_1_0.IHostImports;

namespace RouterWorld.Exports;

public sealed class RouterWorldExportsImpl : IRouterWorldExports
{
    public static Result<None, Types.HostError> Initialize(Types.Initialization config) =>
        config.stateSchema == 0
            ? Result<None, Types.HostError>.Err(new Types.HostError(Types.ErrorCode.INVALID_INPUT, "state schema must be nonzero"))
            : Result<None, Types.HostError>.Ok(new None());

    internal static Types.Decision Route(string method, string uri)
    {
        var user = uri switch {
            "sip:alice@sip.lab.invalid" => "alice",
            "sip:bob@sip.lab.invalid" => "bob",
            _ => null
        };
        var destination = method switch { "SUBSCRIBE" => "events.invalid", "INVITE" => "location.invalid", _ => null };
        return user != null && destination != null
            ? Types.Decision.Relay(new Types.Target($"sip:{user}@{destination}", null))
            : Types.Decision.Respond(new Types.Reply(403, "Forbidden"));
    }

    public static Result<Types.Decision, Types.HostError> OnRequest(Host.Context ctx)
    {
        var metadata = ctx.RequestMetadata();
        return metadata.IsErr
            ? Result<Types.Decision, Types.HostError>.Err(metadata.AsErr)
            : Result<Types.Decision, Types.HostError>.Ok(Route(metadata.AsOk.method, metadata.AsOk.requestUri));
    }

    public static Result<Types.Decision, Types.HostError> OnEvent(Host.Context ctx, Types.Event ev) =>
        Result<Types.Decision, Types.HostError>.Ok(Types.Decision.ContinueNative());
}
