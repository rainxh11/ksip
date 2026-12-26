using Ksip.Sdk;
using RouterWorld;
using Starter;
using Types = RouterWorld.wit.Imports.ksip.routing.v0_1_0.ITypesImports;
using Host = RouterWorld.wit.Imports.ksip.routing.v0_1_0.IHostImports;

namespace RouterWorld.Exports;

public sealed class RouterWorldExportsImpl : IRouterWorldExports
{
    public static Result<None, Types.HostError> Initialize(Types.Initialization config) =>
        config.stateSchema == 0
            ? Result<None, Types.HostError>.Err(new Types.HostError(Types.ErrorCode.INVALID_INPUT, "state schema must be nonzero"))
            : Result<None, Types.HostError>.Ok(new None());

    public static Result<Types.Decision, Types.HostError> OnRequest(Host.Context ctx)
    {
        var metadata = ctx.RequestMetadata();
        if (metadata.IsErr) return Result<Types.Decision, Types.HostError>.Err(metadata.AsErr);
        var decision = Policy.Route(metadata.AsOk.method, metadata.AsOk.requestUri) switch
        {
            Respond r => Types.Decision.Respond(new Types.Reply(r.Reply.Status, r.Reply.Reason)),
            Relay r => Types.Decision.Relay(new Types.Target(r.Uri, r.Listener)),
            Drop => Types.Decision.Drop(),
            _ => throw new InvalidOperationException("unsupported decision")
        };
        return Result<Types.Decision, Types.HostError>.Ok(decision);
    }

    public static Result<Types.Decision, Types.HostError> OnEvent(Host.Context ctx, Types.Event ev) =>
        Result<Types.Decision, Types.HostError>.Ok(Types.Decision.ContinueNative());
}
