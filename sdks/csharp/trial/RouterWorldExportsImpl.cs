using Ksip.Sdk;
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

    public static Result<Types.Decision, Types.HostError> OnRequest(Host.Context ctx)
    {
        var metadata = ctx.RequestMetadata();
        if (metadata.IsErr) return Result<Types.Decision, Types.HostError>.Err(metadata.AsErr);
        var method = metadata.AsOk.method;
#if KSIP_TEST_TRAP
        if (method == "TRAP") throw new InvalidOperationException("test trap");
#endif
        var reply = Router.Route(new HostRequest(method));
        return Result<Types.Decision, Types.HostError>.Ok(Types.Decision.Respond(new Types.Reply(reply.Status, reply.Reason)));
    }

    public static Result<Types.Decision, Types.HostError> OnEvent(Host.Context ctx, Types.Event ev) =>
        Result<Types.Decision, Types.HostError>.Ok(Types.Decision.ContinueNative());

    private sealed record HostRequest(string Value) : IRequest { public string Method() => Value; }
}
