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
#if KSIP_PROXY_LAB
        Decision decision = Router.RouteProxyLab(method, metadata.AsOk.requestUri);
#else
        Decision decision = new Respond(Router.Route(new HostRequest(method)));
#endif
        var result = decision switch
        {
            Respond respond => Types.Decision.Respond(new Types.Reply(respond.Reply.Status, respond.Reply.Reason)),
            Relay relay => Types.Decision.Relay(new Types.Target(relay.Uri, relay.Listener)),
            _ => throw new InvalidOperationException("unsupported decision")
        };
        return Result<Types.Decision, Types.HostError>.Ok(result);
    }

    public static Result<Types.Decision, Types.HostError> OnEvent(Host.Context ctx, Types.Event ev) =>
        Result<Types.Decision, Types.HostError>.Ok(Types.Decision.ContinueNative());

    private sealed record HostRequest(string Value) : IRequest { public string Method() => Value; }
}
