using System.Buffers.Binary;
using System.Text;
using CombinedWorld;
using Types = CombinedWorld.wit.Imports.ksip.routing.v0_1_0.ITypesImports;
using Host = CombinedWorld.wit.Imports.ksip.routing.v0_1_0.IHostImports;
using Deferred = CombinedWorld.wit.Exports.ksip.deferred.v0_1_0.IPolicyExports;

namespace CombinedWorld.Exports
{
    public sealed class CombinedWorldExportsImpl : ICombinedWorldExports
    {
        public static Result<None, Types.HostError> Initialize(Types.Initialization config)
        {
            AccessPolicy.Generation = config.generation;
            AccessPolicy.Schema = config.stateSchema;
            return Result<None, Types.HostError>.Ok(new None());
        }

        public static Result<Types.Decision, Types.HostError> OnRequest(Host.Context ctx)
        {
            var metadata = ctx.RequestMetadata();
            if (metadata.IsErr) return Result<Types.Decision, Types.HostError>.Err(metadata.AsErr);
            var m = metadata.AsOk;
            if (!AccessPolicy.Allow(m)) return Ok(Types.Decision.Drop());
            var body = ctx.Body();
            if (body.IsErr) return Result<Types.Decision, Types.HostError>.Err(body.AsErr);
            if (body.AsOk.Length != 0) return Ok(Types.Decision.Drop());
            var auth = ctx.Headers("X-Authorization-JWT");
            if (auth.IsErr) return Result<Types.Decision, Types.HostError>.Err(auth.AsErr);
            if (auth.AsOk.Count != 0) return Ok(Types.Decision.Drop());
            var contact = ctx.Headers("Contact");
            if (contact.IsErr) return Result<Types.Decision, Types.HostError>.Err(contact.AsErr);
            if (contact.AsOk.Count != 0) return Ok(Types.Decision.Drop());
            var inbound = m.listener == "pbx-inbound" || m.listener == "pbx-offline";
            return Ok(Types.Decision.Relay(new Types.Target(inbound && m.revision != ulong.MaxValue ? m.requestUri : "sip:127.0.0.1:5090", null)));
        }
        public static Result<Types.Decision, Types.HostError> OnEvent(Host.Context ctx, Types.Event ev) => Ok(Types.Decision.Drop());
        private static Result<Types.Decision, Types.HostError> Ok(Types.Decision value) => Result<Types.Decision, Types.HostError>.Ok(value);
    }

    internal static class AccessPolicy
    {
        internal static ulong Generation;
        internal static uint Schema;
        private static bool UserChar(char c) => c is >= 'a' and <= 'z' or >= 'A' and <= 'Z' or >= '0' and <= '9' or '-' or '_' or '.' or '+';
        private static bool User(string value) => value.Length != 0 && value.All(UserChar);
        private static string? UserFromUri(string uri) => uri.StartsWith("sip:", StringComparison.Ordinal) && uri.EndsWith("@local.sip", StringComparison.Ordinal) && uri.Length >= 14 ? uri[4..^10] : null;
        internal static bool Mobile(string uri)
        {
            var user = UserFromUri(uri);
            if (user == null || !user.StartsWith("m-", StringComparison.Ordinal)) return false;
            var rest = user[2..];
            var dot = rest.LastIndexOf('.');
            return dot > 0 && dot < rest.Length - 1 && User(rest);
        }
        internal static bool Allow(Types.Metadata m)
        {
            var inbound = m.listener == "pbx-inbound" || m.listener == "pbx-offline";
            var user = UserFromUri(m.requestUri);
            var allowed = (m.method == "REGISTER" && m.requestUri == "sip:local.sip") ||
                (m.method == "INVITE" && user != null && User(user)) ||
                (m.method == "SUBSCRIBE" && m.listener == "" && (m.requestUri == "sip:100@local.sip" || m.requestUri == "sip:m-alice@local.sip" || m.requestUri == "sip:m-alice.blue@local.sip"));
            var offline = m.listener != "pbx-offline" || (user != null && user.StartsWith("m-", StringComparison.Ordinal) && user[2..].Contains('.'));
            return allowed && offline && m.sourceAddress.Length == 0 && (m.listener == "" || (inbound && m.method == "INVITE")) &&
                (inbound ? m.protocol == Types.Transport.UDP : m.protocol == Types.Transport.WS) && m.transactionId == null;
        }
        internal static byte[]? State(ulong generation, ulong revision, ulong baseline, string uri)
        {
            var bytes = Encoding.UTF8.GetBytes(uri);
            if (bytes.Length > 227) return null;
            var result = new byte[29 + bytes.Length];
            "KSIP\x01"u8.CopyTo(result);
            BinaryPrimitives.WriteUInt64LittleEndian(result.AsSpan(5), generation);
            BinaryPrimitives.WriteUInt64LittleEndian(result.AsSpan(13), revision);
            BinaryPrimitives.WriteUInt64LittleEndian(result.AsSpan(21), baseline);
            bytes.CopyTo(result, 29);
            return result;
        }
    }
}

namespace CombinedWorld.wit.Exports.ksip.deferred.v0_1_0
{
    public sealed class PolicyExportsImpl : IPolicyExports
    {
        public static Deferred.Continuation? Admit(Deferred.Admission input)
        {
            if (CombinedWorld.Exports.AccessPolicy.Generation == 0 || CombinedWorld.Exports.AccessPolicy.Generation != input.generation || input.revision == 0 || !CombinedWorld.Exports.AccessPolicy.Mobile(input.requestUri)) return null;
            var state = CombinedWorld.Exports.AccessPolicy.State(input.generation, input.revision, input.registrationRevision, input.requestUri);
            return state == null ? null : new Deferred.Continuation(CombinedWorld.Exports.AccessPolicy.Schema, state);
        }
        public static Deferred.Resolution Resume(Deferred.RegistrationEvent input)
        {
            var generation = CombinedWorld.Exports.AccessPolicy.Generation;
            var saved = input.saved.state;
            if (generation == 0 || generation != input.generation || input.revision == 0 || input.remainingMs is < 1 or > 30000 || input.saved.schema != CombinedWorld.Exports.AccessPolicy.Schema || !CombinedWorld.Exports.AccessPolicy.Mobile(input.requestUri) || saved.Length is < 29 or > 256) return Deferred.Resolution.DENY;
            var revision = BinaryPrimitives.ReadUInt64LittleEndian(saved.AsSpan(13));
            var baseline = BinaryPrimitives.ReadUInt64LittleEndian(saved.AsSpan(21));
            var expected = CombinedWorld.Exports.AccessPolicy.State(generation, revision, baseline, input.requestUri);
            return revision != 0 && input.revision >= revision && input.registrationRevision > baseline && expected != null && saved.AsSpan().SequenceEqual(expected) ? Deferred.Resolution.APPEND : Deferred.Resolution.DENY;
        }
    }
    public sealed class LateForkExportsImpl : ILateForkExports
    {
        public static Deferred.Resolution Authorize(Deferred.RegistrationEvent input) => input.cause == Deferred.Trigger.REGISTRATION ? PolicyExportsImpl.Resume(input) : Deferred.Resolution.DENY;
    }
    public sealed class LiveForkExportsImpl : ILiveForkExports
    {
        public static Deferred.Resolution Authorize(Deferred.Admission input) => CombinedWorld.Exports.AccessPolicy.Generation != 0 && CombinedWorld.Exports.AccessPolicy.Generation == input.generation && input.revision != 0 && input.registrationRevision != 0 && CombinedWorld.Exports.AccessPolicy.Mobile(input.requestUri) ? Deferred.Resolution.APPEND : Deferred.Resolution.DENY;
    }
}
