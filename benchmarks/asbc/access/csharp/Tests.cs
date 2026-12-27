using Types = CombinedWorld.wit.Imports.ksip.routing.v0_1_0.ITypesImports;
using P = CombinedWorld.wit.Exports.ksip.deferred.v0_1_0.IPolicyExports;
using CombinedWorld.Exports;
using CombinedWorld.wit.Exports.ksip.deferred.v0_1_0;

static class Tests
{
    static void Check(bool value) { if (!value) throw new Exception("access policy assertion failed"); }
    static Types.Metadata Request(string method, string uri, string listener = "", Types.Transport transport = Types.Transport.WS) => new(method, uri, "", listener, transport, null, 1);
    static void Main()
    {
        Check(AccessPolicy.Allow(Request("REGISTER", "sip:local.sip")));
        Check(AccessPolicy.Allow(Request("INVITE", "sip:m-alice.blue@local.sip", "pbx-inbound", Types.Transport.UDP)));
        Check(!AccessPolicy.Allow(Request("INVITE", "sip:m-alice@local.sip", "pbx-offline", Types.Transport.UDP)));
        foreach (var uri in new[] { "sip:100@local.sip", "sip:m-alice@local.sip", "sip:m-alice.blue@local.sip" }) Check(AccessPolicy.Allow(Request("SUBSCRIBE", uri)));
        Check(!AccessPolicy.Allow(Request("SUBSCRIBE", "sip:other@local.sip")));
        Check(!AccessPolicy.Allow(Request("SUBSCRIBE", "sip:100@local.sip", "pbx-inbound", Types.Transport.UDP)));
        Check(!AccessPolicy.Allow(Request("INVITE", "sip:100@local.sip", "", Types.Transport.UDP)));
        Check(!AccessPolicy.Allow(Request("INVITE", "sip:bad%40@local.sip")));
        var meta = Request("INVITE", "sip:100@local.sip"); meta.transactionId = "old"; Check(!AccessPolicy.Allow(meta));
        CombinedWorldExportsImpl.Initialize(new Types.Initialization(7, Array.Empty<byte>(), "", 4));
        var admission = new P.Admission(7, "sip:m-alice.blue@local.sip", 3, 10);
        var saved = PolicyExportsImpl.Admit(admission); Check(saved.HasValue);
        var e = new P.RegistrationEvent(7, admission.requestUri, 3, 11, P.Trigger.REGISTRATION, 30000, saved!.Value);
        Check(PolicyExportsImpl.Resume(e) == P.Resolution.APPEND);
        Check(LateForkExportsImpl.Authorize(e) == P.Resolution.APPEND);
        Check(LiveForkExportsImpl.Authorize(admission) == P.Resolution.APPEND);
        e.cause = P.Trigger.WAKE; Check(LateForkExportsImpl.Authorize(e) == P.Resolution.DENY);
        e.remainingMs = 0; Check(PolicyExportsImpl.Resume(e) == P.Resolution.DENY);
        e.remainingMs = 30001; Check(PolicyExportsImpl.Resume(e) == P.Resolution.DENY);
        e.remainingMs = 1; e.registrationRevision = 10; Check(PolicyExportsImpl.Resume(e) == P.Resolution.DENY);
        e.registrationRevision = 11; e.revision = 2; Check(PolicyExportsImpl.Resume(e) == P.Resolution.DENY);
        e.revision = 3; e.saved.state[0] ^= 1; Check(PolicyExportsImpl.Resume(e) == P.Resolution.DENY);
        Check(PolicyExportsImpl.Admit(new P.Admission(8, admission.requestUri, 3, 10)) == null);
        Check(PolicyExportsImpl.Admit(new P.Admission(7, "sip:m-" + new string('a', 220) + ".x@local.sip", 3, 10)) == null);
        CombinedWorldExportsImpl.Initialize(new Types.Initialization(8, Array.Empty<byte>(), "", 4));
        Check(LiveForkExportsImpl.Authorize(admission) == P.Resolution.DENY);
        Console.WriteLine("C# access policy checks passed");
    }
}
