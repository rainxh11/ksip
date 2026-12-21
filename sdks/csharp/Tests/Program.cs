using Ksip.Sdk;

static void Check(bool value, string message)
{
    if (!value) throw new Exception(message);
}
Check(Router.Route(new MockRequest("OPTIONS")) == new Reply(200, "OK"), "OPTIONS");
foreach (var method in new[] { "INVITE", "", "options", "UNKNOWN" })
    Check(Router.Route(new MockRequest(method)) == new Reply(405, "Method Not Allowed"), method);
try { Router.Route(new FailingRequest()); throw new Exception("host error swallowed"); }
catch (InvalidOperationException e) when (e.Message == "unavailable") { }
Console.WriteLine("native mock tests: 3 passed");

sealed record MockRequest(string Value) : IRequest { public string Method() => Value; }
sealed class FailingRequest : IRequest { public string Method() => throw new InvalidOperationException("unavailable"); }
