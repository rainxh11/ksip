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
foreach (var (uri, target) in new[] {
    ("sip:100@sip.lab.invalid", "sip:100@asterisk-a.invalid"),
    ("sip:101@sip.lab.invalid", "sip:101@asterisk-a.invalid"),
    ("sip:102@sip.lab.invalid", "sip:102@asterisk-a.invalid"),
    ("sip:110@sip.lab.invalid", "sip:110@serial.invalid"),
    ("sip:111@sip.lab.invalid", "sip:111@parallel.invalid"),
    ("sip:112@sip.lab.invalid", "sip:112@redirect.invalid") })
    Check(Router.RouteProxyLab("INVITE", uri) == new Relay(target), uri);
Check(Router.RouteProxyLab("OPTIONS", "sip:health@sip.lab.invalid") == new Respond(new Reply(200, "OK")), "lab OPTIONS");
foreach (var (method, uri) in new[] {
    ("INVITE", "sip:100@other.invalid"), ("INVITE", "sip:103@sip.lab.invalid"),
    ("INVITE", "sip:111@sip.lab.invalid;transport=udp"),
    ("INVITE", "sip:112@sip.lab.invalid;transport=udp"),
    ("INVITE", "sip:112@other.invalid"), ("BYE", "sip:112@sip.lab.invalid"),
    ("INVITE", "sip:100@sip.lab.invalid\r\nX: bad"),
    ("BYE", "sip:100@sip.lab.invalid"), ("invite", "sip:100@sip.lab.invalid"),
    ("TRAP", "sip:100@sip.lab.invalid") })
    Check(Router.RouteProxyLab(method, uri) == new Respond(new Reply(403, "Forbidden")), $"denial: {method} {uri}");
Console.WriteLine("native mock tests: legacy, errors, six relay routes, OPTIONS and ten denials passed");

sealed record MockRequest(string Value) : IRequest { public string Method() => Value; }
sealed class FailingRequest : IRequest { public string Method() => throw new InvalidOperationException("unavailable"); }
