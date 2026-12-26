using Ksip.Sdk;
using Starter;

static void Check(bool condition, string label)
{
    if (!condition) throw new Exception(label);
}
Check(Policy.Route("OPTIONS", "sip:anywhere") == new Respond(new Reply(200, "OK")), "OPTIONS");
Check(Policy.Route("INVITE", "sip:100@sip.lab.invalid") == new Relay("sip:100@asterisk-a.invalid"), "INVITE");
foreach (var method in new[] { "ACK", "CANCEL" })
    Check(Policy.Route(method, "sip:100@sip.lab.invalid") is Drop, method);
foreach (var (method, uri) in new[] { ("INVITE", "sip:101@sip.lab.invalid"), ("INVITE", "sip:100@other.invalid"), ("INVITE", "sip:100@sip.lab.invalid;transport=udp"), ("invite", "sip:100@sip.lab.invalid"), ("BYE", "sip:100@sip.lab.invalid"), ("TRAP", ""), ("", "") })
    Check(Policy.Route(method, uri) == new Respond(new Reply(405, "Method Not Allowed")), $"{method} {uri}");
Console.WriteLine("11 routing cases passed");
