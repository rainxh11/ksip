export const examples = [
  {
    label: "Rust",
    lang: "rust",
    sdk: "rust",
    file: "src/lib.rs",
    code: `mod sdk;
use sdk::Decision;

pub fn route(method: &str, uri: &str) -> Decision {
    match (method, uri) {
        ("OPTIONS", _) => Decision::Reply(200, "OK"),
        ("ACK" | "CANCEL", _) => Decision::Drop,
        ("INVITE", "sip:100@sip.lab.invalid") =>
            Decision::Relay("sip:100@asterisk-a.invalid"),
        _ => Decision::Reply(405, "Method Not Allowed"),
    }
}`,
    maturity: "Reference SDK",
  },
  {
    label: "Go",
    lang: "go",
    sdk: "go",
    file: "policy/policy.go",
    code: `func Route(method, uri string) Decision {
    switch method {
    case "OPTIONS":
        return Decision{Reply: sip.Reply{Status: sip.OK, Reason: "OK"}}
    case "ACK", "CANCEL":
        return Decision{Drop: true}
    case "INVITE":
        if uri == "sip:100@sip.lab.invalid" {
            return Decision{Target: "sip:100@asterisk-a.invalid"}
        }
    }
    return Decision{Reply: sip.Reply{
        Status: sip.MethodNotAllowed, Reason: "Method Not Allowed"}}
}`,
    maturity: "TinyGo · Lab SDK",
  },
  {
    label: "C#",
    lang: "csharp",
    sdk: "csharp",
    file: "Policy/Policy.cs",
    code: `public static class Policy
{
    public static Decision Route(string method, string uri) =>
        (method, uri) switch
        {
            ("ACK" or "CANCEL", _) => new Drop(),
            ("OPTIONS", _) => new Respond(new Reply(200, "OK")),
            ("INVITE", "sip:100@sip.lab.invalid") =>
                new Relay("sip:100@asterisk-a.invalid"),
            _ => new Respond(new Reply(405, "Method Not Allowed"))
        };
}`,
    maturity: "Experimental",
  },
  {
    label: "TypeScript",
    lang: "typescript",
    sdk: "typescript",
    file: "example/policy.ts",
    code: `import {
  drop, relay, respond, type Decision, type Request
} from "../src/index";

export function route(request: Request): Decision {
  if (request.method === "OPTIONS") return respond(200, "OK");
  if (request.method === "ACK" || request.method === "CANCEL")
    return drop();
  if (request.method === "INVITE" &&
      request.uri === "sip:100@sip.lab.invalid") {
    return relay("sip:100@asterisk-a.invalid");
  }
  return respond(405, "Method Not Allowed");
}`,
    maturity: "Pre-alpha · Synchronous",
  },
  {
    label: "Dart",
    lang: "dart",
    sdk: "dart",
    file: "example/policy.dart",
    code: `import '../lib/ksip.dart';

Decision route(Request request) {
  if (request.method == 'OPTIONS') return Respond(200, 'OK');
  if (request.method == 'ACK' || request.method == 'CANCEL')
    return const Drop();
  if (request.method == 'INVITE' &&
      request.uri == 'sip:100@sip.lab.invalid') {
    return Relay('sip:100@asterisk-a.invalid');
  }
  return Respond(405, 'Method Not Allowed');
}`,
    maturity: "Pre-alpha · Synchronous",
  },
] as const;
