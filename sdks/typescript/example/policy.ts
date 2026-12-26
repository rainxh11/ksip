import { drop, relay, respond, type Decision, type Request } from "../src/index";

/** Editable synthetic lab policy; all actual SIP actions remain host-owned. */
export function route(request: Request): Decision {
  if (request.method === "OPTIONS") return respond(200, "OK");
  if (request.method === "ACK" || request.method === "CANCEL") return drop();
  if (request.method === "INVITE" && request.uri === "sip:100@sip.lab.invalid") {
    return relay("sip:100@asterisk-a.invalid");
  }
  return respond(405, "Method Not Allowed");
}

declare global {
  var ksipRoute: (request: Request) => Decision;
}
globalThis.ksipRoute = route;
