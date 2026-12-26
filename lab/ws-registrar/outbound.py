"""Opt-in direct WS/WSS outbound flow acceptance; synthetic loopback peers only.

Run through wire.py with KSIP_OUTBOUND_WIRE=1 inside the isolated lab image.
Call helpers also exercise dialog affinity when a registration moves.
"""
import re
import secrets
import socket

import wire

BOB_PASSWORD = secrets.token_hex(24)
INSTANCE = "<urn:uuid:1a2b3c4d-1111-4222-8333-123456789abc>"


def credentials():
    return f"bob:{wire.REALM}:{wire.sha(f'bob:{wire.REALM}:{BOB_PASSWORD}')}\n"


def fields(message, name):
    return re.findall(rf"(?im)^{re.escape(name)}:\s*([^\r\n]+)", message)


def authorization(challenge, user, password):
    uri = f"sip:{wire.REALM}"
    nonce = challenge["nonce"]
    cnonce = secrets.token_hex(16)
    nc = "00000001"
    digest = wire.sha(f'{wire.sha(f"{user}:{wire.REALM}:{password}")}:{nonce}:{nc}:{cnonce}:auth:{wire.sha(f"REGISTER:{uri}")}')
    result = (f'Digest username="{user}", realm="{wire.REALM}", nonce="{nonce}", '
              f'uri="{uri}", response="{digest}", algorithm=SHA-256, qop=auth, nc={nc}, cnonce="{cnonce}"')
    if "opaque" in challenge:
        result += f', opaque="{challenge["opaque"]}"'
    return result


def register(ws, uri, *, user="alice", target=None, reg_id=1, expires=300,
             q="1.0", expected=200, sequence=None, outbound=True):
    target = target or user
    password = wire.PASSWORD if user == "alice" else BOB_PASSWORD
    params = f';+sip.instance="{INSTANCE}";reg-id={reg_id}' if outbound else ""
    contact = f"Contact: <{uri}>{params};expires={expires};q={q}\r\n"
    support = "Supported: outbound\r\n" if outbound else ""
    def request(auth=None, to_user=None):
        ws.seq += 1
        seq = ws.seq if sequence is None or auth is None else sequence
        transport = "WSS" if ws.secure else "WS"
        return (f"REGISTER sip:{wire.REALM} SIP/2.0\r\n"
                f"Via: SIP/2.0/{transport} client.invalid;branch=z9hG4bK{secrets.token_hex(8)};rport\r\n"
                f"From: <sip:{user}@{wire.REALM}>;tag=lab\r\nTo: <sip:{to_user or user}@{wire.REALM}>\r\n"
                f"Call-ID: {ws.call_id}\r\nCSeq: {seq} REGISTER\r\nMax-Forwards: 70\r\n"
                f"{contact}{support}" + (f"Authorization: {auth}\r\n" if auth else "") + "Content-Length: 0\r\n\r\n")
    response = ws.exchange(request(), 401)
    match = re.search(r"(?im)^WWW-Authenticate:\s*Digest\s+([^\r\n]+)", response)
    assert match, "missing digest challenge"
    challenge = wire.parse_keqv_list(wire.parse_http_list(match.group(1)))
    response = ws.exchange(request(authorization(challenge, user, password), target), expected)
    if expected == 200 and outbound:
        assert any("outbound" in v.lower().split(",") for v in fields(response, "Require")), "missing Require: outbound"
        contacts = fields(response, "Contact")
        if expires:
            assert any(uri in c and INSTANCE.lower() in c.lower() and f"reg-id={reg_id}" in c.lower() for c in contacts), "missing tuple in response Contact"
        else:
            assert not any(INSTANCE.lower() in c.lower() and f"reg-id={reg_id}" in c.lower() for c in contacts), "removed tuple returned"
    return response


def silence(ws):
    ws.sock.settimeout(.35)
    try:
        message = ws.recv()
        raise AssertionError(f"unexpected old-flow message: {message.splitlines()[0]}")
    except socket.timeout:
        pass
    finally:
        ws.sock.settimeout(3)


def answer(message, contact, status="200 OK"):
    lines = [f"SIP/2.0 {status}"]
    for name in ("Via", "From", "To", "Call-ID", "CSeq", "Record-Route"):
        values = fields(message, name)
        if name != "Record-Route":
            assert values, f"missing {name}"
        for value in values:
            if name == "To" and ";tag=" not in value:
                value += ";tag=callee"
            lines.append(f"{name}: {value}")
    lines.extend((f"Contact: <{contact}>", "Content-Length: 0", "", ""))
    return "\r\n".join(lines)


def call(caller, callee, old, contact, caller_uri="sip:bob@caller.invalid;transport=ws", after_ack=None):
    call_id = secrets.token_hex(12) + "@call.invalid"
    transport = "WSS" if caller.secure else "WS"
    def request(method, uri, to, seq, routes=""):
        return (f"{method} {uri} SIP/2.0\r\nVia: SIP/2.0/{transport} caller.invalid;branch=z9hG4bK{secrets.token_hex(8)};rport\r\n"
                f"From: <sip:bob@{wire.REALM}>;tag=caller\r\nTo: {to}\r\nCall-ID: {call_id}\r\n"
                f"CSeq: {seq} {method}\r\nContact: <{caller_uri}>\r\n{routes}Max-Forwards: 70\r\nContent-Length: 0\r\n\r\n")
    caller.send(request("INVITE", f"sip:alice@{wire.REALM}", f"<sip:alice@{wire.REALM}>", 1))
    incoming = callee.recv()
    assert incoming.startswith(f"INVITE {contact} SIP/2.0\r\n") and fields(incoming, "Call-ID") == [call_id]
    port = callee.sock.getpeername()[1]
    assert fields(incoming, "Via")[0].startswith(f"SIP/2.0/{transport} 127.0.0.1:{port};")
    assert len(fields(incoming, "Via")) == 2
    if old is not None:
        silence(old)
    callee.send(answer(incoming, contact, "180 Ringing"))
    callee.send(answer(incoming, contact))
    ringing = False
    for _ in range(8):
        final = caller.recv()
        assert fields(final, "Call-ID") == [call_id]
        if final.startswith("SIP/2.0 200 "):
            assert ringing, "missing 180 before 200"
            break
        assert re.match(r"SIP/2\.0 1\d\d ", final), "unexpected INVITE response"
        ringing |= final.startswith("SIP/2.0 180 ")
    else:
        raise AssertionError("no final INVITE response")
    routes = fields(final, "Record-Route")
    scheme = 'sips' if callee.secure else 'sip'
    assert routes == [f"<{scheme}:127.0.0.1:{port};transport=ws;lr>"], "wrong listener or route set"
    route_headers = "".join(f"Route: {r}\r\n" for r in reversed(routes))
    to = fields(final, "To")[0]
    caller.send(request("ACK", contact, to, 1, route_headers))
    ack = callee.recv()
    assert ack.startswith(f"ACK {contact} SIP/2.0\r\n") and fields(ack, "Call-ID") == [call_id]
    assert not fields(ack, "Route") and fields(ack, "CSeq") == ["1 ACK"]
    if after_ack:
        after_ack()
    caller.send(request("BYE", contact, to, 2, route_headers))
    bye = callee.recv()
    assert bye.startswith("BYE ") and fields(bye, "Call-ID") == [call_id]
    callee.send(answer(bye, contact))
    result = caller.recv()
    assert result.startswith("SIP/2.0 200 ") and fields(result, "CSeq") == ["2 BYE"] and fields(result, "Call-ID") == [call_id]
    if old is not None:
        silence(old)


def suite(port, secure, cert):
    label = "wss" if secure else "ws"
    sockets = [wire.WebSocket(port, secure, cert) for _ in range(4)]
    old, current, sibling, caller = sockets
    uri = "sip:alice@outbound.invalid;transport=ws"
    changed = "sip:alice@replacement.invalid;transport=ws"
    try:
        register(caller, "sip:bob@caller.invalid;transport=ws", user="bob", outbound=False)
        register(old, uri, q="0.8")
        current.call_id = old.call_id
        current.seq = old.seq + 10
        register(current, changed, q="0.8")
        register(old, uri, expires=0, expected=403)
        register(current, changed, expected=500, sequence=1)
        register(caller, uri, user="bob", target="alice", expected=403)
        print(f"PASS {label}/replacement-stale-and-principal", flush=True)
        old.close()
        register(current, changed)
        print(f"PASS {label}/replacement-survives-old-close", flush=True)
        sibling.call_id = current.call_id
        sibling.seq = current.seq + 10
        register(sibling, changed, reg_id=2, q="0.2")
        current.seq = sibling.seq + 10
        register(current, changed, reg_id=1, q="0.8")
        register(current, changed, reg_id=1, expires=0)
        sibling.seq = current.seq + 10
        register(sibling, changed, reg_id=2, q="0.2")
        print(f"PASS {label}/independent-reg-ids-and-removal", flush=True)
        legacy = "sip:alice@legacy.invalid;transport=ws"
        current.seq = sibling.seq + 10
        register(current, legacy, outbound=False)
        sibling.seq = current.seq + 10
        register(sibling, legacy, outbound=False, expected=403)
        print(f"PASS {label}/legacy-cross-flow-protection", flush=True)
    finally:
        for ws in sockets:
            ws.close()
