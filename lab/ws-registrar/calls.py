"""Opt-in same-transport, real-process registered WS/WSS call gate."""
import re
import secrets
import socket

import outbound as fixture
import wire


def denied_or_silent(ws):
    ws.sock.settimeout(.35)
    try:
        result = ws.recv()
        assert result.startswith("SIP/2.0 403 "), "unexpected response to denied request"
    except socket.timeout:
        pass
    finally:
        ws.sock.settimeout(3)


def cancel(caller, callee, silent, contact):
    call_id = secrets.token_hex(12) + "@cancel.invalid"
    branch = "z9hG4bK" + secrets.token_hex(8)
    transport = "WSS" if caller.secure else "WS"
    uri = f"sip:alice@{wire.REALM}"
    headers = (f"Via: SIP/2.0/{transport} caller.invalid;branch={branch};rport\r\n"
               f"From: <sip:bob@{wire.REALM}>;tag=caller\r\nTo: <{uri}>\r\n"
               f"Call-ID: {call_id}\r\nCSeq: 1 {{method}}\r\nMax-Forwards: 70\r\n"
               "Contact: <sip:bob@caller.invalid;transport=ws>\r\nContent-Length: 0\r\n\r\n")
    def request(method):
        return f"{method} {uri} SIP/2.0\r\n" + headers.format(method=method)
    caller.send(request("INVITE"))
    invite = callee.recv()
    assert invite.startswith("INVITE ") and fixture.fields(invite, "Call-ID") == [call_id]
    fixture.silence(silent)
    callee.send(fixture.answer(invite, contact, "180 Ringing"))
    for _ in range(8):
        reply = caller.recv()
        assert fixture.fields(reply, "Call-ID") == [call_id]
        if reply.startswith("SIP/2.0 180 "):
            break
        assert reply.startswith("SIP/2.0 100 ")
    else:
        raise AssertionError("missing 180 before CANCEL")
    caller.send(request("CANCEL"))
    forwarded = callee.recv()
    assert forwarded.startswith("CANCEL ") and fixture.fields(forwarded, "Call-ID") == [call_id]
    callee.send(fixture.answer(forwarded, contact))
    callee.send(fixture.answer(invite, contact, "487 Request Terminated"))
    seen = set()
    terminated = None
    for _ in range(8):
        reply = caller.recv()
        assert fixture.fields(reply, "Call-ID") == [call_id]
        cseq = fixture.fields(reply, "CSeq")
        if reply.startswith("SIP/2.0 200 ") and cseq == ["1 CANCEL"]:
            seen.add("cancel")
        elif reply.startswith("SIP/2.0 487 ") and cseq == ["1 INVITE"]:
            seen.add("invite")
            terminated = reply
        else:
            assert reply.startswith("SIP/2.0 100 ")
        if seen == {"cancel", "invite"}:
            break
    assert seen == {"cancel", "invite"}, "incomplete CANCEL transaction"
    to = fixture.fields(terminated, "To")[0]
    ack = request("ACK").replace(f"To: <{uri}>\r\n", f"To: {to}\r\n")
    caller.send(ack)
    downstream_ack = callee.recv()
    assert downstream_ack.startswith("ACK ") and fixture.fields(downstream_ack, "Call-ID") == [call_id]
    fixture.silence(silent)


def suite(port, secure, cert):
    label = "wss" if secure else "ws"
    sockets = [wire.WebSocket(port, secure, cert) for _ in range(5)]
    old, current, sibling, caller, replacement_caller = sockets
    uri = "sip:alice@outbound.invalid;transport=ws"
    changed = "sip:alice@replacement.invalid;transport=ws"
    caller_uri = "sip:bob@caller.invalid;transport=ws"
    try:
        fixture.register(caller, caller_uri, user="bob", outbound=False)
        fixture.register(old, uri, q="0.8")
        current.call_id, current.seq = old.call_id, old.seq + 10
        # Move the registration during the first dialog. The existing BYE
        # must follow that original dialog, and a fresh INVITE the new flow.
        def replace_while_connected():
            fixture.register(current, changed, q="0.8")
        fixture.call(caller, old, current, uri, after_ack=replace_while_connected)
        fixture.silence(current)
        print(f"PASS {label}/established-dialog-survives-registration-move", flush=True)
        fixture.call(caller, current, old, changed)
        old.close()
        fixture.call(caller, current, None, changed)
        print(f"PASS {label}/live-takeover-old-close-dialog", flush=True)
        sibling.call_id, sibling.seq = current.call_id, current.seq + 10
        fixture.register(sibling, changed, reg_id=2, q="0.2")
        current.seq = sibling.seq + 10
        fixture.register(current, changed, reg_id=1, q="0.8")
        fixture.call(caller, current, sibling, changed)
        cancel(caller, current, sibling, changed)
        fixture.register(current, changed, reg_id=1, expires=0)
        fixture.call(caller, sibling, current, changed)
        print(f"PASS {label}/priority-removal-cancel", flush=True)
        # A separately authenticated replacement fences the former caller flow.
        # Use an outbound tuple for Bob so that a live takeover is authorized.
        bob_uri = "sip:bob@caller-outbound.invalid;transport=ws"
        fixture.register(caller, bob_uri, user="bob")
        replacement_caller.call_id, replacement_caller.seq = caller.call_id, caller.seq + 10
        fixture.register(replacement_caller, bob_uri, user="bob")
        # Sending a forged From on Bob's flow must never reach Alice.
        forged = (f"INVITE sip:alice@{wire.REALM} SIP/2.0\r\n"
                  f"Via: SIP/2.0/{'WSS' if secure else 'WS'} caller.invalid;branch=z9hG4bK{secrets.token_hex(8)};rport\r\n"
                  f"From: <sip:alice@{wire.REALM}>;tag=forged\r\nTo: <sip:alice@{wire.REALM}>\r\n"
                  f"Call-ID: {secrets.token_hex(8)}@forged.invalid\r\nCSeq: 1 INVITE\r\n"
                  f"Contact: <{bob_uri}>\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n")
        replacement_caller.send(forged)
        fixture.silence(sibling)
        denied_or_silent(replacement_caller)
        # A previous caller socket is still open, but its replaced outbound
        # contact must no longer authorize any request to the surviving callee.
        stale = forged.replace(f"From: <sip:alice@{wire.REALM}>", f"From: <sip:bob@{wire.REALM}>")
        # Use a fresh transaction so a cached rejection cannot mask an authorization bug.
        stale = re.sub(r"branch=z9hG4bK[0-9a-f]+", "branch=z9hG4bK" + secrets.token_hex(8), stale)
        stale = re.sub(r"Call-ID: [^\r\n]+", f"Call-ID: {secrets.token_hex(8)}@stale.invalid", stale)
        caller.send(stale)
        fixture.silence(sibling)
        denied_or_silent(caller)
        fixture.call(replacement_caller, sibling, current, changed, bob_uri)
        print(f"PASS {label}/forged-and-stale-callers-denied", flush=True)
    finally:
        for ws in sockets:
            ws.close()
