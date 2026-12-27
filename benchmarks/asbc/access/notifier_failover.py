"""Check authenticated subscriber branch selection over real WS and UDP."""
import select
import socket
import time

import access_server_wire as sip
import subscriptions as events


def final(ws, request, status):
    for _ in range(5):
        reply = ws.recv()
        assert sip.fields(reply, "Call-ID") == sip.fields(request, "Call-ID")
        assert sip.fields(reply, "CSeq") == ["1 SUBSCRIBE"]
        assert events.SERVICE not in reply and sip.TOKEN not in reply
        if reply.startswith("SIP/2.0 100 "):
            continue
        assert reply.startswith(f"SIP/2.0 {status} "), "wrong subscription outcome"
        return
    raise AssertionError("missing subscription outcome")


def accepted(request, port):
    route = sip.fields(request, "Record-Route")[0]
    extra = (f"Contact: <sip:m-alice@{sip.HOST}:{port}>\r\n"
             f"Expires: 60\r\nRecord-Route: {route}\r\n")
    return sip.pbx_reply(request, 200, extra).replace(b";tag=pbx", b";tag=notifier")


def check_assertion(message, request):
    assert message.startswith("SUBSCRIBE sip:m-alice@local.sip SIP/2.0\r\n")
    assert sip.fields(message, "X-Ksip-User") == ["m-alice"]
    assert sip.fields(message, "X-Ksip-Tenant") == ["blue"]
    assert sip.fields(message, "X-Ksip-Service-Token") == [events.SERVICE]
    assert not any(value in message for value in (sip.TOKEN, "forged", "mallory"))
    for header in ("Call-ID", "CSeq", "Event", "From", "To"):
        assert sip.fields(message, header) == sip.fields(request, header)


def next_branch(primary, backup, first, peer):
    deadline = time.monotonic() + 6
    while time.monotonic() < deadline:
        ready, _, _ = select.select([primary, backup], [], [], .25)
        for sock in ready:
            raw, source = sock.recvfrom(16384)
            assert source == peer
            if sock is primary:
                assert raw == first, "unexpected new branch on primary"
            else:
                assert sip.fields(raw.decode(), "Via")[0] != sip.fields(first.decode(), "Via")[0]
                return raw.decode()
    raise AssertionError("no backup branch")


def check_dialog(ws, primary, backup, message, peer):
    route = sip.fields(message, "Record-Route")[0]
    note = events.notification(message, route)
    # Even the correct tags and token must not allow the old peer to notify.
    primary.sendto(note.replace("UDP notifier.invalid", "UDP 127.0.0.1:5091").encode(), peer)
    events.quiet(ws.sock)
    backup.sendto(note.replace("UDP notifier.invalid", "UDP 127.0.0.1:5093").encode(), peer)
    incoming = ws.recv()
    assert incoming.startswith("NOTIFY ") and incoming.endswith("<features/>")
    assert sip.fields(incoming, "Call-ID") == sip.fields(message, "Call-ID")
    assert events.SERVICE not in incoming
    ws.send(sip.pbx_reply(incoming, 200).decode())
    for _ in range(4):
        raw, source = backup.recvfrom(16384)
        assert source == peer
        if raw.startswith(b"SIP/2.0 200 "):
            assert sip.fields(raw.decode(), "CSeq") == ["1 NOTIFY"]
            assert sip.fields(raw.decode(), "Call-ID") == sip.fields(message, "Call-ID")
            return
        assert raw.startswith(b"SIP/2.0 100 ")
    raise AssertionError("no NOTIFY response at the selected peer")


def pinned_dialogs(ws, primary, backup):
    # The WS owner supports early NOTIFY and refresh. An error must not
    # migrate an already established dialog to the other peer.
    request = events.subscribe()
    ws.send(request)
    raw, peer = primary.recvfrom(16384)
    sent = raw.decode()
    check_assertion(sent, request)
    route = sip.fields(sent, "Record-Route")[0]
    note = events.notification(sent, route).replace("UDP notifier.invalid", "UDP 127.0.0.1:5091")
    primary.sendto(note.encode(), peer)
    incoming = ws.recv()
    assert incoming.startswith("NOTIFY ") and events.SERVICE not in incoming
    ws.send(sip.pbx_reply(incoming, 200).decode())
    assert primary.recvfrom(16384)[0].startswith(b"SIP/2.0 200 ")
    primary.sendto(sip.pbx_reply(sent, 503).replace(b";tag=pbx", b";tag=notifier"), peer)
    final(ws, request, 503)
    events.quiet(backup)
    print("PASS early NOTIFY prevents a second provider branch")

    sent, peer, route, answer = events.accepted(ws, primary)
    refresh = events.subscribe(target=f"sip:m-alice@{sip.HOST}:5091", seq=2,
                               call=sip.fields(sent, "Call-ID")[0],
                               tag=(sip.fields(answer, "From")[0], sip.fields(answer, "To")[0]),
                               route=route)
    ws.send(refresh)
    raw, source = primary.recvfrom(16384)
    assert source == peer and sip.fields(raw.decode(), "CSeq") == ["2 SUBSCRIBE"]
    primary.sendto(sip.pbx_reply(raw.decode(), 503), peer)
    response = ws.recv()
    assert response.startswith("SIP/2.0 503 ") and sip.fields(response, "CSeq") == ["2 SUBSCRIBE"]
    events.quiet(backup)
    print("PASS rejected refresh remains pinned to the original provider")


def exercise(ws, primary, *, native):
    with socket.socket(type=socket.SOCK_DGRAM) as backup:
        backup.bind((sip.HOST, 5093))
        backup.settimeout(4)
        if native:
            pinned_dialogs(ws, primary, backup)
        for status in (403, 408, 500, 503, None):
            request = events.subscribe()
            ws.send(request)
            first, peer = primary.recvfrom(16384)
            message = first.decode()
            check_assertion(message, request)
            if status is not None:
                primary.sendto(sip.pbx_reply(message, status), peer)
            if status == 403:
                final(ws, request, 403)
                events.quiet(backup)
                print("PASS notifier refusal is final")
                continue
            forwarded = next_branch(primary, backup, first, peer)
            check_assertion(forwarded, request)
            if status == 500:
                backup.sendto(sip.pbx_reply(forwarded, 500), peer)
                final(ws, request, 500)
                events.quiet(primary)
                events.quiet(backup)
                print("PASS notifier retry stops after two 500 responses")
                continue
            primary.sendto(accepted(message, 5091), peer)
            backup.sendto(accepted(forwarded, 5093), peer)
            final(ws, request, 200)
            check_dialog(ws, primary, backup, forwarded, peer)
            print(f"PASS notifier switch after {status or 'silence'}, stale primary excluded")
