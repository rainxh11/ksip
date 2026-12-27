"""Run both tenants, parking, features and SIPp against one live access owner."""
from contextlib import ExitStack, closing, contextmanager
from functools import partial
import hashlib
import json
import os
from pathlib import Path
import secrets
import select
import socket
import sys
import tempfile
import threading
import time

import access_server_wire as sip
import load
import parking_wire as parking
import probe
import store
import subscriptions as events
from delivery.journal import Sink
from tenants import probe as tenants

BOB_TOKEN = sip.synthetic_token()
BOB_PASSWORD = secrets.token_hex(24)
PROXY = (sip.HOST, 5060)
publish = partial(store.publish, second_password=BOB_PASSWORD)


class Identities(tenants.Introspection):
    tokens = dict(zip((sip.TOKEN, BOB_TOKEN), tenants.IDENTITIES))


@contextmanager
def router(target, limit, journal, *, media_lab=False):
    if target == "kamailio":
        from kamailio.wire import Router
        with Router(credentials=store.lookup, topology=True, management=True, parking=True,
                    media_lab=media_lab, failover=True, second=(BOB_TOKEN, BOB_PASSWORD)) as ref:
            ref.http.journal = journal
            yield ref.ws, ref.process.pid, ref.management_secret, ref.http
        return
    class Gateway(parking.Gateway):
        @staticmethod
        def call_reply(event):
            # The gateway tenant is the configured SIP domain. The account
            # tenant qualifies the local part of the authorized address.
            assert event["tenant"] == "local.sip"
            assert event["callee_aor"] == "sip:m-alice.blue@local.sip"
            journal.record(event["event_type"], event["call_id"])
            return 202, b'{"accepted":true,"target_count":1}'

    with sip.ThreadingHTTPServer((sip.HOST, 0), Gateway) as gateway:
        thread = threading.Thread(target=gateway.serve_forever, daemon=True)
        thread.start()
        try:
            with load.access_server(target, limit, publish, probe.LEASE, topology=True,
                                    service_token=events.SERVICE, failover=True,
                                    command_token=events.COMMAND, tenant_auth=Identities,
                                    push=(gateway.server_port, parking.PUSH_SECRET)) as (ws, pid, path):
                with probe.refresh_while_routing(path, publish):
                    yield ws, pid, events.COMMAND, None
        finally:
            gateway.shutdown()
            thread.join(timeout=3)


@contextmanager
def upstream():
    with socket.socket(type=socket.SOCK_DGRAM) as pbx:
        pbx.bind((sip.HOST, sip.PBX_PORT))
        pbx.settimeout(5)
        yield pbx


def register(pbx, ws, username, seq, *, reference=None, wake=None):
    if username == "m-bob.green":
        request = tenants.registration("m-bob", BOB_TOKEN, seq)
        password = BOB_PASSWORD
    else:
        password = store.lookup()
        if reference:
            request = sip.request("REGISTER", seq)
            if wake:
                request = request.replace("\r\n\r\n", f"\r\nX-Lab-Wake: {wake}\r\n\r\n")
        else:
            request = parking.mobile_register(seq, full=not wake, wake=wake)
    ws.send(request)
    raw, peer = sip.recv_register(pbx)
    first = raw.decode()
    assert username in first and not sip.fields(first, "Authorization")
    nonce = secrets.token_hex(16)
    challenge = f'WWW-Authenticate: Digest realm="pbx.invalid", nonce="{nonce}", algorithm=SHA-256, qop="auth"\r\n'
    pbx.sendto(sip.pbx_reply(first, 401, challenge), peer)
    raw, source = sip.recv_register(pbx)
    retry = raw.decode()
    assert source == peer
    for value in (password, sip.TOKEN, BOB_TOKEN, parking.PUSH_TOKEN, wake):
        assert not value or (value not in first and value not in retry)
    probe.verify_retry(first, retry, nonce, password, username)
    contact, = sip.fields(retry, "Contact")
    pbx.sendto(sip.pbx_reply(retry, 200, f"Expires: 60\r\nContact: {contact}\r\n"), peer)
    probe.reply(ws, seq, True, password)


def isolation(pbx, alice, bob, reference):
    for ws, user, token in ((alice, "m-bob", sip.TOKEN), (bob, "m-alice", BOB_TOKEN)):
        ws.send(tenants.registration(user, token, 10))
        probe.reply(ws, 10, False, None)
        sip.no_pbx(pbx)
    register(pbx, bob, "m-bob.green", 1)
    register(pbx, alice, "m-alice.blue", 1, reference=reference)
    if not reference:
        parking.wait_binding()
    for user in ("m-alice.green", "m-bob.blue"):
        cid = secrets.token_hex(10) + "@tenant.invalid"
        message = parking.pbx_invite(5060, cid, "z9hG4bK" + secrets.token_hex(8)).replace("m-alice.blue", user)
        pbx.sendto(message.encode(), PROXY)
        denied, _ = parking.recv_pbx(pbx, lambda msg: msg.startswith("SIP/2.0 ")
                                    and int(msg.split()[1]) >= 300 and sip.fields(msg, "Call-ID") == [cid])
        pbx.sendto(parking.pbx_non2xx_ack(message, denied).encode(), PROXY)
        tenants.quiet(alice)
        tenants.quiet(bob)
    assert not (reference.wakes if reference else parking.events())
    print("PASS identity swaps and mismatched tenant targets denied without waking a device")
    tenants.invite(pbx, 5060, "m-bob.green", bob, alice, topology=True)
    tenants.invite(pbx, 5060, "m-alice.blue", alice, bob, topology=True)


def park(pbx, reference, calls, *, cancel):
    cid = secrets.token_hex(8) + "@parking.invalid"
    calls.append(cid)
    msg = parking.pbx_invite(5060, cid, "z9hG4bK" + secrets.token_hex(8))
    for _ in range(2):
        pbx.sendto(msg.encode(), PROXY)
        parking.recv_pbx(pbx, parking.status_for(180, "INVITE", cid))
    if reference:
        deadline = time.monotonic() + 2
        while cid not in reference.tokens and time.monotonic() < deadline:
            time.sleep(.01)
        marker = reference.tokens[cid]
    else:
        parking.wait_event("invite", cid)
        marker = hashlib.sha256(cid.encode()).hexdigest()
    if cancel:
        pbx.sendto(parking.pbx_cancel(msg).encode(), PROXY)
        parking.recv_pbx(pbx, parking.status_for(200, "CANCEL", cid))
        final, _ = parking.recv_pbx(pbx, parking.status_for(487, "INVITE", cid))
        pbx.sendto(parking.pbx_non2xx_ack(msg, final).encode(), PROXY)
        if not reference:
            parking.wait_event("cancel", cid)
    return marker


@contextmanager
def exercise(target, calls, rate, limit, *, media_lab=False):
    if media_lab:
        from bridge import check_network
        check_network()
    elif not __debug__ or not Path("/.dockerenv").is_file() or set(os.listdir("/sys/class/net")) != {"lo"}:
        raise RuntimeError("requires Linux Docker --network none with assertions")
    assert target in ("rust", "go", "csharp", "kamailio")
    assert 1 <= limit <= 512 and 1 <= calls <= 5000 and 1 <= rate <= 500 and calls / rate <= 45
    store.change(True)
    store.check_scope()
    wakes = []
    with ExitStack() as stack:
        folder = stack.enter_context(tempfile.TemporaryDirectory(prefix="wake-"))
        journal = Sink(str(Path(folder) / "events.sqlite"))
        alice, pid, token, reference = stack.enter_context(router(target, limit, journal, media_lab=media_lab))
        bob = stack.enter_context(closing(sip.Ws(5080)))
        with upstream() as pbx:
            isolation(pbx, alice, bob, reference)
        probe.management_exchange(alice, token)
        tenants.quiet(bob)
        alice.close()
        time.sleep(.5)
        events.command(5081, 412, token=token, event=None)
        with upstream() as pbx, closing(sip.Ws(5080)) as late:
            marker = park(pbx, reference, wakes, cancel=True)
            register(pbx, late, "m-alice.blue", 3, reference=reference, wake=marker)
            tenants.quiet(late)
            tenants.quiet(bob)
            print("PASS CANCEL wins over authenticated late registration")
        time.sleep(.5)
        events.command(5081, 412, token=token, event=None)
        with closing(sip.Ws(5080)) as replacement:
            with upstream() as pbx:
                marker = park(pbx, reference, wakes, cancel=False)
                tenants.quiet(bob)
                register(pbx, replacement, "m-alice.blue", 5, reference=reference, wake=marker)
                replacement.sock.settimeout(8)  # Includes the reference's five-second recheck.
                ready, _, _ = select.select([replacement.sock, pbx], [], [], 8)
                if pbx in ready:
                    status = pbx.recv(65535).split(b" ", 2)[:2]
                    raise AssertionError(f"unexpected upstream reply before resume {status}")
                assert replacement.sock in ready, "no parked branch after confirmed registration"
                tenants.finish(pbx, 5060, "m-alice.blue", replacement, bob, wakes[-1],
                               topology=True, resumed_ws=reference is None)
            probe.management_exchange(replacement, token)
            probe.feature_exchange(replacement, target)
            probe.outbound(replacement)
            tenants.quiet(bob)
            result = load.measure(replacement, pid, target, calls, rate, topology=True)
            tenants.quiet(bob)
            if reference:
                assert reference.wakes == [("alice-blue-browser", cid) for cid in wakes]
            else:
                assert [e["call_id"] for e in parking.events("invite")] == wakes
                assert journal.count("cancel", wakes[0]) == 1
            assert all(journal.count("invite", cid) == 1 for cid in wakes)
            print("PASS two offline calls, one wake each, no other tenant delivery")
            result.update(combined=True, integrated=True, wakes=len(wakes),
                          transactions_per_flow=None if reference else limit)
            yield replacement, bob, result


if __name__ == "__main__":
    with exercise(sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[5])) as (_, _, report):
        print(json.dumps(report), flush=True)
