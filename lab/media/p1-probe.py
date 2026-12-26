"""Isolated SIP/PCMU acceptance through real KSIP, Asterisk and RTPengine."""
import json
import re
import secrets
import socket
import struct
import time

KSIP = ("172.30.96.10", 5060)
CLIENT = ("172.30.96.20", 5061)
RELAY = ("172.30.96.12", 2223)
PBX = "172.30.96.11"
CASES = []
CAPTURED = []


def passed(name):
    CASES.append(name)
    print("PASS", name, flush=True)


def header(packet, name):
    values = re.findall(rf"(?im)^{re.escape(name)}\s*:\s*([^\r\n]+)", packet)
    assert values, f"missing {name}"
    return values[0].strip()


def capture_ready(control):
    deadline = time.monotonic() + 10
    control.settimeout(.5)
    while time.monotonic() < deadline:
        try:
            data, peer = control.recvfrom(4096)
            if peer[0] != PBX:
                continue
            item = json.loads(data)
            if item.get("ready") is True:
                return
        except socket.timeout:
            pass
    raise AssertionError("SIP metadata tap did not become ready")


def capture_until(control, call_id, expected, offer=False):
    deadline = time.monotonic() + 5
    while True:
        events = [event for event in CAPTURED if event.get("call_id") == call_id]
        def matches(event, pattern):
            source, start, cseq = pattern
            return event.get("src") == source and event.get("start", "").startswith(start) and event.get("cseq", "").endswith(" " + cseq)
        index = 0
        for event in events:
            if index < len(expected) and matches(event, expected[index]):
                index += 1
        if index == len(expected) and (not offer or any(
            event.get("src") == KSIP[0] and event.get("start", "").startswith("INVITE ") and event.get("relay_offer") is True for event in events
        )):
            return
        assert time.monotonic() < deadline, "downstream SIP wire assertion failed"
        try:
            data, peer = control.recvfrom(4096)
            if peer[0] != PBX:
                continue
            item = json.loads(data)
            if "call_id" in item:
                CAPTURED.append(item)
                assert len(CAPTURED) <= 256
        except socket.timeout:
            pass


def ng(command, **fields):
    cookie = "p1-" + secrets.token_hex(16)
    payload = (cookie + " " + json.dumps({"command": command, **fields}, separators=(",", ":"))).encode()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(2)
        sock.connect(RELAY)
        sock.sendall(payload)
        prefix, body = sock.recv(65535).split(b" ", 1)
    assert prefix.decode() == cookie, "control correlation failed"
    return json.loads(body)


def removed(call_id):
    result = ng("query", **{"call-id": call_id})
    return result.get("result") == "error" and "unknown call-id" in result.get("error-reason", "").lower()


def new_call(user):
    call_id = f"p1-{user}-{secrets.token_hex(12)}@lab.invalid"
    branch = "z9hG4bK-p1-" + secrets.token_hex(12)
    tag = "caller-" + secrets.token_hex(6)
    sdp = ("v=0\r\no=client 1 1 IN IP4 172.30.96.20\r\ns=KSIP P1\r\n"
           "c=IN IP4 172.30.96.20\r\nt=0 0\r\nm=audio 12000 RTP/AVP 0\r\n"
           "a=rtpmap:0 PCMU/8000\r\na=sendrecv\r\n")
    uri = f"sip:{user}@sip.lab.invalid"
    via = f"SIP/2.0/UDP {CLIENT[0]}:{CLIENT[1]};branch={branch};rport"
    common = (f"Via: {via}\r\nFrom: <sip:caller@sip.lab.invalid>;tag={tag}\r\n"
              f"To: <{uri}>\r\nCall-ID: {call_id}\r\nCSeq: 1 INVITE\r\n"
              f"Contact: <sip:caller@{CLIENT[0]}:{CLIENT[1]}>\r\nMax-Forwards: 70\r\n"
              "Content-Type: application/sdp\r\n")
    invite = f"INVITE {uri} SIP/2.0\r\n{common}Content-Length: {len(sdp)}\r\n\r\n{sdp}".encode()
    return {"id": call_id, "branch": branch, "tag": tag, "via": via, "uri": uri, "invite": invite}


def response(sock, call, wanted, timeout=12):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        sock.settimeout(max(0.05, deadline - time.monotonic()))
        data, peer = sock.recvfrom(65535)
        assert peer == KSIP, "SIP response from unexpected peer"
        packet = data.decode("ascii")
        if header(packet, "Call-ID") != call["id"]:
            continue
        code = int(packet.split(" ", 2)[1])
        method = header(packet, "CSeq").split()[-1]
        if (code, method) in wanted:
            return packet
        assert code < 300, f"unexpected SIP final {code} for {method}"
    raise AssertionError("SIP response deadline")


def ack_failure(sock, call, final):
    wire = (f"ACK {call['uri']} SIP/2.0\r\nVia: {call['via']}\r\n"
            f"From: {header(final, 'From')}\r\nTo: {header(final, 'To')}\r\n"
            f"Call-ID: {call['id']}\r\nCSeq: 1 ACK\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n")
    sock.sendto(wire.encode(), KSIP)


def dialog_request(method, call, final, seq):
    match = re.search(r"<(sip:[^>]+)>", header(final, "Contact"))
    assert match, "missing contact"
    routes = re.findall(r"(?im)^Record-Route:\s*([^\r\n]+)", final)
    assert routes, "missing record route"
    route_lines = "".join(f"Route: {value.strip()}\r\n" for value in reversed(routes))
    return (f"{method} {match.group(1)} SIP/2.0\r\nVia: SIP/2.0/UDP {CLIENT[0]}:{CLIENT[1]};branch=z9hG4bK-{method}-{secrets.token_hex(8)};rport\r\n"
            f"From: {header(final, 'From')}\r\nTo: {header(final, 'To')}\r\nCall-ID: {call['id']}\r\n"
            f"CSeq: {seq} {method}\r\n{route_lines}Max-Forwards: 70\r\nContent-Length: 0\r\n\r\n").encode()


def readiness(sock):
    deadline = time.monotonic() + 30
    while True:
        try:
            if ng("ping").get("result") == "pong":
                break
        except (OSError, ValueError):
            pass
        assert time.monotonic() < deadline, "relay readiness deadline"
        time.sleep(.1)
    call = new_call("health")
    options = (f"OPTIONS sip:health@localhost SIP/2.0\r\nVia: {call['via']}\r\n"
               f"From: <sip:a@sip.lab.invalid>;tag={call['tag']}\r\nTo: <sip:b@sip.lab.invalid>\r\n"
               f"Call-ID: {call['id']}\r\nCSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n").encode()
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        sock.sendto(options, KSIP)
        try:
            result = response(sock, call, {(200, "OPTIONS")}, timeout=.5)
            assert result.startswith("SIP/2.0 200 ")
            return
        except (TimeoutError, socket.timeout):
            pass
    raise AssertionError("KSIP readiness deadline")


def check_rtp_stats(query):
    counts = {}
    for tag in query.get("tags", {}).values():
        for media in tag.get("medias", []):
            for stream in media.get("streams", []):
                ip = stream.get("endpoint", {}).get("address")
                packets = stream.get("stats", {}).get("packets", 0)
                if ip in (CLIENT[0], PBX):
                    counts[ip] = max(counts.get(ip, 0), packets)
    assert counts.get(CLIENT[0], 0) > 0 and counts.get(PBX, 0) > 0, "relay did not receive RTP from both endpoints"
    return counts


def answered(sock, rtp, control):
    call = new_call("100")
    sock.sendto(call["invite"], KSIP)
    final = response(sock, call, {(200, "INVITE")})
    body = final.split("\r\n\r\n", 1)[1]
    assert int(header(final, "Content-Length")) == len(body.encode())
    ip = re.search(r"(?m)^c=IN IP4 ([^\r\n ]+)", body)
    port = re.search(r"(?m)^m=audio (\d+) RTP/AVP 0", body)
    assert ip and port and ip.group(1) == RELAY[0] and 30000 <= int(port.group(1)) <= 30100
    destination = (ip.group(1), int(port.group(1)))
    sock.sendto(dialog_request("ACK", call, final, 1), KSIP)
    sample = bytes(i % 256 for i in range(160))
    echo = 0
    for i in range(60):
        packet = struct.pack("!BBHII", 0x80, 0, i, i * 160, 0x12345678) + sample
        rtp.sendto(packet, destination)
        try:
            data, peer = rtp.recvfrom(2048)
            if peer[0] == RELAY[0] and 30000 <= peer[1] <= 30100 and len(data) >= 172 and data[0] >> 6 == 2 and data[1] & 0x7f == 0 and data[12:172] == sample:
                echo += 1
                if echo >= 3:
                    break
        except socket.timeout:
            pass
        time.sleep(.02)
    assert echo >= 3, "no PCMU echo through relay"
    counts = check_rtp_stats(ng("query", **{"call-id": call["id"]}))
    print(f"RTP echo packets={echo} relay ingress client={counts[CLIENT[0]]} asterisk={counts[PBX]}", flush=True)
    passed("INVITE/SDP, 2xx ACK and bidirectional RTP through KSIP and relay")
    sock.sendto(dialog_request("BYE", call, final, 2), KSIP)
    response(sock, call, {(200, "BYE")})
    capture_until(control, call["id"], [(KSIP[0], "INVITE ", "INVITE"), (KSIP[0], "ACK ", "ACK"),
                                         (KSIP[0], "BYE ", "BYE"), (PBX, "SIP/2.0 200 ", "BYE")], offer=True)
    passed("downstream INVITE/ACK/BYE and relay offer observed at Asterisk")
    deadline = time.monotonic() + 5
    while not removed(call["id"]):
        assert time.monotonic() < deadline, "answered call relay session retained"
        time.sleep(.1)
    passed("BYE/200 and relay session cleanup")


def negative_calls(sock, control):
    failed = new_call("101")
    sock.sendto(failed["invite"], KSIP)
    busy = response(sock, failed, {(486, "INVITE")})
    final_at = {failed["id"]: time.monotonic()}
    ack_failure(sock, failed, busy)
    assert ng("query", **{"call-id": failed["id"]}).get("result") == "ok", "failed session disappeared before transaction retention"
    cancelled = new_call("102")
    sock.sendto(cancelled["invite"], KSIP)
    ringing = response(sock, cancelled, {(180, "INVITE")})
    cancel = (f"CANCEL {cancelled['uri']} SIP/2.0\r\nVia: {cancelled['via']}\r\n"
              f"From: {header(ringing, 'From')}\r\nTo: <{cancelled['uri']}>\r\nCall-ID: {cancelled['id']}\r\n"
              "CSeq: 1 CANCEL\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n").encode()
    sock.sendto(cancel, KSIP)
    pending = {(200, "CANCEL"), (487, "INVITE")}
    while pending:
        result = response(sock, cancelled, pending)
        entry = (int(result.split(" ", 2)[1]), header(result, "CSeq").split()[-1])
        pending.remove(entry)
        if entry == (487, "INVITE"):
            final_at[cancelled["id"]] = time.monotonic()
            ack_failure(sock, cancelled, result)
    assert ng("query", **{"call-id": cancelled["id"]}).get("result") == "ok", "cancelled session disappeared before transaction retention"
    capture_until(control, failed["id"], [(KSIP[0], "INVITE ", "INVITE"), (PBX, "SIP/2.0 486 ", "INVITE"), (KSIP[0], "ACK ", "ACK")], offer=True)
    capture_until(control, cancelled["id"], [(KSIP[0], "INVITE ", "INVITE"), (KSIP[0], "CANCEL ", "CANCEL"),
                                             (PBX, "SIP/2.0 487 ", "INVITE"), (KSIP[0], "ACK ", "ACK")], offer=True)
    capture_until(control, cancelled["id"], [(KSIP[0], "CANCEL ", "CANCEL"), (PBX, "SIP/2.0 200 ", "CANCEL")])
    passed("single-branch 486 and CANCEL/200/487 signaling observed at Asterisk")
    pending_ids = {failed["id"], cancelled["id"]}
    deadline = time.monotonic() + 38
    while pending_ids:
        for call_id in tuple(pending_ids):
            if removed(call_id):
                elapsed = time.monotonic() - final_at[call_id]
                assert 30 <= elapsed <= 38, f"unexpected negative-call retention {elapsed:.2f}s"
                print(f"negative call cleanup after {elapsed:.2f}s", flush=True)
                pending_ids.remove(call_id)
        assert time.monotonic() < deadline, "negative-call relay cleanup deadline"
        if pending_ids:
            time.sleep(.7)
    passed("failed and cancelled relay sessions cleaned after transaction retention")


def main():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as rtp, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as control:
        sock.bind(CLIENT)
        rtp.bind((CLIENT[0], 12000))
        control.bind((CLIENT[0], 19001))
        rtp.settimeout(.2)
        capture_ready(control)
        readiness(sock)
        passed("KSIP, relay and downstream SIP tap ready")
        answered(sock, rtp, control)
        negative_calls(sock, control)
    print(f"PASS {len(CASES)} SIP/media scenarios", flush=True)


if __name__ == "__main__":
    main()