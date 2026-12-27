"""Real serial proxy failover and independent HEP checks; Linux Docker only."""
import ipaddress
import os
from pathlib import Path
import re
import select
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time

K = ("127.0.0.10", 5060)
A = ("127.0.0.11", 5060)
B = ("127.0.0.12", 5060)
C = ("127.0.0.20", 5061)
SECRET = b"SYNTHETIC_PRIVATE_SENTINEL"
CID = "serial-observation@lab.invalid"


def field(msg, name):
    matches = re.findall(rf"(?im)^{re.escape(name)}\s*:\s*([^\r\n]+)", msg)
    assert matches, (name, msg.splitlines()[0])
    return matches[0].strip()


def branch(msg):
    return re.search(r"(?i)branch=([^;\s,]+)", field(msg, "Via")).group(1)


def request(method, uri, branch_id, to="<sip:110@sip.lab.invalid>", routes="", cseq=1, body=b""):
    headers = (f"{method} {uri} SIP/2.0\r\nVia: SIP/2.0/UDP {C[0]}:{C[1]};branch={branch_id};rport\r\n"
               f"From: <sip:caller@sip.lab.invalid>;tag=caller\r\nTo: {to}\r\nCall-ID: {CID}\r\n"
               f"CSeq: {cseq} {method}\r\nContact: <sip:caller@{C[0]}:{C[1]}>\r\n"
               f"{routes}Max-Forwards: 70\r\n")
    if body:
        headers += f"X-Private: {SECRET.decode()}\r\nContent-Type: application/sdp\r\n"
    return (headers + f"Content-Length: {len(body)}\r\n\r\n").encode() + body


def response(invite, code, target):
    text = invite.decode()
    lines = [f"SIP/2.0 {code} {'Service Unavailable' if code == 503 else 'OK'}"]
    for name in ("Via", "From", "To", "Call-ID", "CSeq"):
        for value in re.findall(rf"(?im)^{name}\s*:\s*([^\r\n]+)", text):
            lines.append(f"{name}: {value}" + (";tag=peer" if name == "To" and ";tag=" not in value else ""))
    if code == 200 and text.startswith("INVITE "):
        for value in re.findall(r"(?im)^Record-Route\s*:\s*([^\r\n]+)", text):
            lines.append(f"Record-Route: {value}")
        lines.append(f"Contact: <sip:110@{target[0]}:{target[1]}>")
    return ("\r\n".join(lines) + "\r\nContent-Length: 0\r\n\r\n").encode()


def receive(sock, prefix, timeout=5):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        sock.settimeout(end - time.monotonic())
        data, src = sock.recvfrom(65535)
        assert src == K, src
        if data.startswith(prefix):
            return data
    raise AssertionError(f"missing {prefix!r}")


def decode(data):
    assert data[:4] == b"HEP3" and int.from_bytes(data[4:6], "big") == len(data)
    fields, pos = {}, 6
    while pos < len(data):
        vendor, kind, size = struct.unpack_from("!HHH", data, pos)
        assert vendor == 0 and size > 6 and pos + size <= len(data) and kind not in fields
        fields[kind] = data[pos + 6:pos + size]
        pos += size
    assert pos == len(data) and fields[2] == b"\x11" and int.from_bytes(fields[12], "big") == 1001
    src, dst = [(str(ipaddress.ip_address(fields[i])), int.from_bytes(fields[i + 4], "big")) for i in (3, 4)]
    assert SECRET not in data and b"v=0\r\n" not in fields[15]
    assert fields[15].endswith(b"Content-Length: 0\r\n\r\n")
    return src, dst, fields[15].decode()


def main():
    binary, component = sys.argv[1:]
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        cfg = Path("lab/faults/fork-server.toml").read_text().replace("0.0.0.0:5060", f"{K[0]}:{K[1]}")
        for old, new in (("172.29.84.10", K[0]), ("172.29.84.11", A[0]), ("172.29.84.12", B[0]), ("172.29.84.20", C[0])):
            cfg = cfg.replace(old, new)
        shutil.copyfile(component, root / "router.wasm")
        (root / "server.toml").write_text(cfg)
        with socket.socket(type=socket.SOCK_DGRAM) as hep, socket.socket(type=socket.SOCK_DGRAM) as client, socket.socket(type=socket.SOCK_DGRAM) as a, socket.socket(type=socket.SOCK_DGRAM) as b:
            for sock, addr in ((hep, ("127.0.0.1", 0)), (client, C), (a, A), (b, B)):
                sock.bind(addr)
            (root / "observe.toml").write_text(f'[hep]\ndestination="127.0.0.1:{hep.getsockname()[1]}"\ntransport="udp"\ncapture_id=1001\n')
            env = dict(os.environ, KSIP_OBSERVABILITY=str(root / "observe.toml"), NO_COLOR="1")
            with (root / "server.log").open("wb") as log:
                process = subprocess.Popen([binary, "--config", str(root / "server.toml")], env=env, stdout=log, stderr=subprocess.STDOUT)
                try:
                    time.sleep(1)
                    assert process.poll() is None, (root / "server.log").read_text(errors="replace")
                    body = b"v=0\r\no=- 1 1 IN IP4 127.0.0.20\r\ns=synthetic\r\nt=0 0\r\na=ice-pwd:SYNTHETIC_PRIVATE_SENTINEL\r\n"
                    original = request("INVITE", "sip:110@sip.lab.invalid", "z9hG4bK-client", body=body)
                    client.sendto(original, K)
                    first = receive(a, b"INVITE ")
                    assert not select.select([b], [], [], .25)[0], "alternate contacted before 503"
                    assert SECRET in first and first.endswith(body), "redaction changed transmitted payload"
                    a.sendto(response(first, 503, A), K)
                    ack_a = receive(a, b"ACK ")
                    second = receive(b, b"INVITE ")
                    assert branch(first.decode()) == branch(ack_a.decode()) != branch(second.decode())
                    assert SECRET in second and second.endswith(body)
                    b.sendto(response(second, 200, B), K)
                    final = receive(client, b"SIP/2.0 200").decode()
                    to = field(final, "To")
                    routes = "".join(f"Route: {v}\r\n" for v in reversed(re.findall(r"(?im)^Record-Route:\s*([^\r\n]+)", final)))
                    uri = re.search(r"<(sip:[^>]+)>", field(final, "Contact")).group(1)
                    client.sendto(request("ACK", uri, "z9hG4bK-ack", to, routes), K)
                    ack_b = receive(b, b"ACK ")
                    client.sendto(request("BYE", uri, "z9hG4bK-bye", to, routes, 2), K)
                    bye = receive(b, b"BYE ")
                    b.sendto(response(bye, 200, B), K)
                    receive(client, b"SIP/2.0 200")
                    time.sleep(.5)
                    frames = []
                    while select.select([hep], [], [], .1)[0]:
                        frames.append(decode(hep.recv(65535)))
                    records = [(src, dst, msg) for src, dst, msg in frames if CID in msg]
                    def find(src, dst, prefix, start=0):
                        return next(i for i in range(start, len(records)) if records[i][0:2] == (src, dst) and records[i][2].startswith(prefix))
                    indices = []
                    for src, dst, prefix in ((C, K, "INVITE "), (K, A, "INVITE "), (A, K, "SIP/2.0 503"), (K, A, "ACK "), (K, B, "INVITE "), (B, K, "SIP/2.0 200"), (K, C, "SIP/2.0 200"), (C, K, "ACK "), (K, B, "ACK "), (C, K, "BYE "), (K, B, "BYE "), (B, K, "SIP/2.0 200"), (K, C, "SIP/2.0 200")):
                        indices.append(find(src, dst, prefix, indices[-1] + 1 if indices else 0))
                    ingress = records[indices[0]][2]
                    out_a, out_b = records[indices[1]][2], records[indices[4]][2]
                    assert ingress.startswith("INVITE sip:hidden@redacted.invalid "), ingress.splitlines()[0]
                    for wire, observed in ((first, out_a), (second, out_b), (ack_a, records[indices[3]][2]), (ack_b, records[indices[8]][2]), (bye, records[indices[10]][2])):
                        assert wire.decode().split(" ", 1)[0] == observed.split(" ", 1)[0]
                    assert branch(out_a) == branch(records[indices[3]][2]) != branch(out_b)
                    assert field(first.decode(), "Max-Forwards") == "69" and field(second.decode(), "Max-Forwards") == "69"
                    assert first.startswith(b"INVITE sip:110@asterisk-a.invalid "), first.splitlines()[0]
                    assert second.startswith(b"INVITE sip:110@asterisk-a.invalid "), second.splitlines()[0]
                    assert field(ingress, "Via") != field(out_a, "Via")
                    assert len([r for r in records if r[:2] == (C, K) and r[2].startswith("INVITE ")]) == 1
                    for target in (A, B):
                        invites = [r[2] for r in records if r[:2] == (K, target) and r[2].startswith("INVITE ")]
                        assert len(invites) == 1
                    print(f"PASS serial 503 -> 200, ACK/BYE and {len(records)} independently decoded HEP records")
                    print("PASS wire URI, Via and Max-Forwards transformation; synthetic header and SDP delivered but absent from HEP")
                finally:
                    process.terminate()
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        process.kill(); process.wait()


if __name__ == "__main__":
    main()
