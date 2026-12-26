"""Real access-process WS/WSS close counters; Linux Docker --network none only.

Run: python3 -Bu scripts/ws_close_wire.py KSIP_BINARY ACCESS_WASM
Uses only synthetic loopback traffic and the public lab/ws-native TLS identity.
No SIP registration, external service, browser, media or load claim is made.
"""

import base64
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time


HOST = "127.0.0.1"
TIMEOUT = 8
COUNTERS = (
    "peer_normal", "peer_protocol", "peer_other", "abrupt", "read_io",
    "write_io", "protocol", "capacity", "invalid_sip", "event_queue",
    "output_closed", "rate_limit", "shutdown", "other",
)
ROOT = Path(__file__).resolve().parent.parent


def require(value, message):
    if not value:
        raise AssertionError(message)


def free_port(kind=socket.SOCK_STREAM):
    with socket.socket(socket.AF_INET, kind) as sock:
        sock.bind((HOST, 0))
        return sock.getsockname()[1]


def exact(sock, size):
    result = bytearray()
    while len(result) < size:
        part = sock.recv(size - len(result))
        require(part, "connection closed before complete WebSocket handshake/frame")
        result.extend(part)
    return bytes(result)


class Output:
    """Bounded output capture with log-driven process readiness, never printed raw."""

    def __init__(self, stream):
        self.lines = []
        self.error = None
        self.done = False
        self.condition = threading.Condition()
        self.thread = threading.Thread(target=self.read, args=(stream,), daemon=True)
        self.thread.start()

    def read(self, stream):
        total = 0
        try:
            while True:
                line = stream.readline(8193)
                if not line:
                    break
                total += len(line)
                with self.condition:
                    if len(line) > 8192 or total > 262144:
                        self.error = "server output exceeded fixture bound"
                    elif self.error is None:
                        self.lines.append(line)
                    self.condition.notify_all()
        except (OSError, UnicodeError):
            with self.condition:
                self.error = "server output could not be decoded"
        finally:
            with self.condition:
                self.done = True
                self.condition.notify_all()

    def ready(self, process):
        deadline = time.monotonic() + 30
        with self.condition:
            while not any("Upstream registrar started" in line for line in self.lines):
                require(self.error is None, self.error)
                require(not self.done and process.poll() is None,
                        "access server exited before listener readiness")
                remaining = deadline - time.monotonic()
                require(remaining > 0, "access server readiness deadline expired")
                self.condition.wait(remaining)

    def finish(self):
        self.thread.join(TIMEOUT)
        require(not self.thread.is_alive(), "server output reader did not exit")
        require(self.error is None, self.error)
        return "".join(self.lines)


class Ws:
    def __init__(self, port, context=None):
        self.sock = socket.create_connection((HOST, port), timeout=TIMEOUT)
        try:
            if context is not None:
                self.sock = context.wrap_socket(self.sock, server_hostname="localhost")
                require(self.sock.getpeercert(), "WSS peer certificate was not verified")
            self.sock.settimeout(TIMEOUT)
            key = base64.b64encode(secrets.token_bytes(16)).decode("ascii")
            self.sock.sendall((
                f"GET /ws HTTP/1.1\r\nHost: localhost:{port}\r\n"
                "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n"
                "Sec-WebSocket-Protocol: sip\r\n\r\n"
            ).encode("ascii"))
            header = bytearray()
            while not header.endswith(b"\r\n\r\n"):
                header.extend(exact(self.sock, 1))
                require(len(header) <= 8192, "WebSocket handshake exceeded fixture bound")
            lines = bytes(header).split(b"\r\n")
            require(lines[0].startswith(b"HTTP/1.1 101 "), "WebSocket upgrade was denied")
            headers = {}
            for line in lines[1:-2]:
                name, value = line.split(b":", 1)
                headers.setdefault(name.lower(), []).append(value.strip())
            accept = base64.b64encode(hashlib.sha1(
                (key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode("ascii")
            ).digest())
            require(headers.get(b"sec-websocket-accept") == [accept],
                    "WebSocket accept key mismatch")
            require(headers.get(b"sec-websocket-protocol") == [b"sip"],
                    "WebSocket SIP subprotocol was not negotiated")
            require(headers.get(b"upgrade", [b""])[0].lower() == b"websocket",
                    "WebSocket upgrade header missing")
            connection = b",".join(headers.get(b"connection", [])).lower().split(b",")
            require(b"upgrade" in [token.strip() for token in connection],
                    "WebSocket connection upgrade token missing")
        except BaseException:
            self.sock.close()
            raise

    def send(self, opcode, data, masked=True):
        require(len(data) <= 65536, "fixture frame exceeded its own bound")
        length = len(data)
        if length < 126:
            size = bytes((length,))
        elif length <= 65535:
            size = b"\x7e" + struct.pack("!H", length)
        else:
            size = b"\x7f" + struct.pack("!Q", length)
        if masked:
            size = bytes((size[0] | 0x80,)) + size[1:]
            mask = secrets.token_bytes(4)
            payload = mask + bytes(value ^ mask[index % 4]
                                   for index, value in enumerate(data))
        else:
            payload = data
        self.sock.sendall(bytes((0x80 | opcode,)) + size + payload)

    def barrier(self):
        # A native SIP keepalive reply proves the upgraded worker is servicing
        # this exact flow before it is left open across process shutdown.
        self.send(1, b"\r\n\r\n")
        require(exact(self.sock, 2) == b"\x81\x02", "native keepalive reply frame invalid")
        require(exact(self.sock, 2) == b"\r\n", "native keepalive reply payload invalid")

    def closed(self, close_payload=None, close_code=None):
        # Block on observable transport EOF, not a guessed worker delay. A
        # server may flush its RFC close response before dropping the socket.
        received = bytearray()
        deadline = time.monotonic() + TIMEOUT
        while True:
            remaining = deadline - time.monotonic()
            require(remaining > 0, "server did not close rejected/closing flow")
            self.sock.settimeout(remaining)
            try:
                chunk = self.sock.recv(1024)
            except ConnectionResetError:
                break
            if not chunk:
                break
            received.extend(chunk)
            require(len(received) <= 256, "unexpected data after close stimulus")
        if received:
            require(len(received) >= 2 and received[0] == 0x88,
                    "unexpected non-close WebSocket output")
            require(received[1] <= 125 and len(received) == 2 + received[1],
                    "invalid server close frame")
        if close_payload is not None:
            require(received and received[2:] == close_payload,
                    "server did not flush the exact peer close response before EOF")
        if close_code is not None:
            require(len(received) >= 4 and struct.unpack("!H", received[2:4])[0] == close_code,
                    "server did not flush the normalized protocol close before EOF")

    def close(self):
        self.sock.close()


def validate_output(output, label, expected, forbidden):
    require("\x1b" not in output, "NO_COLOR process output contained ANSI escapes")
    require(all(marker not in output for marker in forbidden),
            "server logs exposed synthetic hostile input or a generated secret")
    require(all(ord(char) >= 32 or char == "\n" for char in output),
            "server logs contained control characters")
    records = []
    for line in output.splitlines():
        if "Flow close counters" not in line:
            continue
        columns = [column.strip() for column in line.split(" | ")]
        require(len(columns) == 5, "flow close counters were not a separate structured line")
        timestamp, severity, service, message, fields = columns
        require(re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z", timestamp),
                "flow close counter timestamp is not UTC microseconds")
        require(severity == "INFO" and service == "[SIPWS]",
                "flow close counter severity/service mismatch")
        require(message in (f"{label} Flow close counters", f"{label} Flow close counters final"),
                "flow close counters have an unexpected listener label/message")
        values = {}
        for item in fields.split():
            pair = item.split("=")
            require(len(pair) == 2 and pair[0] in COUNTERS and pair[0] not in values,
                    "flow close counter keys are unknown or duplicated")
            require(re.fullmatch(r"[0-9]+", pair[1]),
                    "flow close counter value is not an unsigned integer")
            values[pair[0]] = int(pair[1])
        require(set(values) == set(COUNTERS), "flow close counter keys are missing")
        records.append((message, values))
    require(records, "no aggregate flow close counters were logged")
    # The active shutdown flow makes the final snapshot differ from every
    # pre-shutdown snapshot, including a report immediately before SIGTERM.
    require(records[-1][0] == f"{label} Flow close counters final",
            "flow close counters were not finalized after listener workers exited")
    final_records = [record for record in records if record[0].endswith(" final")]
    require(len(final_records) == 1, "expected one final flow close counter snapshot")
    require(records[-1][1] == expected,
            f"{label} final close counts differ: expected {expected}, got {records[-1][1]}")
    require("Upstream registrar stopped" in output, "access server did not shut down cleanly")


def run(executable, component, secure):
    label = "WSS" if secure else "WS"
    with tempfile.TemporaryDirectory(prefix="ksip-ws-close-") as tmp:
        root = Path(tmp)
        root.chmod(0o700)
        (root / "policy.wasm").write_bytes(component.read_bytes())
        password, basic = secrets.token_hex(24), secrets.token_hex(24)
        marker = "KSIP_HOSTILE_" + secrets.token_hex(8)
        reason = (marker + "\r\nforged_log=1\x1b[31m").encode("ascii")
        invalid_sip = (marker + " SIP INVALID\r\nAuthorization: private\r\n\r\n").encode("ascii")
        credentials = root / "credentials.json"
        credentials.write_text(json.dumps({
            "version": 1, "created_at_unix": int(time.time()),
            "accounts": [{"username": "m-alice.blue", "password": password}],
        }), encoding="utf-8")
        credentials.chmod(0o600)
        port = free_port()
        udp = free_port(socket.SOCK_DGRAM)
        tls = ""
        if secure:
            (root / "server.pem").write_bytes((ROOT / "lab/ws-native/test-cert.pem").read_bytes())
            (root / "server.key").write_bytes((ROOT / "lab/ws-native/test-key.pem").read_bytes())
            (root / "server.key").chmod(0o600)
            tls = "certificate = 'server.pem'\nprivate_key = 'server.key'\n"
        config = root / "server.toml"
        config.write_text(f"""[server]
listen = '{HOST}:{udp}'
workers = 1
queue_capacity = 16
[routing]
component = 'policy.wasm'
[application]
domain = 'local.sip'
[websocket]
{'wss' if secure else 'ws'}_listen = '{HOST}:{port}'
{tls}allowed_origins = []
[access]
dial_users = ['100']
{'wss' if secure else 'ws'}_advertised = '{HOST}:{port}'
advertised = '{HOST}:{udp}'
upstream = '{HOST}:5090'
allowed_sip_domain = 'local.sip'
upstream_realm = 'pbx.invalid'
credential_snapshot = 'credentials.json'
credential_max_age_seconds = 300
pending_capacity = 16
registration_timeout_ms = 1000
[[access.accounts]]
sip_user = 'm-alice'
identity_name = 'alice'
tenant_code = 'blue'
upstream_username = 'm-alice.blue'
[access.introspection]
endpoint = '{HOST}:{free_port()}'
path = '/introspect'
tenant_header = 'X-Tenant-Id'
basic_secret_ref = 'env:KSIP_CLOSE_BASIC'
issuer = 'https://issuer.invalid'
audience = 'ksip'
timeout_ms = 1000
trusted_isolated_network = true
""", encoding="utf-8")
        context = ssl.create_default_context(cafile=str(root / "server.pem")) if secure else None
        env = os.environ.copy()
        env.update({"KSIP_CLOSE_BASIC": basic, "NO_COLOR": "1", "KSIP_LOG_COLOR": "always"})
        process = subprocess.Popen(
            [str(executable), "--config", str(config)], env=env,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
            encoding="utf-8", errors="strict", bufsize=1,
        )
        output = Output(process.stdout)
        clients = []
        stopped = False
        expected = dict.fromkeys(COUNTERS, 0)
        try:
            output.ready(process)
            scenarios = [
                ("peer_normal", 8, b""),
                ("peer_normal", 8, struct.pack("!H", 1000) + reason),
                ("peer_protocol", 8, struct.pack("!H", 1002) + reason),
                ("peer_other", 8, struct.pack("!H", 4001) + reason),
                # Reserved 1005 must never be echoed on the wire. The native
                # tungstenite peer-close normalization changes it to 1002.
                ("peer_protocol", 8, struct.pack("!H", 1005) + reason),
                ("protocol", 1, invalid_sip),
                ("invalid_sip", 1, invalid_sip),
                ("capacity", 1, b"x" * 65536),
            ]
            for counter, opcode, data in scenarios:
                client = Ws(port, context)
                clients.append(client)
                client.send(opcode, data, masked=counter != "protocol")
                if opcode == 8 and data.startswith(struct.pack("!H", 1005)):
                    client.closed(close_code=1002)
                elif opcode == 8:
                    client.closed(close_payload=data)
                else:
                    client.closed()
                client.close()
                clients.remove(client)
                expected[counter] += 1
                require(process.poll() is None, "access server exited during close scenarios")
            if not secure:
                client = Ws(port)
                clients.append(client)
                # Read-side EOF without a WS close handshake; no TCP reset is
                # forced, so this cannot masquerade as an injected I/O error.
                client.sock.shutdown(socket.SHUT_WR)
                client.closed()
                client.close()
                clients.remove(client)
                expected["abrupt"] = 1
            client = Ws(port, context)
            clients.append(client)
            client.barrier()
            process.terminate()
            process.wait(timeout=TIMEOUT)
            stopped = True
            require(process.returncode == 0, "access server graceful shutdown failed")
            client.closed()
            expected["shutdown"] = 1
            text = output.finish()
            validate_output(text, label, expected, (marker, password, basic, "forged_log", "SIP INVALID"))
            print(f"PASS {label} verified handshake, {sum(expected.values())} exact close classifications, "
                  "final counters and hostile-input redaction", flush=True)
        finally:
            if not stopped and process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=TIMEOUT)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=TIMEOUT)
            for client in clients:
                client.close()
            output.thread.join(TIMEOUT)
            process.stdout.close()


def main():
    require(Path("/.dockerenv").is_file() and set(os.listdir("/sys/class/net")) == {"lo"},
            "run this fixture inside Linux Docker with --network none")
    if len(sys.argv) != 3:
        raise SystemExit("usage: ws_close_wire.py KSIP_BINARY ACCESS_WASM")
    executable, component = (Path(value).resolve(strict=True) for value in sys.argv[1:])
    for secure in (False, True):
        run(executable, component, secure)
    print("PASS 19 real-process WS/WSS close outcomes; no external services or arbitrary sleeps", flush=True)


if __name__ == "__main__":
    main()
