"""Isolated loopback-only signaling smoke; run inside the reference image."""
import pathlib
import socket
import subprocess
import tempfile
import time

config = pathlib.Path('/input/kamailio.cfg').read_text()
for old, new in [('172.29.92.10', '127.0.0.10'), ('172.29.92.11', '127.0.0.11'),
                 ('172.29.92.12', '127.0.0.12'), ('172.29.92.20', '127.0.0.20')]:
    config = config.replace(old, new)


def message(method, uri, branch):
    return (f'{method} {uri} SIP/2.0\r\n'
            f'Via: SIP/2.0/UDP 127.0.0.20:5061;branch=z9hG4bK-{branch};rport\r\n'
            f'From: <sip:caller@sip.lab.invalid>;tag=test\r\n'
            f'To: <sip:100@sip.lab.invalid>\r\nCall-ID: {branch}@lab.invalid\r\n'
            f'CSeq: 1 {method}\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n').encode()


with tempfile.TemporaryDirectory() as tmp:
    path = pathlib.Path(tmp) / 'kamailio.cfg'
    path.write_text(config)
    proc = subprocess.Popen(['kamailio', '-DD', '-E', '-f', str(path)],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.bind(('127.0.0.20', 5061))
            sock.settimeout(.25)
            for attempt in range(20):
                sock.sendto(message('OPTIONS', 'sip:health@localhost', 'health'), ('127.0.0.10', 5060))
                try:
                    response = sock.recv(65535)
                    break
                except TimeoutError:
                    if proc.poll() is not None:
                        raise AssertionError('Kamailio exited during startup')
            else:
                raise AssertionError('health timed out')
            assert response.startswith(b'SIP/2.0 200 '), response
            sock.sendto(message('INVITE', 'sip:101@sip.lab.invalid', 'denied'), ('127.0.0.10', 5060))
            assert sock.recv(65535).startswith(b'SIP/2.0 403 ')
            sock.sendto(message('ACK', 'sip:101@sip.lab.invalid', 'ack'), ('127.0.0.10', 5060))
            try:
                raise AssertionError(f'ACK received a response: {sock.recv(65535)!r}')
            except TimeoutError:
                pass
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as outsider:
            outsider.bind(('127.0.0.21', 5061))
            outsider.settimeout(.25)
            outsider.sendto(message('OPTIONS', 'sip:health@localhost', 'outsider'), ('127.0.0.10', 5060))
            try:
                raise AssertionError(f'untrusted source received a response: {outsider.recv(65535)!r}')
            except TimeoutError:
                pass
        print('PASS health, denied target, silent ACK, untrusted source')
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
