"""Register Bob, then run SIPp UAS and detect any later unexpected INVITE."""
import socket
import subprocess
import sys
import time
from pathlib import Path
import register as r
from call_common import install_correlated_exchange

install_correlated_exchange(r)

OUT = Path('/artifacts')
READY = OUT / 'bob-call-ready'
DONE = OUT / 'bob-call-done'
OBSERVED = OUT / 'bob-unexpected-invites'

def main():
    r.readiness()
    result, _, _ = r.authenticated(contact=f'<{r.CONTACT}>', expiry=20)
    r.expect(result[0], 200, 'Bob registration')
    r.SOCK.close()
    process = subprocess.Popen([
        'sipp', '-sf', '/suite/call-uas.xml', '-i', r.IP, '-p', '5061',
        '-m', '1', '-timeout', '30s', '-timeout_error', '-nostdin',
    ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(0.3)
    if process.poll() is not None:
        raise AssertionError('SIPp UAS did not start')
    READY.write_text('ready\n', encoding='ascii')
    try:
        rc = process.wait(timeout=35)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()
        raise AssertionError('SIPp UAS timed out') from None
    if rc != 0:
        raise AssertionError('SIPp UAS rejected call or teardown')
    monitor = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    monitor.bind((r.IP, 5061))
    monitor.settimeout(0.25)
    DONE.write_text('done\n', encoding='ascii')
    deadline = time.monotonic() + 30
    unexpected = 0
    while time.monotonic() < deadline and not (OUT / 'alice-call-done').exists():
        try:
            packet, _ = monitor.recvfrom(65535)
            if packet.startswith(b'INVITE '):
                unexpected += 1
        except TimeoutError:
            pass
    OBSERVED.write_text(f'{unexpected}\n', encoding='ascii')
    if unexpected:
        raise AssertionError('unexpected downstream INVITE after call')
    print('PASS Bob SIPp INVITE/ACK/BYE; no later INVITE', flush=True)
    return 0

if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (AssertionError, OSError) as exc:
        print(f'FAIL Bob: {type(exc).__name__}', file=sys.stderr, flush=True)
        raise SystemExit(1)
