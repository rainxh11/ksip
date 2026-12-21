"""Register Bob and observe all packets for a guest-failure scenario."""
import socket
import sys
import time
from pathlib import Path
import register as r
from call_common import install_correlated_exchange
install_correlated_exchange(r)
OUT = Path('/artifacts')

def main():
    r.readiness()
    result, _, _ = r.authenticated(contact=f'<{r.CONTACT}>', expiry=30)
    r.expect(result[0], 200, 'Bob registration')
    (OUT / 'bob-failure-ready').write_text('ready\n', encoding='ascii')
    r.SOCK.settimeout(0.25)
    deadline = time.monotonic() + 20
    unexpected = 0
    while time.monotonic() < deadline and not (OUT / 'alice-failure-done').exists():
        try:
            packet, _ = r.SOCK.recvfrom(65535)
            if packet.startswith(b'INVITE '):
                unexpected += 1
        except (TimeoutError, socket.timeout):
            pass
    (OUT / 'bob-failure-invites').write_text(f'{unexpected}\n', encoding='ascii')
    if unexpected:
        raise AssertionError('guest failure forwarded INVITE')
    print('PASS Bob received no guest-failure INVITE', flush=True)
    return 0

if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (AssertionError, OSError) as exc:
        print(f'FAIL Bob: {type(exc).__name__}', file=sys.stderr, flush=True)
        raise SystemExit(1)
