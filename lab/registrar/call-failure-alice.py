"""Verify admitted guest trap and unauthorized ingress both fail closed."""
import importlib.util
import sys
from pathlib import Path

spec = importlib.util.spec_from_file_location('call_alice', '/suite/call-alice.py')
a = importlib.util.module_from_spec(spec)
spec.loader.exec_module(a)
OUT = Path('/artifacts')

def health():
    packet, call_id = a.make_request('OPTIONS', 'sip:health@localhost')
    a.r.SOCK.sendto(packet, a.SERVER)
    result = a.final_response(a.r.SOCK, call_id, 'OPTIONS', timeout=3)
    if not result or result[0] != 200:
        raise AssertionError('native OPTIONS health failed')

def main():
    a.r.readiness()
    a.register(30)
    a.wait_marker('bob-failure-ready', 30)
    health()
    # 100 shows authorized ingress was admitted. 500 is native handling of the
    # real fixture trap, independently checked by failure_conformance.
    a.denied(expected=500, require_trying=True)
    # A spoofed, unregistered identity must be rejected before 100/guest dispatch.
    a.denied(identity='mallory', expected=403, forbid_trying=True)
    health()
    (OUT / 'alice-failure-done').write_text('done\n', encoding='ascii')
    print('PASS admitted guest trap, rejected spoof, health before/after', flush=True)
    return 0

if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (AssertionError, OSError, UnicodeError, ValueError) as exc:
        (OUT / 'alice-failure-done').write_text('failed\n', encoding='ascii')
        detail = str(exc) if isinstance(exc, AssertionError) else type(exc).__name__
        print(f'FAIL Alice: {detail}', file=sys.stderr, flush=True)
        raise SystemExit(1)
