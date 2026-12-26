"""Additional caller: CANCEL only after receiving the peer's forwarded 180."""
import json
import socket
import sys
import time
import traceback
import uuid
from pathlib import Path

from cancel_gate import branch, event, field
from provisional_gate import CALLER, PROXY

OUT = Path('/artifacts')
TARGET = (PROXY, 5060)


def control(action):
    with socket.create_connection(('172.29.84.11', 9000), timeout=3) as conn:
        conn.sendall((json.dumps({'action': action, 'name': 'cancel-observed'}) + '\n').encode())
        result = json.loads(conn.makefile('rb').readline(4096))
    if not result['ok']:
        raise ValueError(f'peer control failed: {result}')
    return result


def request(method, callid, via_branch, to='<sip:100@sip.lab.invalid>'):
    return (f'{method} sip:100@sip.lab.invalid SIP/2.0\r\n'
            f'Via: SIP/2.0/UDP {CALLER}:5061;branch={via_branch};rport\r\n'
            'From: <sip:caller@sip.lab.invalid>;tag=fault-caller\r\n'
            f'To: {to}\r\nCall-ID: {callid}\r\nCSeq: 1 {method}\r\n'
            f'Contact: <sip:caller@{CALLER}:5061>\r\n'
            'Max-Forwards: 70\r\nContent-Length: 0\r\n\r\n').encode('ascii')


def receive(sock, trace, callid, via_branch, deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0 or len(trace) >= 64:
        raise TimeoutError('response deadline or packet bound exceeded')
    sock.settimeout(remaining)
    data, peer = sock.recvfrom(65535)
    packet = data.decode('ascii')
    trace.append(packet)
    if peer != TARGET or field(packet, 'Call-ID') != callid \
            or branch(packet) != via_branch or field(packet, 'CSeq').split()[0] != '1':
        raise ValueError('unexpected response identity or source')
    return packet


def run(trace):
    callid = f'fault-cancel-observed-{uuid.uuid4().hex}@lab.invalid'
    via_branch = f'z9hG4bK-fault-{uuid.uuid4().hex}'
    control('start')
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.bind((CALLER, 5061))
            sock.sendto(request('INVITE', callid, via_branch), TARGET)
            deadline = time.monotonic() + 8
            while True:
                packet = receive(sock, trace, callid, via_branch, deadline)
                key = event(packet)
                if key == ('INVITE', 180):
                    break
                if key != ('INVITE', 100):
                    raise ValueError(f'unexpected response before ringing: {key}')
            # Receipt is the barrier, identically on reference and candidate.
            # CANCEL retains the original INVITE To, including no remote tag.
            sock.sendto(request('CANCEL', callid, via_branch), TARGET)
            observed = set()
            deadline = time.monotonic() + 8
            while observed != {('CANCEL', 200), ('INVITE', 487)}:
                packet = receive(sock, trace, callid, via_branch, deadline)
                key = event(packet)
                if key not in {('CANCEL', 200), ('INVITE', 487)}:
                    raise ValueError(f'unexpected response after cancellation: {key}')
                if key == ('INVITE', 487):
                    sock.sendto(request('ACK', callid, via_branch, field(packet, 'To')), TARGET)
                observed.add(key)
        deadline = time.monotonic() + 3
        while True:
            result = control('status')
            if result['exit'] is not None:
                if result['exit'] != 0:
                    raise ValueError(f'SIPp peer exited {result["exit"]}')
                break
            if time.monotonic() >= deadline:
                raise ValueError('SIPp peer did not observe ACK')
            time.sleep(0.1)
    finally:
        control('stop')


def main():
    trace = []
    started = time.monotonic()
    error = None
    try:
        run(trace)
    except Exception:
        error = traceback.format_exc()
    OUT.joinpath('cancel-observed-client.log').write_text('\n---\n'.join(trace), encoding='utf-8')
    result = {'name': 'cancel-observed', 'seconds': round(time.monotonic() - started, 3), 'error': error}
    OUT.joinpath('cancel-observed-result.json').write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8')
    print(f'FAIL observed CANCEL: {error}' if error else 'PASS observed CANCEL SIPp exchange', flush=True)
    return 1 if error else 0


if __name__ == '__main__':
    sys.exit(main())
