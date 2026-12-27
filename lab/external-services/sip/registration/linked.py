"""Link the managed HTTPS SIP proxy to the native access registration lab."""
import os
from pathlib import Path
import socket
import sys
import time
from uuid import uuid4

sys.path[:0] = ['/work/lab/parking', '/work/lab/external-services/sip', '/work/lab/telemetry']
import check_call as sip
import late_fork_wire as late
import reload_wire as shared

sip.CALLER = '172.29.77.30'
sip.ROUTER = ('172.29.77.21', 5060)
sip.DOMAIN = 'a.invalid'
BLUE = sip.ROUTER
GEN = Path('/work/.cache/homer/generations')
KSIP = '/cache/forge-target/debug/ksip'


def main():
    for mode in ('pinned', 'after-success', 'two-successes'):
        with late.gate.Gateway.lock:
            late.gate.Gateway.requests.clear()
            late.gate.Gateway.error = None
        call_id = uuid4().hex + '@lab.invalid'
        before = sip.counts()
        with socket.socket(type=socket.SOCK_DGRAM) as caller, socket.socket(type=socket.SOCK_DGRAM) as upstream:
            caller.bind((sip.CALLER, 5061))
            upstream.bind((sip.CALLER, 5070))
            caller.settimeout(5)
            upstream.settimeout(5)
            sip.request(caller, 104, call_id, 'INVITE')
            branch, peer = upstream.recvfrom(65535)
            assert peer == BLUE and branch.startswith(b'INVITE ') and call_id.encode() in branch
            assert sip.counts()['requests'] == before['requests'] + 1

            def parked(current_id):
                assert current_id == call_id
                # Same transaction retransmission while the re-originated call is parked.
                sip.request(caller, 104, call_id, 'INVITE')
                time.sleep(.2)
                assert sip.counts()['requests'] == before['requests'] + 1
                upstream.settimeout(.2)
                try:
                    packet, _ = upstream.recvfrom(65535)
                    # Native SIP retransmission of the existing branch is allowed.
                    assert packet == branch, 'unexpected new upstream branch'
                except socket.timeout:
                    pass
                upstream.settimeout(5)
                print('PASS managed request deduplicated during native registration wait', flush=True)

            names = ('typed-fork-allow.wasm', 'typed-allow.wasm', 'typed-fork-deny.wasm') if mode == 'pinned' else ('typed-fork-allow.wasm',)
            sys.argv = [__file__, KSIP, *(str(GEN / name) for name in names)]
            shared.main(late.scenario(mode, call_id=call_id, wait_hook=parked), names, external_lab=True)
            assert sip.counts()['requests'] == before['requests'] + 1
            # The synthetic PBX completes its original leg after its separate inbound call.
            headers = [line for line in branch.split(b'\r\n') if line.lower().startswith((b'via:', b'from:', b'to:', b'call-id:', b'cseq:'))]
            headers = [line + b';tag=synthetic-pbx' if line.lower().startswith(b'to:') else line for line in headers]
            upstream.sendto(b'SIP/2.0 486 Busy Here\r\n' + b'\r\n'.join(headers) + b'\r\nContent-Length: 0\r\n\r\n', peer)
            deadline = time.monotonic() + 5
            while True:
                packet, source = upstream.recvfrom(65535)
                if packet.startswith(b'ACK '):
                    assert source == BLUE and call_id.encode() in packet
                    break
                assert time.monotonic() < deadline and packet == branch
            while True:
                packet, source = caller.recvfrom(65535)
                if packet.startswith(b'SIP/2.0 486 '):
                    assert source == BLUE and call_id.encode() in packet
                    break
                assert time.monotonic() < deadline and packet.startswith(b'SIP/2.0 1')
            import re
            tag = re.search(rb'(?im)^to:.*?(;tag=[^;\s]+)', packet).group(1).decode()
            sip.request(caller, 104, call_id, 'ACK', tag)
            assert sip.counts()['requests'] == before['requests'] + 1
            print('PASS linked', mode, 'managed 486 and both ACKs', flush=True)


if __name__ == '__main__':
    main()
