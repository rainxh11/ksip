"""Registration response correlation for the synthetic calling lab."""
import re
import time


def install_correlated_exchange(reg):
    def exchange(packet):
        request = packet.decode('ascii')
        expected_id = reg.field(request, 'Call-ID')
        expected_cseq = reg.field(request, 'CSeq')
        if not expected_id or not expected_cseq:
            raise AssertionError('invalid registration request')
        reg.SOCK.sendto(packet, reg.SERVER)
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline:
            reg.SOCK.settimeout(max(0.01, deadline - time.monotonic()))
            raw, source = reg.SOCK.recvfrom(65535)
            if source != reg.SERVER:
                raise AssertionError('unexpected registration response source')
            response = raw.decode('ascii')
            if reg.field(response, 'Call-ID') != expected_id or reg.field(response, 'CSeq') != expected_cseq:
                continue
            match = re.match(r'SIP/2\.0 (\d{3}) ', response)
            if not match:
                raise AssertionError('malformed registration response')
            return int(match.group(1)), response, raw
        raise TimeoutError('registration response timed out')
    reg.exchange = exchange
