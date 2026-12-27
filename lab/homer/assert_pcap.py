"""Check the synthetic HOMER PCAP export, base64 on stdin."""
import base64
import struct
import sys

data = base64.b64decode(sys.stdin.buffer.read(), validate=False)
assert len(sys.argv) == 2, 'usage: assert_pcap.py CALL_ID'
call_id = sys.argv[1].encode('ascii')
assert b"PRIVATEPROBE" not in data
assert data[:4] == b'\xd4\xc3\xb2\xa1' and len(data) >= 24
assert struct.unpack_from('<I', data, 20)[0] == 1  # Ethernet
offset = 24
messages = []
while offset < len(data):
    assert offset + 16 <= len(data)
    _, _, captured, original = struct.unpack_from('<IIII', data, offset)
    offset += 16
    assert captured == original and offset + captured <= len(data)
    frame = data[offset:offset + captured]
    offset += captured
    assert frame[12:14] == b'\x08\x00' and frame[14] >> 4 == 4
    ip_length = (frame[14] & 15) * 4
    assert frame[23] == 17 and ip_length >= 20
    udp = 14 + ip_length
    source, destination, length, _ = struct.unpack_from('!HHHH', frame, udp)
    assert {source, destination} == {5060, 5061}
    payload = frame[udp + 8:udp + length]
    assert b'Call-ID: ' + call_id + b'\r\n' in payload
    if call_id == b'privacy-1@lab.invalid':
        assert payload.endswith(b'Content-Length: 0\r\n\r\n')
    messages.append(payload.split(b'\r\n', 1)[0])
if call_id == b'privacy-1@lab.invalid':
    assert len(messages) == 4
    assert sum(x.startswith(b'OPTIONS ') for x in messages) == 2
    assert sum(x.startswith(b'SIP/2.0 200 ') for x in messages) == 2
    print("PASS HOMER PCAP returned four sanitized messages without sentinels")
    sys.exit(0)
assert len(messages) == 6
assert any(x.startswith(b'INVITE ') for x in messages)
assert any(x.startswith(b'ACK ') for x in messages)
assert any(x.startswith(b'BYE ') for x in messages)
assert sum(x.startswith(b'SIP/2.0 200 ') for x in messages) == 2
assert sum(x.startswith(b'SIP/2.0 100 ') for x in messages) == 1
print('pcap packets=6 IPv4/UDP SIP methods=INVITE,ACK,BYE,100,200')
