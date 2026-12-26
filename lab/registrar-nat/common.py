"""Share only synthetic values; never print credentials, nonces, or packets."""
import sys
sys.path.insert(0, '/suite')
import register as r

r.CONTACT = f'sip:{r.USER}@10.77.0.{20 if r.USER == "alice" else 21}:5061'
_original_message = r.message

def padded_message(*args, **kwargs):
    packet = _original_message(*args, **kwargs)
    return packet.replace(b'Content-Length: 0', b'X-Lab-Padding: ' + b'x' * 256 + b'\r\nContent-Length: 0')

r.message = padded_message
