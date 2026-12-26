"""Real proxy TCP/mTLS admission and partial-frame deadlines, without relay state.

Run before probe.py using the existing Compose probe service. Both connections
must use its trusted source port. The servers must enable the long inbound
idle timeout; this script does not change configuration or consume UDP events.
"""
import concurrent.futures
import errno
import socket
import ssl
import time
import uuid


SOURCE = ('172.29.87.20', 5061)
TARGETS = (('TCP', ('172.29.87.10', 5060)),
           ('mutual TLS', ('172.29.87.12', 5061)))
READ_BUDGET = 5.0
# Wire observation includes listener scheduling and delivery of the peer close.
# Reject early closes as well as renewed deadlines, with bounded Docker jitter.
MIN_CLOSE = READ_BUDGET - .5
MAX_CLOSE = READ_BUDGET + 1.0
TRICKLE_INTERVAL = .4
POLL_INTERVAL = .05
MAX_RESPONSE_BYTES = 4096
REMOTE_CLOSE_ERRORS = (errno.ECONNRESET, errno.EPIPE, errno.ENOTCONN)


def request(transport, call):
    return (f'OPTIONS sip:health@localhost SIP/2.0\r\n'
            f'Via: SIP/2.0/{transport} {SOURCE[0]}:{SOURCE[1]};branch=z9hG4bK-{call}\r\n'
            'From: <sip:deadline@localhost>;tag=synthetic\r\n'
            'To: <sip:health@localhost>\r\n'
            f'Call-ID: {call}\r\nCSeq: 1 OPTIONS\r\n'
            'Max-Forwards: 70\r\nContent-Length: 0\r\n\r\n').encode('ascii')


def ready(target):
    """Wait for this real server without admitting a timed stream connection."""
    deadline = time.monotonic() + 30
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        while time.monotonic() < deadline:
            call = 'deadline-ready-' + uuid.uuid4().hex
            udp.settimeout(min(.3, max(.001, deadline - time.monotonic())))
            udp.sendto(request('UDP', call), (target[0], 5060))
            try:
                response, peer = udp.recvfrom(MAX_RESPONSE_BYTES)
            except socket.timeout:
                continue
            if (peer == (target[0], 5060)
                    and response.startswith(b'SIP/2.0 200 ')
                    and f'Call-ID: {call}\r\n'.encode() in response):
                return
    raise AssertionError(f'{target}: server health did not become ready in 30s')


def connect(target, tls):
    raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    raw.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    raw.settimeout(READ_BUDGET)
    try:
        raw.bind(SOURCE)
        raw.connect(target)
        if tls:
            context = ssl.create_default_context(cafile='/certs/ca.crt')
            context.load_cert_chain('/certs/client.crt', '/certs/client.key')
            return context.wrap_socket(raw, server_hostname='ksip.lab.invalid')
        return raw
    except BaseException:
        raw.close()
        raise


def healthy(sock, transport):
    """A matched local response proves valid admission, without a transaction."""
    call = 'deadline-health-' + uuid.uuid4().hex
    deadline = time.monotonic() + READ_BUDGET
    sock.settimeout(READ_BUDGET)
    sock.sendall(request(transport, call))
    response = b''
    while b'\r\n\r\n' not in response:
        remaining = deadline - time.monotonic()
        assert remaining > 0, 'health response exceeded absolute deadline'
        sock.settimeout(remaining)
        part = sock.recv(MAX_RESPONSE_BYTES + 1 - len(response))
        assert part, 'connection closed before valid health response'
        response += part
        assert len(response) <= MAX_RESPONSE_BYTES, 'oversized health response'
    head, tail = response.split(b'\r\n\r\n', 1)
    assert head.startswith(b'SIP/2.0 200 '), head
    assert f'Call-ID: {call}'.encode() in head.split(b'\r\n'), head
    assert b'CSeq: 1 OPTIONS' in head.split(b'\r\n'), head
    lengths = [line.split(b':', 1)[1].strip() for line in head.split(b'\r\n')
               if line.split(b':', 1)[0].lower() in (b'content-length', b'l')]
    assert lengths == [b'0'] and not tail, 'unexpected body or extra health data'


def quiet(sock, duration):
    deadline = time.monotonic() + duration
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return
        sock.settimeout(min(POLL_INTERVAL, remaining))
        try:
            data = sock.recv(1)
        except socket.timeout:
            continue
        raise AssertionError(f'unexpected data or premature idle close: {data!r}')


def trickle_until_close(sock, first, subsequent, label):
    """Never complete a SIP frame; observed close must match one absolute budget."""
    started = time.monotonic()
    deadline = started + MAX_CLOSE
    sock.settimeout(POLL_INTERVAL)
    sock.sendall(first)
    sends = 1
    next_send = started + TRICKLE_INTERVAL
    while True:
        now = time.monotonic()
        assert now < deadline, f'{label}: connection survived {MAX_CLOSE:.1f}s of trickle'
        # A short receive also drains TLS records; TCP readiness alone would
        # mistake a post-handshake TLS ticket for application data or closure.
        sock.settimeout(min(POLL_INTERVAL, deadline - now))
        try:
            if now >= next_send:
                sock.sendall(subsequent)
                sends += 1
                next_send = now + TRICKLE_INTERVAL
            data = sock.recv(1)
        except socket.timeout:
            continue
        except (ssl.SSLEOFError, ssl.SSLZeroReturnError):
            # rustls may close the transport without a TLS close_notify.
            data = b''
        except OSError as error:
            if error.errno not in REMOTE_CLOSE_ERRORS:
                raise
            data = b''
        elapsed = time.monotonic() - started
        assert not data, f'{label}: unexpected application bytes: {data!r}'
        assert MIN_CLOSE <= elapsed <= MAX_CLOSE, (
            f'{label}: close after {elapsed:.3f}s, expected '
            f'{MIN_CLOSE:.1f}..{MAX_CLOSE:.1f}s; premature rejection is not a pass')
        assert sends >= 10, f'{label}: insufficient trickled input: {sends}'
        print(f'PASS {label}: close={elapsed:.3f}s sends={sends} '
              f'budget={READ_BUDGET:.1f}s', flush=True)
        return


def admission_case(label, target):
    with connect(target, label != 'TCP') as sock:
        trickle_until_close(sock, b'\r\n', b'\r\n', f'{label} initial CRLF admission')


def partial_case(label, target):
    with connect(target, label != 'TCP') as sock:
        healthy(sock, 'TCP' if label == 'TCP' else 'TLS')
        # Separate the partial-frame timer from the last complete-message timer.
        # With the long idle setting, this quiet interval must stay open.
        quiet(sock, 1.0)
        partial = (b'OPTIONS sip:health@localhost SIP/2.0\r\n'
                   b'X-Deadline-Probe: ')
        trickle_until_close(sock, partial, b'x', f'{label} post-health partial frame')


def parallel(check):
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as executor:
        futures = [executor.submit(check, label, target) for label, target in TARGETS]
        # Both sockets have independent absolute bounds, including on failure.
        for future in futures:
            future.result()


def main():
    parallel(lambda _label, target: ready(target))
    parallel(admission_case)
    # The owner loop must release the closed, unreferenced trusted tuples before
    # they are reused. Neither case forwards requests or leaves native SIP state.
    time.sleep(.2)
    parallel(partial_case)
    time.sleep(.2)
    print('PASS proxy stream deadlines: 4/4 real TCP/mTLS checks', flush=True)


if __name__ == '__main__':
    main()
