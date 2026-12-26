"""Assert the KSIP early-CANCEL provisional rule on both packet captures.

RFC 3261 section 16.7 step 5 is the independent oracle. This is a
scenario-specific synthetic fixture, not a general SIP conformance checker.
"""
import socket
import struct
import sys
from pathlib import Path

from cancel_gate import PEER, PROXY, branch, event, field

CALLER = '172.29.84.20'
# Regression bound for this local lab, not a normative RFC deadline.
MAX_FORWARD_DELAY = 0.5


def capture(path):
    data = path.read_bytes()
    if len(data) < 24:
        raise ValueError('missing pcap header')
    formats = {b'\xd4\xc3\xb2\xa1': ('<', 1_000_000),
               b'\xa1\xb2\xc3\xd4': ('>', 1_000_000),
               b'\x4d\x3c\xb2\xa1': ('<', 1_000_000_000),
               b'\xa1\xb2\x3c\x4d': ('>', 1_000_000_000)}
    if data[:4] not in formats:
        raise ValueError('unsupported pcap format')
    order, resolution = formats[data[:4]]
    link = struct.unpack_from(order + 'I', data, 20)[0]
    ipstart = {1: 14, 113: 16, 276: 20}.get(link)
    if ipstart is None:
        raise ValueError('unsupported capture link')
    offset = 24
    while offset < len(data):
        if offset + 16 > len(data):
            raise ValueError('truncated pcap record')
        seconds, fraction, length, _ = struct.unpack_from(order + 'IIII', data, offset)
        offset += 16
        frame = data[offset:offset + length]
        if len(frame) != length:
            raise ValueError('truncated pcap frame')
        offset += length
        if len(frame) < ipstart + 28 or frame[ipstart] >> 4 != 4 or frame[ipstart + 9] != 17:
            continue
        ihl = (frame[ipstart] & 15) * 4
        if ihl < 20 or len(frame) < ipstart + ihl + 8:
            raise ValueError('invalid IPv4 UDP frame')
        src = socket.inet_ntoa(frame[ipstart + 12:ipstart + 16])
        dst = socket.inet_ntoa(frame[ipstart + 16:ipstart + 20])
        yield (seconds + fraction / resolution, src, dst,
               frame[ipstart + ihl + 8:].decode('ascii'))


def validate(client_packets, upstream_packets, callid):
    """Validate one initial INVITE and its early CANCEL across the two legs."""
    clients = list(client_packets)
    upstream = list(upstream_packets)
    invites = [(t, msg) for t, src, dst, msg in clients
               if (src, dst) == (CALLER, PROXY) and field(msg, 'Call-ID') == callid
               and event(msg) == ('INVITE', None)]
    if len(invites) != 1:
        raise ValueError('expected exactly one caller INVITE')
    _, invite = invites[0]
    number = field(invite, 'CSeq').split()[0]
    caller_branch = branch(invite)

    def selected(packets, directions):
        found = []
        for timestamp, src, dst, msg in packets:
            if (src, dst) not in directions or field(msg, 'Call-ID') != callid:
                continue
            if field(msg, 'CSeq').split()[0] != number:
                raise ValueError('CSeq number mismatch')
            found.append((timestamp, src, dst, msg, event(msg)))
        return found

    caller = selected(clients, {(CALLER, PROXY), (PROXY, CALLER)})
    downstream = selected(upstream, {(PROXY, PEER), (PEER, PROXY)})
    if any(branch(msg) != caller_branch for _, _, _, msg, _ in caller):
        raise ValueError('caller transaction branch mismatch')
    downstream_invites = [entry for entry in downstream
                          if entry[1:3] == (PROXY, PEER) and entry[4] == ('INVITE', None)]
    if not downstream_invites:
        raise ValueError('missing downstream INVITE')
    downstream_branch = branch(downstream_invites[0][3])
    if any(branch(msg) != downstream_branch for _, _, _, msg, _ in downstream):
        raise ValueError('downstream transaction branch mismatch')

    def matches(entries, direction, key):
        return [entry for entry in entries if entry[1:3] == direction and entry[4] == key]

    cancels = matches(caller, (CALLER, PROXY), ('CANCEL', None))
    cancel_ok = matches(caller, (PROXY, CALLER), ('CANCEL', 200))
    final = matches(caller, (PROXY, CALLER), ('INVITE', 487))
    peer_final = matches(downstream, (PEER, PROXY), ('INVITE', 487))
    source_ring = matches(downstream, (PEER, PROXY), ('INVITE', 180))
    forwarded_ring = matches(caller, (PROXY, CALLER), ('INVITE', 180))
    if not all((cancels, cancel_ok, final, peer_final, source_ring, forwarded_ring)):
        raise ValueError('missing CANCEL, CANCEL 200, INVITE finals, or cross-leg 180')
    final_time = final[0][0]
    for timestamp, src, dst, _, (method, status) in caller:
        if (src, dst) == (PROXY, CALLER) and method == 'INVITE' and status is not None \
                and 101 <= status <= 199 and timestamp >= final_time:
            raise ValueError('INVITE provisional forwarded after final')
    if not (cancels[0][0] < cancel_ok[0][0] < forwarded_ring[0][0]
            and cancels[0][0] < source_ring[0][0] <= forwarded_ring[0][0] < final_time):
        raise ValueError('early CANCEL and cross-leg 180 order invalid')
    # A downstream client transaction no longer passes provisional replies to
    # the proxy after its final. Such late arrivals must not be forwarded.
    eligible = [entry for entry in source_ring if entry[0] < min(final_time, peer_final[0][0])]
    if len(eligible) != len(forwarded_ring):
        raise ValueError('inbound and forwarded provisional counts differ')
    delays = []
    # A CANCEL 200 is independent of the INVITE final. Pair each provisional,
    # including retransmissions, instead of deduplicating by response code.
    for incoming, outgoing in zip(eligible, forwarded_ring):
        delay = outgoing[0] - incoming[0]
        if delay < 0 or delay > MAX_FORWARD_DELAY:
            raise ValueError('provisional forwarding exceeded local lab bound or preceded receipt')
        delays.append(delay)
        for name in ('From', 'To', 'Contact'):
            if field(incoming[3], name) != field(outgoing[3], name):
                raise ValueError(f'forwarded 180 {name} mismatch')
        if incoming[3].split('\r\n\r\n', 1)[-1] != outgoing[3].split('\r\n\r\n', 1)[-1]:
            raise ValueError('forwarded 180 body mismatch')
    return max(delays)


def main(directory):
    client_log = (directory / 'cancel-client.log').read_text().split('\n---\n')
    if not client_log or not client_log[0]:
        raise ValueError('missing call identity')
    callid = field(client_log[0], 'Call-ID')
    delay = validate(capture(directory / 'client.pcap'), capture(directory / 'upstream.pcap'), callid)
    print(f'PASS KSIP early-CANCEL 180 forwarding; maximum observed delay={delay * 1000:.3f} ms')


if __name__ == '__main__':
    try:
        main(Path(sys.argv[1] if len(sys.argv) > 1 else '/artifacts/ksip'))
    except (ValueError, OSError, UnicodeError) as exc:
        print(f'FAIL KSIP early-CANCEL 180 forwarding: {exc}', file=sys.stderr)
        sys.exit(1)
