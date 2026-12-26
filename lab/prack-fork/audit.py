"""Independent, bounded downstream audit of both real Asterisk PRACK branches."""
import argparse
import hashlib
import json
import re
import socket
import struct
from collections import Counter
from pathlib import Path

KSIP = ('172.29.108.10', 5060)
CALLER = ('172.29.108.20', 5061)
PEERS = {'A': ('172.29.108.11', 5060), 'B': ('172.29.108.12', 5060)}
CALL_PREFIX = 'ksip-real-prack-fork-'
CALLER_FROM = '<sip:caller@sip.lab.invalid>;tag=prack-fork-caller'
MAX_FILE = 64 * 1024 * 1024
MAX_PACKETS = 50000
TOKEN = re.compile(r"[A-Za-z0-9\-.!%*_+`'~]+")
ALIASES = {'v': 'via', 'f': 'from', 't': 'to', 'i': 'call-id',
           'm': 'contact', 'l': 'content-length', 'k': 'supported', 'c': 'content-type'}


class AuditFailure(Exception):
    pass


def require(condition, reason):
    if not condition:
        raise AuditFailure(reason)


def one(message, name):
    values = message['headers'].get(name, [])
    require(len(values) == 1, f'{name}: expected exactly one field')
    return values[0]


def decimal(value, minimum, maximum):
    require(re.fullmatch(r'[0-9]{1,10}', value) is not None, 'invalid sequence number syntax')
    value = int(value)
    require(minimum <= value <= maximum, 'sequence number outside supported range')
    return value


def sip(packet):
    require(len(packet) <= 65535 and b'\r\n\r\n' in packet, 'invalid SIP datagram framing')
    head, body = packet.split(b'\r\n\r\n', 1)
    require(len(head) <= 16384, 'SIP header byte bound exceeded')
    lines = head.decode('ascii').split('\r\n')
    require(len(lines) <= 129, 'SIP header count bound exceeded')
    headers = {}
    for line in lines[1:]:
        require(':' in line, 'malformed or folded SIP header')
        name, value = line.split(':', 1)
        require(TOKEN.fullmatch(name) is not None, 'invalid SIP header name')
        value = value.strip(' \t')
        require(all(char == '\t' or 32 <= ord(char) < 127 for char in value), 'invalid SIP header value')
        name = ALIASES.get(name.lower(), name.lower())
        headers.setdefault(name, []).append(value)
    message = {'start': lines[0], 'headers': headers, 'body_bytes': len(body),
               'body_digest': hashlib.sha256(body).hexdigest()}
    require(decimal(one(message, 'content-length'), 0, 65535) == len(body), 'SIP Content-Length mismatch')
    cseq = one(message, 'cseq').split()
    require(len(cseq) == 2 and TOKEN.fullmatch(cseq[1]) is not None, 'invalid CSeq')
    message['cseq'] = (decimal(cseq[0], 0, 2 ** 31 - 1), cseq[1])
    call = one(message, 'call-id')
    require(0 < len(call) <= 128 and not any(char.isspace() for char in call), 'invalid Call-ID')
    message['call_id'] = call
    response = re.fullmatch(r'SIP/2\.0 ([1-6][0-9]{2}) (.*)', lines[0])
    if response:
        message.update(status=int(response[1]), method=None, uri=None)
    else:
        request = re.fullmatch(r'([A-Z]+) (sip:[^\s<>]{1,2048}) SIP/2\.0', lines[0])
        require(request is not None, 'invalid SIP request line')
        require(message['cseq'][1] == request[1], 'request method/CSeq mismatch')
        message.update(status=None, method=request[1], uri=request[2])
    return message


def capture(path):
    require(path.stat().st_size <= MAX_FILE, 'PCAP byte bound exceeded')
    data = path.read_bytes()
    formats = {b'\xd4\xc3\xb2\xa1': ('<', 1000000), b'\xa1\xb2\xc3\xd4': ('>', 1000000),
               b'\x4d\x3c\xb2\xa1': ('<', 1000000000), b'\xa1\xb2\x3c\x4d': ('>', 1000000000)}
    require(24 <= len(data) <= MAX_FILE and data[:4] in formats, 'invalid PCAP header')
    order, resolution = formats[data[:4]]
    major, minor, _, _, snaplen, link = struct.unpack_from(order + 'HHIIII', data, 4)
    require((major, minor) == (2, 4) and link == 1 and 0 < snaplen <= 65535,
            'expected full Ethernet PCAP v2.4')
    offset, count, previous = 24, 0, -1
    rows = []
    while offset < len(data):
        require(offset + 16 <= len(data), 'truncated PCAP record')
        seconds, fraction, captured, original = struct.unpack_from(order + 'IIII', data, offset)
        offset += 16
        count += 1
        require(count <= MAX_PACKETS and fraction < resolution, 'PCAP packet/timestamp bound exceeded')
        stamp = seconds * resolution + fraction
        require(stamp >= previous, 'PCAP timestamps moved backwards')
        previous = stamp
        require(0 < captured == original <= snaplen and offset + captured <= len(data), 'truncated PCAP frame')
        frame = data[offset:offset + captured]
        offset += captured
        require(len(frame) >= 14, 'truncated Ethernet frame')
        ipstart, kind = 14, frame[12:14]
        for _ in range(2):
            if kind not in (b'\x81\x00', b'\x88\xa8'):
                break
            require(len(frame) >= ipstart + 4, 'truncated VLAN header')
            kind, ipstart = frame[ipstart + 2:ipstart + 4], ipstart + 4
        if kind != b'\x08\x00':
            continue
        require(len(frame) >= ipstart + 20 and frame[ipstart] >> 4 == 4, 'invalid IPv4 frame')
        ihl = (frame[ipstart] & 15) * 4
        total = struct.unpack_from('!H', frame, ipstart + 2)[0]
        require(ihl >= 20 and ihl <= total and ipstart + total <= len(frame), 'invalid IPv4 length')
        if frame[ipstart + 9] != 17:
            continue
        source_ip = socket.inet_ntoa(frame[ipstart + 12:ipstart + 16])
        destination_ip = socket.inet_ntoa(frame[ipstart + 16:ipstart + 20])
        fragment = struct.unpack_from('!H', frame, ipstart + 6)[0]
        if fragment & 0x3fff:
            addresses = {source_ip, destination_ip}
            require(KSIP[0] not in addresses or not addresses.intersection(peer[0] for peer in PEERS.values()),
                    'fragmented downstream SIP is outside this bounded lab capture')
            continue
        udp = ipstart + ihl
        require(total >= ihl + 8, 'truncated UDP header')
        source_port, destination_port, length = struct.unpack_from('!HHH', frame, udp)
        require(8 <= length == total - ihl, 'invalid UDP length')
        if 5060 not in (source_port, destination_port):
            continue
        rows.append({'index': count, 'seconds': stamp / resolution,
                     'source': (source_ip, source_port), 'destination': (destination_ip, destination_port),
                     'message': sip(frame[udp + 8:ipstart + total])})
    require(count > 0, 'empty PCAP')
    return rows


def tag(message, name, required=True):
    values = re.findall(r'(?:^|;)\s*tag\s*=\s*([^;\s]+)', one(message, name), re.I)
    require(len(values) <= 1 and (values or not required), f'invalid {name} tag count')
    if values:
        require(len(values[0]) <= 128 and TOKEN.fullmatch(values[0]) is not None, f'invalid {name} tag')
        return values[0]
    return None


def vias(message):
    result = []
    for value in message['headers'].get('via', []):
        for value in value.split(','):
            parsed = re.fullmatch(r'SIP/2\.0/UDP[ \t]+([^;\s]+)((?:;[^\r\n]*)*)', value.strip())
            require(parsed is not None, 'invalid downstream UDP Via')
            address = parsed[1].rsplit(':', 1)
            require(len(address) == 2 and address[1].isdigit(), 'Via lacks explicit port')
            branches = re.findall(r'(?:^|;)branch=([^;\s]+)', parsed[2], re.I)
            require(len(branches) == 1 and len(branches[0]) <= 128 and
                    TOKEN.fullmatch(branches[0]) is not None and branches[0].startswith('z9hG4bK'),
                    'invalid or ambiguous Via branch')
            result.append(((address[0], int(address[1])), branches[0]))
    require(1 <= len(result) <= 2, 'unexpected downstream Via chain size')
    require(result[0][0] == KSIP, 'top Via escaped the pinned KSIP socket')
    if len(result) == 2:
        require(result[1][0] == CALLER, 'lower Via escaped the authorized caller socket')
    return result


def option(message, header, wanted):
    tokens = []
    for value in message['headers'].get(header, []):
        for value in value.split(','):
            value = value.strip(' \t')
            require(TOKEN.fullmatch(value) is not None, f'invalid {header} option token')
            tokens.append(value.lower())
    return wanted.lower() in tokens


def contact(message, peer):
    parsed = re.fullmatch(r'<([^<>\s,]+)>(?:;[^\s,<>]+)?', one(message, 'contact'))
    require(parsed is not None and len(parsed[1]) <= 2048, 'invalid single Contact')
    uri = parsed[1]
    require(re.fullmatch(r'sip:(?:[^@;:?/]+@)?' + re.escape(peer[0]) + r':5060(?:;transport=udp)?', uri, re.I)
            is not None, 'Contact escaped the authorized Asterisk socket')
    return uri


def branch_rows(rows, name, call):
    peer = PEERS[name]
    rows = [row for row in rows if row['message']['call_id'] == call]
    require(rows, f'{name}: call absent from peer capture')
    for row in rows:
        message = row['message']
        request = message['method'] is not None
        require((row['source'], row['destination']) == ((KSIP, peer) if request else (peer, KSIP)),
                f'{name}: call crossed an unauthorized signaling socket')
        require(one(message, 'from') == CALLER_FROM, f'{name}: caller identity mixed')
        require(not message['headers'].get('route'), f'{name}: Route leaked downstream')
        require(not message['headers'].get('rack') or message['method'] == 'PRACK', f'{name}: RAck leaked into another method')
        require(not message['headers'].get('rseq') or (message['status'] is not None and
                101 <= message['status'] <= 199 and message['cseq'][1] == 'INVITE'), f'{name}: RSeq leaked outside provisional')
        vias(message)
    return rows


def unique_request(rows, method, cseq, name):
    found = [row for row in rows if row['message']['method'] == method]
    require(found, f'{name}: missing downstream {method}')
    for row in found:
        require(row['message']['cseq'] == (cseq, method), f'{name}: wrong {method} CSeq')
    signatures = {(row['message']['uri'], one(row['message'], 'from'), one(row['message'], 'to'),
                   tuple(vias(row['message'])), tuple(row['message']['headers'].get('rack', [])),
                   row['message']['body_digest']) for row in found}
    require(len(signatures) == 1, f'{name}: multiple independent {method} requests')
    return found


def replies(rows, method, statuses, branch, to, name):
    found = [row for row in rows if row['message']['status'] is not None and row['message']['cseq'][1] == method]
    require(found, f'{name}: missing {method} response')
    sequence = {'INVITE': 1, 'PRACK': 2, 'CANCEL': 1, 'BYE': 3}[method]
    for row in found:
        message = row['message']
        require(message['status'] in statuses and message['cseq'] == (sequence, method), f'{name}: unexpected {method} response')
        require(vias(message)[0][1] == branch, f'{name}: {method} response changed transaction branch')
        if message['status'] != 100:
            require(one(message, 'to') == to, f'{name}: {method} response changed dialog identity')
    return found


def audit_peer(rows, name, winner):
    requests = [row for row in rows if row['message']['method'] is not None]
    allowed = {'INVITE', 'PRACK', 'ACK', 'BYE' if name == winner else 'CANCEL'}
    require({row['message']['method'] for row in requests} == allowed, f'{name}: wrong request method set')
    require(all(row['message']['status'] is None or row['message']['cseq'][1] in allowed - {'ACK'}
                for row in rows), f'{name}: response belongs to another method')
    invites = unique_request(rows, 'INVITE', 1, name)
    invite = invites[0]['message']
    invite_vias = vias(invite)
    require(len(invite_vias) == 2 and invite_vias[0][1].startswith('z9hG4bK-ksip-'),
            f'{name}: INVITE lacks its native proxy branch')
    require(one(invite, 'to') == '<sip:111@sip.lab.invalid>' and tag(invite, 'to', False) is None,
            f'{name}: initial INVITE identity changed')
    # proxy::translate selects parallel delivery via the policy domain,
    # then emits the configured target_domain on both authorized sockets.
    require(invite['uri'] == 'sip:111@asterisk-a.invalid', f'{name}: initial route target changed')
    routes = [value.strip() for line in invite['headers'].get('record-route', []) for value in line.split(',')]
    require(len(routes) == 1 and re.fullmatch(r'<sip:' + re.escape(KSIP[0]) +
            r':5060;(?:transport=udp;)?lr>', routes[0], re.I) is not None, f'{name}: unpinned Record-Route')
    require(option(invite, 'require', '100rel') and option(invite, 'supported', '100rel'),
            f'{name}: original caller did not negotiate reliable provisional responses')
    require(invite['body_bytes'] > 0, f'{name}: missing caller SDP offer')
    branch = invite_vias[0][1]
    reliable = [row for row in rows if row['message']['status'] is not None and
                101 <= row['message']['status'] <= 199 and row['message']['cseq'] == (1, 'INVITE')]
    require(reliable, f'{name}: missing real reliable provisional response')
    identities = set()
    for row in reliable:
        message = row['message']
        require(option(message, 'require', '100rel'), f'{name}: provisional lacks Require 100rel')
        identities.add((one(message, 'to'), tag(message, 'to'),
                        decimal(one(message, 'rseq'), 1, 2 ** 31 - 1), contact(message, PEERS[name])))
    require(len(identities) == 1, f'{name}: reliable provisional identity changed')
    to, early_tag, rseq, target = identities.pop()
    require(to == one(invite, 'to') + ';tag=' + early_tag, f'{name}: early To URI changed')
    pracks = unique_request(rows, 'PRACK', 2, name)
    prack = pracks[0]['message']
    prack_vias = vias(prack)
    prack_branch = prack_vias[0][1]
    require(prack_branch != branch and len(prack_vias) == 2, f'{name}: PRACK reused INVITE transaction')
    require(prack_vias[1][1] != invite_vias[1][1], f'{name}: caller PRACK reused INVITE branch')
    rack = one(prack, 'rack').split()
    require(len(rack) == 3 and (decimal(rack[0], 1, 2 ** 32 - 1),
            decimal(rack[1], 0, 2 ** 31 - 1), rack[2]) == (rseq, 1, 'INVITE'), f'{name}: wrong RAck identity')
    for row in pracks:
        message = row['message']
        require(one(message, 'to') == to and message['uri'] == target and message['body_bytes'] == 0,
                f'{name}: PRACK mixed early target, tag or body')
    prack_responses = replies(rows, 'PRACK', {100, 200}, prack_branch, to, name)
    prack_ok = [row for row in prack_responses if row['message']['status'] == 200]
    require(prack_ok, f'{name}: Asterisk did not accept PRACK')
    require(all(vias(row['message']) == prack_vias for row in prack_responses), f'{name}: PRACK response Via chain mixed')
    require(invites[0]['index'] < reliable[0]['index'] < pracks[0]['index'] < prack_ok[0]['index'],
            f'{name}: wrong reliable provisional/PRACK signaling order')
    final_status = 200 if name == winner else 487
    invite_responses = replies(rows, 'INVITE', {100, *range(101, 200), final_status}, branch, to, name)
    require(all(vias(row['message']) == invite_vias for row in invite_responses), f'{name}: INVITE response Via chain mixed')
    finals = [row for row in invite_responses if row['message']['status'] == final_status]
    require(finals, f'{name}: missing INVITE {final_status}')
    for row in finals:
        require('asterisk' in one(row['message'], 'server').lower(), f'{name}: final response lacks real Asterisk marker')
    acks = [row for row in requests if row['message']['method'] == 'ACK']
    require(acks, f'{name}: missing ACK')
    for row in acks:
        message = row['message']
        require(message['cseq'] == (1, 'ACK') and one(message, 'to') == to and message['body_bytes'] == 0,
                f'{name}: ACK mixed sequence, tags or body')
    require(finals[0]['index'] < acks[0]['index'], f'{name}: ACK preceded final INVITE response')
    if name == winner:
        finish, extra = winner_finish(rows, name, prack_ok, finals, acks, branch, prack_branch, to, target)
    else:
        finish, extra = loser_finish(rows, name, invite, invite_vias, prack_ok, finals, acks, branch, to)
    return dict(peer=list(PEERS[name]), early_tag=early_tag, rseq=rseq, rack=f'{rseq} 1 INVITE',
                target=target, invite_branch=branch, caller_branch=invite_vias[1][1],
                prack_branch=prack_branch, caller_prack_branch=prack_vias[1][1], prack_200=prack_ok[0]['seconds'],
                request_datagrams=dict(Counter(row['message']['method'] for row in requests)),
                route_leaks=0, finish=finish, **extra)


def winner_finish(rows, name, prack_ok, finals, acks, branch, prack_branch, to, target):
    for row in finals:
        require(contact(row['message'], PEERS[name]) == target, f'{name}: final Contact changed early target')
    byes = unique_request(rows, 'BYE', 3, name)
    bye_vias = vias(byes[0]['message'])
    bye_branch = bye_vias[0][1]
    require(bye_branch not in (branch, prack_branch), f'{name}: BYE reused another transaction branch')
    for row in acks + byes:
        message = row['message']
        require(message['uri'] == target and len(vias(message)) == 2 and message['body_bytes'] == 0,
                f'{name}: winner teardown escaped target or transaction scope')
        if message['method'] == 'ACK':
            require(vias(message)[0][1] not in (branch, prack_branch, bye_branch), f'{name}: 2xx ACK reused a transaction')
        require(one(message, 'to') == to, f'{name}: winner teardown tag mixed')
    ack_callers = {vias(row['message'])[1][1] for row in acks}
    require(len(ack_callers) == 1, f'{name}: multiple caller ACK transactions')
    bye_responses = replies(rows, 'BYE', {100, 200}, bye_branch, to, name)
    require(all(vias(row['message']) == bye_vias for row in bye_responses), f'{name}: BYE response Via chain mixed')
    bye_ok = [row for row in bye_responses if row['message']['status'] == 200]
    require(bye_ok and prack_ok[0]['index'] < finals[0]['index'] < acks[0]['index'] <
            byes[0]['index'] < bye_ok[0]['index'], f'{name}: wrong winner teardown order')
    return ({'invite_200': finals[0]['seconds'], 'bye_200': bye_ok[0]['seconds']},
            {'bye_branch': bye_branch, 'caller_bye_branch': bye_vias[1][1],
             'ack_branches': sorted({vias(row['message'])[0][1] for row in acks}),
             'caller_ack_branch': ack_callers.pop()})


def loser_finish(rows, name, invite, invite_vias, prack_ok, finals, acks, branch, to):
    cancels = unique_request(rows, 'CANCEL', 1, name)
    for row in cancels:
        message = row['message']
        require(message['uri'] == invite['uri'] and one(message, 'to') == one(invite, 'to') and
                vias(message) == [invite_vias[0]] and message['body_bytes'] == 0,
                f'{name}: CANCEL was not pinned to original INVITE')
    cancel_responses = replies(rows, 'CANCEL', {100, 200}, branch, to, name)
    require(all(vias(row['message']) == [invite_vias[0]] for row in cancel_responses), f'{name}: CANCEL response Via chain mixed')
    cancel_ok = [row for row in cancel_responses if row['message']['status'] == 200]
    require(cancel_ok, f'{name}: missing CANCEL 200')
    for row in acks:
        require(row['message']['uri'] == invite['uri'] and vias(row['message']) == [invite_vias[0]],
                f'{name}: non-2xx ACK escaped original transaction branch')
    require(prack_ok[0]['index'] < cancels[0]['index'] < finals[0]['index'] < acks[0]['index'] and
            cancels[0]['index'] < cancel_ok[0]['index'], f'{name}: wrong sibling cancellation order')
    return {'cancel': cancels[0]['seconds'], 'invite_487': finals[0]['seconds']}, {}


def audit(a_path, b_path, winner):
    captures = {'A': capture(a_path), 'B': capture(b_path)}
    calls = {row['message']['call_id'] for rows in captures.values() for row in rows
             if row['message']['call_id'].startswith(CALL_PREFIX)}
    require(len(calls) == 1, 'expected exactly one fork call across both independent captures')
    call = calls.pop()
    for rows in captures.values():
        for row in rows:
            message = row['message']
            require(message['call_id'] == call or message['cseq'][1] == 'OPTIONS',
                    'unexpected transaction outside the fork call')
    observed = {name: audit_peer(branch_rows(rows, name, call), name, winner)
                for name, rows in captures.items()}
    a, b = observed['A'], observed['B']
    native_branches = {a['invite_branch'], b['invite_branch'], a['prack_branch'], b['prack_branch']}
    require(len(native_branches) == 4 and a['early_tag'] != b['early_tag'],
            'independent early-dialog or transaction identities mixed')
    require(a['caller_branch'] == b['caller_branch'] and a['caller_prack_branch'] != b['caller_prack_branch'],
            'caller INVITE or same-CSeq independent PRACK identities mixed')
    require(a['target'] != b['target'], 'distinct PBX contacts collapsed')
    won = observed[winner]
    loser = observed['B' if winner == 'A' else 'A']
    require(won['bye_branch'] not in native_branches and not native_branches.intersection(won['ack_branches']) and
            won['bye_branch'] not in won['ack_branches'], 'winner teardown reused a fork transaction')
    caller_branches = {a['caller_branch'], a['caller_prack_branch'], b['caller_prack_branch'],
                       won['caller_ack_branch'], won['caller_bye_branch']}
    require(len(caller_branches) == 5, 'caller methods reused or mixed transaction branches')
    require(max(a['prack_200'], b['prack_200']) <= won['finish']['invite_200'],
            'winner INVITE 200 preceded acceptance of both independent PRACKs')
    require(won['finish']['invite_200'] <= loser['finish']['cancel'], 'sibling cancellation preceded winner success')
    return {'call_id': call, 'winner': winner, 'peers': observed,
            'independent_peer_captures_verified': True, 'media_verified': False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--a-pcap', type=Path, required=True)
    parser.add_argument('--b-pcap', type=Path, required=True)
    parser.add_argument('--winner', choices=('A', 'B'), required=True)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    result = {'suite': 'ksip-real-prack-fork-downstream', 'ok': False, 'winner': args.winner}
    try:
        result.update(audit(args.a_pcap, args.b_pcap, args.winner))
        result['ok'] = True
    except Exception as error:
        result.update(error_type=type(error).__name__, error=str(error)[:1024])
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(result, sort_keys=True), flush=True)
    return 0 if result['ok'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
