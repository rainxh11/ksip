"""Bounded SIPp UAC acceptance against the shared real Asterisk PRACK lab."""
import csv
import json
import re
import socket
import subprocess
import time
import traceback
import xml.etree.ElementTree as ET
from pathlib import Path


OUT = Path('/artifacts')
SERVER = ('172.29.107.10', 5060)
SOURCE = ('172.29.107.20', 5061)
ROUTE = '<sip:172.29.107.10:5060;lr>'
CALLS = 8
CHECKS = []
DETAILS = {}


def checked(name, operation):
    started = time.monotonic()
    item = {'name': name}
    CHECKS.append(item)
    try:
        result = operation()
    except Exception:
        item['error'] = traceback.format_exc()
        raise
    else:
        item['error'] = None
        print(f'PASS {name}', flush=True)
        return result
    finally:
        item['seconds'] = round(time.monotonic() - started, 3)


def readiness():
    deadline = time.monotonic() + 20
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(SOURCE)
        sock.settimeout(.25)
        packet = (
            f'OPTIONS sip:health@localhost SIP/2.0\r\n'
            f'Via: SIP/2.0/UDP {SOURCE[0]}:{SOURCE[1]};branch=z9hG4bK-prack-sipp-health;rport\r\n'
            'From: <sip:health@localhost>;tag=prack-sipp-health\r\n'
            'To: <sip:health@localhost>\r\nCall-ID: prack-sipp-readiness\r\n'
            'CSeq: 1 OPTIONS\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n'
        ).encode('ascii')
        while time.monotonic() < deadline:
            sock.sendto(packet, SERVER)
            try:
                response, peer = sock.recvfrom(16384)
            except OSError:
                continue
            if (peer == SERVER and response.startswith(b'SIP/2.0 200 ')
                    and b'Call-ID: prack-sipp-readiness\r\n' in response
                    and b'CSeq: 1 OPTIONS\r\n' in response):
                return
    raise AssertionError('KSIP OPTIONS readiness exceeded 20 seconds')


def run_sipp():
    command = [
        'sipp', f'{SERVER[0]}:{SERVER[1]}', '-i', SOURCE[0], '-p', str(SOURCE[1]),
        '-t', 'u1', '-sf', '/lab/uac.xml', '-m', str(CALLS), '-l', str(CALLS),
        '-r', '20', '-rp', '1000', '-timeout', '25s', '-timeout_error', '-nostdin',
        '-trace_stat', '-stf', str(OUT / 'statistics.csv'), '-fd', '1',
        '-trace_msg', '-message_file', str(OUT / 'messages.log'),
        '-trace_err', '-error_file', str(OUT / 'errors.log'),
        '-trace_logs', '-log_file', str(OUT / 'labels.log'),
    ]
    (OUT / 'command.json').write_text(json.dumps(command, indent=2) + '\n')
    with (OUT / 'sipp.log').open('w', encoding='utf-8') as log:
        run = subprocess.run(command, stdout=log, stderr=subprocess.STDOUT,
                             timeout=35, check=False)
    assert run.returncode == 0, f'SIPp exit {run.returncode}; see sipp.log and errors.log'


def statistics():
    with (OUT / 'statistics.csv').open(encoding='utf-8', newline='') as source:
        rows = list(csv.DictReader(source, delimiter=';'))
    assert rows, 'SIPp did not write statistics'
    final = rows[-1]
    expected = {'TotalCallCreated': CALLS, 'OutgoingCall(C)': CALLS,
                'SuccessfulCall(C)': CALLS, 'FailedCall(C)': 0, 'CurrentCall': 0}
    for name, value in expected.items():
        assert int(final[name]) == value, (name, final[name], value)
    for name, value in final.items():
        if name and name.startswith('Failed') and name.endswith('(C)'):
            assert int(value) == 0, (name, value)
    DETAILS['statistics'] = expected


def packets():
    path = OUT / 'messages.log'
    assert path.stat().st_size <= 4 * 1024 * 1024, 'SIP trace exceeded 4 MiB'
    content = path.read_text(encoding='utf-8').replace('\r\n', '\n')
    found = []
    for block in re.split(r'(?m)^-{10,} ', content):
        start = re.search(r'(?m)^(?:INVITE |PRACK |ACK |BYE |SIP/2\.0 )', block)
        if not start:
            continue
        sent = 'UDP message sent' in block
        received = 'UDP message received' in block
        assert sent != received, 'missing or ambiguous SIPp packet direction'
        head = block[start.start():].split('\n\n', 1)[0]
        lines = head.splitlines()
        headers = []
        for line in lines[1:]:
            name, value = line.split(':', 1)
            headers.append((name.lower(), value.strip()))
        found.append({'direction': 'sent' if sent else 'received',
                      'line': lines[0], 'headers': headers})
    assert 0 < len(found) <= 512, f'unexpected SIP message count {len(found)}'
    return found


def values(packet, name):
    return [value for key, value in packet['headers'] if key == name.lower()]


def field(packet, name):
    found = values(packet, name)
    assert len(found) == 1, (name, found)
    return found[0]


def target(packet):
    match = re.fullmatch(r'<([^>]+)>(?:;.*)?', field(packet, 'Contact'))
    assert match, 'missing unambiguous dialog Contact'
    return match.group(1)


def dialog(call, all_packets):
    rows = [(index, packet) for index, packet in enumerate(all_packets)
            if field(packet, 'Call-ID') == call]
    wanted = [
        ('sent', 'INVITE ', '1 INVITE'), ('received', 'SIP/2.0 180 ', '1 INVITE'),
        ('sent', 'PRACK ', '2 PRACK'), ('received', 'SIP/2.0 200 ', '2 PRACK'),
        ('received', 'SIP/2.0 200 ', '1 INVITE'), ('sent', 'ACK ', '1 ACK'),
        ('sent', 'BYE ', '3 BYE'), ('received', 'SIP/2.0 200 ', '3 BYE'),
    ]
    events = []
    for direction, first, cseq in wanted:
        matches = [(index, packet) for index, packet in rows
                   if packet['direction'] == direction and packet['line'].startswith(first)
                   and field(packet, 'CSeq') == cseq]
        assert matches, (call, direction, first, cseq)
        events.append(matches[0])
        if direction == 'sent':
            branches = {field(packet, 'Via').split(';branch=', 1)[1].split(';', 1)[0]
                        for _, packet in matches}
            assert len(branches) == 1, (call, cseq, branches)
    positions = [index for index, _ in events]
    assert positions == sorted(set(positions)), (call, 'signaling order', positions)
    invite, ringing, prack, prack_ok, final, ack, bye, bye_ok = [p for _, p in events]
    assert re.fullmatch(r'[1-9][0-9]*', field(ringing, 'RSeq')), 'invalid RSeq'
    assert '100rel' in [token.strip().lower() for token in field(ringing, 'Require').split(',')]
    assert field(prack, 'RAck') == f"{field(ringing, 'RSeq')} {field(ringing, 'CSeq')}"
    assert values(ringing, 'Record-Route') == [ROUTE], 'missing local early route'
    assert values(final, 'Record-Route') == [ROUTE], 'missing local confirmed route'
    early_to = field(ringing, 'To')
    assert ';tag=' in early_to and field(final, 'To') == early_to
    for packet in (prack, prack_ok, final, ack, bye, bye_ok):
        assert field(packet, 'From') == field(invite, 'From'), 'From identity changed'
        assert field(packet, 'To') == early_to, 'dialog To identity changed'
    for packet in (prack, ack, bye):
        assert values(packet, 'Route') == [ROUTE], 'request bypassed learned local route'
    assert prack['line'] == f'PRACK {target(ringing)} SIP/2.0'
    assert ack['line'] == f'ACK {target(final)} SIP/2.0'
    assert bye['line'] == f'BYE {target(final)} SIP/2.0'
    return {'call_id': call, 'rseq': field(ringing, 'RSeq'), 'rack': field(prack, 'RAck'),
            'events': [f'{direction} {cseq}' for direction, _, cseq in wanted]}


def labels(calls):
    content = (OUT / 'labels.log').read_text(encoding='utf-8')
    actual = re.findall(r'label=(\S+) call=(\S+)', content)
    expected = ['RELIABLE_180', 'PRACK_200', 'INVITE_200', 'BYE_200']
    assert len(actual) == CALLS * len(expected), 'missing or additional scenario labels'
    assert {call for _, call in actual} == set(calls), 'label Call-ID mismatch'
    for call in calls:
        assert [label for label, owner in actual if owner == call] == expected, call


def concurrency(all_packets):
    active = set()
    completed = set()
    peak = 0
    for packet in all_packets:
        call = field(packet, 'Call-ID')
        if packet['direction'] == 'sent' and packet['line'].startswith('INVITE '):
            assert call not in completed, 'call restarted after teardown'
            active.add(call)
        elif (packet['direction'] == 'received' and packet['line'].startswith('SIP/2.0 200 ')
              and field(packet, 'CSeq') == '3 BYE'):
            active.discard(call)
            completed.add(call)
        peak = max(peak, len(active))
    assert peak == CALLS and not active and len(completed) == CALLS, (peak, active, completed)
    DETAILS['peak_simultaneous_calls'] = peak


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    assert not (OUT / 'results.json').exists(), 'refusing to reuse existing SIPp evidence'
    failure = None
    try:
        checked('KSIP OPTIONS readiness', readiness)
        checked('real SIPp UAC process', run_sipp)
        checked('exact SIPp cumulative success and failure counts', statistics)
        all_packets = checked('bounded SIPp message trace', packets)
        calls = sorted({field(packet, 'Call-ID') for packet in all_packets})
        assert len(calls) == CALLS, f'expected {CALLS} independent Call-IDs, got {len(calls)}'
        DETAILS['dialogs'] = [checked(f'complete PRACK dialog {call}',
                                     lambda call=call: dialog(call, all_packets)) for call in calls]
        checked('exact scenario labels for every dialog', lambda: labels(calls))
        checked('eight overlapping calls and complete teardown', lambda: concurrency(all_packets))
    except Exception:
        failure = traceback.format_exc()
        print(f'FAIL {failure}', flush=True)
    result = {'status': 'failed' if failure else 'passed', 'expected_calls': CALLS,
              'checks': CHECKS, 'details': DETAILS, 'error': failure}
    (OUT / 'results.json').write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8')
    suite = ET.Element('testsuite', name='ksip-prack-sipp', tests=str(len(CHECKS)),
                       failures=str(max(sum(bool(item['error']) for item in CHECKS), int(bool(failure)))))
    for item in CHECKS:
        case = ET.SubElement(suite, 'testcase', name=item['name'], time=str(item['seconds']))
        if item['error']:
            ET.SubElement(case, 'failure', message='acceptance failed').text = item['error']
    if failure and not any(item['error'] for item in CHECKS):
        ET.SubElement(ET.SubElement(suite, 'testcase', name='acceptance completion'),
                      'failure', message='acceptance failed').text = failure
        suite.set('tests', str(len(CHECKS) + 1))
    ET.ElementTree(suite).write(OUT / 'junit.xml', encoding='utf-8', xml_declaration=True)
    if failure:
        raise SystemExit(1)
    print(f'PASS {CALLS}/{CALLS} concurrent real SIPp PRACK dialogs; no active calls', flush=True)


if __name__ == '__main__':
    main()
