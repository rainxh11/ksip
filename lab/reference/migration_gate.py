"""Apply one explicitly approved migration difference; retain the raw strict result."""
import hashlib
import json
import re
import struct
import sys
from pathlib import Path

import cancel_gate
import early_cancel_difference
import observed_cancel_gate
import provisional_gate

APPROVAL_ID = 'KSIP-MIGRATION-EARLY-CANCEL-180-2026-12-26'
REFERENCE_PACKAGE = '6.0.1-1+deb13u2'
# SHA-256 of reviewed source bytes with CRLF normalized to LF only.
BASELINE_HASHES = {
    'lab/reference/compose.yml': 'e1b895b56b4223a2a83bc3dd5fa7ec48b742783ca39abdaedbe23f7d64a4057b',
    'lab/reference/reference.override.yml': 'b73f224ca93e14b1ec1e2c5b36eee1189ce053f7ffe202f91b1e7e1e33e78a60',
    'lab/reference/Dockerfile': '1bd7beaf7881788b1461dc5c6b7de81fe301ac08be16bb643174bb7813916d51',
    'lab/reference/kamailio.cfg': '422ae0eeccac9d1f0b164689406fc6cb8cc3a3eff0c741b7820ded0b915f4625',
    'lab/reference/compare.py': '4e07f665e5b5862d36c4f75fc96be4248893e77a08255218eb86556bcdfec9d8',
    'lab/reference/cancel.xml': '78a1ad9481f60550462c352c2c96cc3850cd398ef26c5621f6e0790331be850c',
    'lab/reference/probe.Dockerfile': 'fa5949abec1ce83bdde03a0794cd07a5598315b1abd86281fa6a6d441c7d7ba2',
    'lab/reference/probe.sh': 'ba8aca4fbb89c4456e0092b47f809be824126e38fd203d530022cc0cdee20254',
    'lab/reference/early_cancel_difference.py': '7aeaebde153ea30e18910f50270a7143064568ccff8ec1d5b6f414017c321b3c',
    'lab/reference/cancel_gate.py': '519f5e912ddcf129142c63c7ad022b70d62a6424230c93ce40d7abb30d3a723e',
    'lab/reference/provisional_gate.py': 'f8a6fb651487730360a3b656dbd5df8c4cd0ab964915501bf66396a5186c99ab',
    'lab/reference/observed_cancel.py': '0f21f81c21029e6587269b01791a86ea2b0e414bea516f6b6948abb180a12ff4',
    'lab/reference/observed_cancel_gate.py': '9e75b45e9563de868bc2792cb9ee8cb50fa068a2ac639e4d5632d124b8ccc850',
    'lab/faults/probe.py': '60657d13efa44164731929a4c1909c6b94179432bab9747e2ba6a04f5815d314',
    'lab/faults/upstream.py': 'ec8ff01eb18d287002b188595d05b93968ba82907eef5fd80c2838b7b2c48b7a',
    'lab/faults/alternate.py': '67e445fbb01a0769d5f531e5cfbe88f17860beb4cac24b440f0056a7f4ef1fef',
    'lab/faults/server.toml': 'af65120c3b33fa747af1d5db044b906af38f63cec92218e9a030633e3ff17639',
    'lab/faults/retransmit.xml': '59813d3f724f097ef8628398059cc2965e61a7f633beb85f1fb1a78a7304d062',
    'lab/faults/race.xml': 'ab8bfa86b797c235c8df6905bda9b85628b24d1410e67082e672b9a09cf866b1',
    'lab/faults/timeout.xml': '621207f317c7071c80599363a7ec843e64a8c7603d328e4f7917012223229473',
    'lab/faults/cancel.xml': '19ee318e49b10f2e12f88a1951183d522597fdeb5e612c88b388cd1e516def10',
}
MANDATORY = ('validators', 'reference', 'candidate', 'cancel_gate', 'ksip_provisional', 'observed_cancel')
OUTCOME_KEYS = {'approval_id', 'comparison', 'early_cancel_diagnosis', *MANDATORY}
KNOWN_TRACE_LINES = (
    "retransmit: reference=[('INVITE', 486)] candidate=[('INVITE', 486)]",
    "cancel: reference=[('CANCEL', 200), ('INVITE', 487)] candidate=[('CANCEL', 200), ('INVITE', 180), ('INVITE', 487)]",
    "race: reference=[('CANCEL', 200), ('INVITE', 200), ('BYE', 200)] candidate=[('CANCEL', 200), ('INVITE', 200), ('BYE', 200)]",
    "timeout: reference=[('INVITE', 408)] candidate=[('INVITE', 408)]",
)
STRICT_PASS_LINES = (
    KNOWN_TRACE_LINES[0],
    "cancel: reference=[('CANCEL', 200), ('INVITE', 180), ('INVITE', 487)] candidate=[('CANCEL', 200), ('INVITE', 180), ('INVITE', 487)]",
    *KNOWN_TRACE_LINES[2:],
    'PASS: reference and candidate normalized response traces match',
)
STRICT_FAILURE = 'FAIL: cancel: different response semantics'
DIAGNOSTIC = re.compile(
    r'DIAGNOSED: only the known early-CANCEL 180 difference; unaffected traces 3/3 match; '
    r'both CANCEL transactions and KSIP provisional gate passed; '
    r'KSIP 180 delay=([0-9]{1,3}[.][0-9]{3}) ms[.] '
    r'Strict comparison remains FAILED; this diagnostic does not approve or waive it[.]'
)


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def bounded_read(path, limit=65536):
    with path.open('rb') as stream:
        data = stream.read(limit + 1)
    require(len(data) <= limit, f'{path.name}: proof exceeds input bound')
    return data


def transcript_lines(text):
    require(type(text) is str and text.isascii(), 'invalid proof transcript type or encoding')
    text = text.replace('\r\n', '\n')
    require(all(32 <= ord(char) < 127 or char == '\n' for char in text), 'invalid proof transcript framing')
    lines = text.split('\n')
    if lines[-1] == '':
        lines.pop()
    return tuple(lines)


def diagnostic_delay(text):
    lines = transcript_lines(text)
    found = DIAGNOSTIC.fullmatch(lines[0]) if len(lines) == 1 else None
    require(found is not None, 'missing or changed bounded diagnosis output')
    delay = float(found.group(1))
    require(delay <= provisional_gate.MAX_FORWARD_DELAY * 1000, 'diagnosis delay exceeds bound')
    return found.group(1)


def evaluate(outcomes, strict_output, diagnostic_output):
    """Validate process results and exact transcripts without trusting exit 1 alone."""
    require(type(outcomes) is dict and set(outcomes) == OUTCOME_KEYS, 'missing or unexpected outcome fields')
    require(outcomes['approval_id'] == APPROVAL_ID, 'unknown migration approval')
    for name in MANDATORY:
        require(type(outcomes[name]) is int and outcomes[name] == 0, f'{name}: mandatory check failed or skipped')
    comparison = outcomes['comparison']
    require(type(comparison) is int and comparison in (0, 1), 'strict comparison failed unexpectedly or was skipped')
    require(type(strict_output) is str and type(diagnostic_output) is str, 'invalid proof transcript type')
    lines = transcript_lines(strict_output)
    if comparison == 0:
        require(outcomes['early_cancel_diagnosis'] is None and diagnostic_output == '', 'unexpected diagnosis on a strict match')
        require(lines == STRICT_PASS_LINES, 'strict success transcript is incomplete or changed')
        return 'strict-match'
    require(type(outcomes['early_cancel_diagnosis']) is int and outcomes['early_cancel_diagnosis'] == 0,
            'known difference diagnosis failed or was skipped')
    # stderr may precede buffered stdout; no other extra line or ordering is allowed.
    require(lines in ((STRICT_FAILURE, *KNOWN_TRACE_LINES), (*KNOWN_TRACE_LINES, STRICT_FAILURE)),
            'strict failure is not exactly the approved early-CANCEL difference')
    diagnostic_delay(diagnostic_output)
    return 'approved-early-cancel'


def verify_baseline(root):
    require(bounded_read(root / 'reference-package.txt', 128).decode('ascii') == REFERENCE_PACKAGE + '\n',
            'reference package is outside the approved baseline')
    for relative, expected in BASELINE_HASHES.items():
        data = bounded_read(root / relative, 2 * 1024 * 1024).replace(b'\r\n', b'\n')
        require(hashlib.sha256(data).hexdigest() == expected, f'{relative}: reviewed baseline changed')
    config = bounded_read(root / 'reference-config.cfg').replace(b'\r\n', b'\n')
    require(hashlib.sha256(config).hexdigest() == BASELINE_HASHES['lab/reference/kamailio.cfg'],
            'running reference configuration is outside the approved baseline')


def decide(root, outcomes):
    """Reconstruct the retained proof independently before issuing acceptance."""
    strict_output = bounded_read(root / 'compare.log').decode('ascii')
    diagnostic_path = root / 'early-cancel-diagnosis.log'
    diagnostic_output = bounded_read(diagnostic_path).decode('ascii') if diagnostic_path.exists() else ''
    decision = evaluate(outcomes, strict_output, diagnostic_output)
    verify_baseline(root)
    for side in ('kamailio', 'ksip'):
        early_cancel_difference.result_rows(root / side / 'results.json')
        for name, expected in early_cancel_difference.EXPECTED.items():
            messages = early_cancel_difference.read_log(root / side / f'{name}-client.log')
            require(early_cancel_difference.normalized(messages) == expected, f'{side} {name}: unaffected trace changed')
        cancel_expected = [('CANCEL', 200), ('INVITE', 180), ('INVITE', 487)]
        if decision == 'approved-early-cancel' and side == 'kamailio':
            cancel_expected = [('CANCEL', 200), ('INVITE', 487)]
        messages = early_cancel_difference.read_log(root / side / 'cancel-client.log')
        require(early_cancel_difference.normalized(messages) == cancel_expected,
                f'{side} cancel: strict transcript disagrees with response evidence')
        # Bound captures even on the strict-match path before the older gate readers.
        for filename in ('client.pcap', 'upstream.pcap'):
            early_cancel_difference.capture(root / side / filename)
    if decision == 'approved-early-cancel':
        delay = early_cancel_difference.diagnose(root)
        require(diagnostic_delay(diagnostic_output) == f'{delay * 1000:.3f}', 'diagnosis log and captured forwarding delay disagree')
    cancel_gate.main(root)
    provisional_gate.main(root / 'ksip')
    observed_cancel_gate.main(root)
    return decision


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, f'duplicate proof field: {key}')
        result[key] = value
    return result


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    try:
        require(len(argv) == 1, 'usage: migration_gate.py /artifacts')
        root = Path(argv[0])
        outcomes = json.loads(bounded_read(root / 'migration-input.json', 4096), object_pairs_hook=unique_object)
        decision = decide(root, outcomes)
    except (ValueError, OSError, UnicodeError, OverflowError, TypeError, RuntimeError, struct.error) as exc:
        print(f'migration_acceptance=FAIL exit=1 approval={APPROVAL_ID} reason={exc}', file=sys.stderr)
        return 1
    strict = outcomes['comparison']
    print(f'strict_comparison={"PASS" if strict == 0 else "FAIL"} exit={strict}')
    used = APPROVAL_ID if decision == 'approved-early-cancel' else 'not-used'
    print(f'migration_acceptance=PASS exit=0 decision={decision} approval={used}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
