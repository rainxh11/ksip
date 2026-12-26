"""Fail-closed controls for the one explicitly approved migration difference."""
import contextlib
import copy
import io
import json
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import migration_gate as gate
from test_early_cancel_difference import fixture, pcap, sip
from test_observed_cancel_gate import good as observed_fixture


MANDATORY = ('validators', 'reference', 'candidate', 'cancel_gate',
             'ksip_provisional', 'observed_cancel')
SHAPES = {
    'retransmit': [('INVITE', 486)],
    'cancel': [('CANCEL', 200), ('INVITE', 180), ('INVITE', 487)],
    'race': [('CANCEL', 200), ('INVITE', 200), ('BYE', 200)],
    'timeout': [('INVITE', 408)],
}
FAIL = 'FAIL: cancel: different response semantics'
PASS = 'PASS: reference and candidate normalized response traces match'
DIAGNOSTIC = (
    'DIAGNOSED: only the known early-CANCEL 180 difference; unaffected traces 3/3 match; '
    'both CANCEL transactions and KSIP provisional gate passed; '
    'KSIP 180 delay=10.000 ms. '
    'Strict comparison remains FAILED; this diagnostic does not approve or waive it.\n'
)


def outcomes(strict=False):
    return {'approval_id': gate.APPROVAL_ID, **dict.fromkeys(MANDATORY, 0),
            'comparison': 0 if strict else 1,
            'early_cancel_diagnosis': None if strict else 0}


def comparison(strict=False, fail_first=False):
    lines = []
    for name, candidate in SHAPES.items():
        reference = candidate
        if name == 'cancel' and not strict:
            reference = [('CANCEL', 200), ('INVITE', 487)]
        lines.append(f'{name}: reference={reference} candidate={candidate}')
    if strict:
        lines.append(PASS)
    elif fail_first:
        lines.insert(0, FAIL)
    else:
        lines.append(FAIL)
    return '\n'.join(lines) + '\n'


class MigrationDecisionTests(unittest.TestCase):
    def evaluate(self, codes=None, strict_output=None, diagnostic_output=None):
        return gate.evaluate(outcomes() if codes is None else codes,
                             comparison() if strict_output is None else strict_output,
                             DIAGNOSTIC if diagnostic_output is None else diagnostic_output)

    def test_exact_approved_difference_preserves_both_real_transcript_orders(self):
        for first in (False, True):
            with self.subTest(fail_first=first):
                self.assertEqual(self.evaluate(strict_output=comparison(fail_first=first)),
                                 'approved-early-cancel')

    def test_true_strict_match_is_reported_separately(self):
        self.assertEqual(self.evaluate(outcomes(strict=True), comparison(strict=True), ''),
                         'strict-match')

    def test_every_mandatory_gate_requires_exact_integer_zero(self):
        for key in MANDATORY:
            for invalid in (1, -1, 2, 125, 130, None, '0', False, True, 0.0):
                with self.subTest(gate=key, value=invalid):
                    codes = outcomes()
                    codes[key] = invalid
                    with self.assertRaises(ValueError):
                        self.evaluate(codes)

    def test_every_required_field_must_exist_and_unknown_fields_fail(self):
        for key in outcomes():
            with self.subTest(missing=key):
                codes = outcomes()
                del codes[key]
                with self.assertRaises(ValueError):
                    self.evaluate(codes)
        for incomplete in ({}, None, [], 'all gates passed'):
            with self.subTest(incomplete=incomplete):
                with self.assertRaises(ValueError):
                    gate.evaluate(incomplete, comparison(), DIAGNOSTIC)
        codes = outcomes()
        codes['uncontrolled_failure'] = 0
        with self.assertRaises(ValueError):
            self.evaluate(codes)

    def test_explicit_exact_approval_is_required_even_for_strict_match(self):
        for approval in ('', None, False, 'approved', gate.APPROVAL_ID.lower(),
                         gate.APPROVAL_ID + '-other-difference'):
            for strict in (False, True):
                with self.subTest(approval=approval, strict=strict):
                    codes = outcomes(strict)
                    codes['approval_id'] = approval
                    with self.assertRaises(ValueError):
                        self.evaluate(codes, comparison(strict), '' if strict else DIAGNOSTIC)

    def test_comparator_crash_signal_skipped_and_invalid_types_fail(self):
        for invalid in (-1, 2, 125, 130, None, '1', True, False, 1.0):
            with self.subTest(value=invalid):
                codes = outcomes()
                codes['comparison'] = invalid
                with self.assertRaises(ValueError):
                    self.evaluate(codes)

    def test_diagnosis_is_required_only_for_approved_difference(self):
        for invalid in (None, 1, -1, 125, '0', False, True, 0.0):
            with self.subTest(diagnosis=invalid):
                codes = outcomes()
                codes['early_cancel_diagnosis'] = invalid
                with self.assertRaises(ValueError):
                    self.evaluate(codes)
        codes = outcomes(strict=True)
        codes['early_cancel_diagnosis'] = 0
        with self.assertRaises(ValueError):
            self.evaluate(codes, comparison(strict=True), '')
        with self.assertRaises(ValueError):
            self.evaluate(outcomes(strict=True), comparison(strict=True), DIAGNOSTIC)

    def test_empty_or_uncontrolled_comparison_output_fails(self):
        for text in ('', 'PASS\n', 'Traceback: comparator crashed\n',
                     comparison() + 'unexpected diagnostic\n', comparison() * 2,
                     comparison().replace(FAIL, 'FAIL: cancel: missing ACK'),
                     comparison().replace(FAIL + '\n', ''),
                     comparison().replace('timeout:', 'unrecognized:')):
            with self.subTest(output=text):
                with self.assertRaises(ValueError):
                    self.evaluate(strict_output=text)
        with self.assertRaises(ValueError):
            gate.evaluate(outcomes(), None, DIAGNOSTIC)

    def test_other_semantics_and_other_180_differences_cannot_be_approved(self):
        for old, new in (("('INVITE', 486)", "('INVITE', 503)"),
                         ("('INVITE', 408)", "('INVITE', 504)"),
                         ("('BYE', 200)", "('BYE', 481)"),
                         ("('INVITE', 180)", "('INVITE', 183)"),
                         ("('INVITE', 487)", "('INVITE', 200)")):
            with self.subTest(mutation=(old, new)):
                with self.assertRaises(ValueError):
                    self.evaluate(strict_output=comparison().replace(old, new))
        lines = comparison().splitlines()
        for altered in (lines[::-1], lines[:1] + [FAIL] + lines[1:-1],
                        lines + ['FAIL: timeout: different response semantics']):
            with self.subTest(lines=altered):
                with self.assertRaises(ValueError):
                    self.evaluate(strict_output='\n'.join(altered) + '\n')

    def test_comparator_exit_and_transcript_must_agree(self):
        with self.assertRaises(ValueError):
            self.evaluate(outcomes(strict=True), comparison(), '')
        with self.assertRaises(ValueError):
            self.evaluate(strict_output=comparison(strict=True))

    def test_missing_changed_or_appended_diagnostic_is_not_approval(self):
        for text in ('', 'DIAGNOSED\n', None, DIAGNOSTIC * 2,
                     DIAGNOSTIC.replace('Strict comparison remains FAILED', 'Strict comparison PASSED'),
                     DIAGNOSTIC.replace('unaffected traces 3/3 match', 'unaffected traces 2/3 match'),
                     DIAGNOSTIC + 'Traceback: capture parser crashed\n'):
            with self.subTest(diagnostic=text):
                with self.assertRaises(ValueError):
                    gate.evaluate(outcomes(), comparison(), text)


class MigrationEvidenceTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.data = {side: fixture(side) for side in ('kamailio', 'ksip')}
        self.write_evidence()

    def write_evidence(self, strict=False):
        repo = Path(__file__).resolve().parents[2]
        for relative in gate.BASELINE_HASHES:
            destination = self.root / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(repo / relative, destination)
        (self.root / 'reference-package.txt').write_text('6.0.1-1+deb13u2\n', encoding='ascii')
        shutil.copyfile(repo / 'lab/reference/kamailio.cfg', self.root / 'reference-config.cfg')
        (self.root / 'migration-input.json').write_text(json.dumps(outcomes(strict)), encoding='ascii')
        (self.root / 'compare.log').write_text(comparison(strict), encoding='ascii')
        (self.root / 'early-cancel-diagnosis.log').write_text('' if strict else DIAGNOSTIC,
                                                           encoding='ascii')
        for side in ('kamailio', 'ksip'):
            directory = self.root / side
            directory.mkdir(exist_ok=True)
            data = copy.deepcopy(self.data[side])
            if strict and side == 'kamailio':
                data['client'].insert(4, (1.51, gate.early_cancel_difference.PROXY,
                                         gate.early_cancel_difference.CALLER,
                                         sip('INVITE', 180, call='kamailio-cancel')))
            observed_client, observed_peer, observed_responses = observed_fixture()

            def rename(text):
                return (text.replace('Call-ID: observed', f'Call-ID: {side}-observed')
                        .replace('z9hG4bK-peer', 'z9hG4bK-observed-peer'))

            for leg, rows in (('client', observed_client), ('upstream', observed_peer)):
                data[leg].extend((t + 10, src, dst, rename(text)) for t, src, dst, text in rows)
                (directory / f'{leg}.pcap').write_bytes(pcap(data[leg]))
            early_responses = [text for _, src, _, text in data['client']
                               if src == gate.early_cancel_difference.PROXY
                               and f'Call-ID: {side}-cancel\r\n' in text]
            (directory / 'cancel-client.log').write_bytes('\n---\n'.join(early_responses).encode('ascii'))
            for name, expected in SHAPES.items():
                if name != 'cancel':
                    texts = [sip(method, status, call=f'{side}-{name}') for method, status in expected]
                    (directory / f'{name}-client.log').write_bytes('\n---\n'.join(texts).encode('ascii'))
            results = [{'name': name, 'seconds': 1, 'error': None}
                       for name in ('ready', *SHAPES)]
            (directory / 'results.json').write_text(json.dumps(results), encoding='ascii')
            (directory / 'cancel-observed-client.log').write_bytes(
                '\n---\n'.join(map(rename, observed_responses)).encode('ascii'))
            (directory / 'cancel-observed-result.json').write_text(
                json.dumps({'name': 'cancel-observed', 'seconds': 1, 'error': None}), encoding='ascii')

    def invoke(self):
        output, error = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(error):
            code = gate.main([str(self.root)])
        return code, output.getvalue(), error.getvalue()

    def rejected(self):
        code, output, error = self.invoke()
        self.assertNotEqual(code, 0, output + error)
        self.assertNotIn('migration_acceptance=PASS', output)

    def test_exact_approved_difference_runs_real_independent_capture_checks(self):
        with patch.object(gate.early_cancel_difference, 'diagnose',
                          wraps=gate.early_cancel_difference.diagnose) as diagnosis, \
                patch.object(gate.cancel_gate, 'main', wraps=gate.cancel_gate.main) as cancel, \
                patch.object(gate.provisional_gate, 'main', wraps=gate.provisional_gate.main) as provisional, \
                patch.object(gate.observed_cancel_gate, 'main', wraps=gate.observed_cancel_gate.main) as observed:
            code, output, error = self.invoke()
        self.assertEqual(code, 0, output + error)
        self.assertEqual((diagnosis.call_count, cancel.call_count,
                          provisional.call_count, observed.call_count), (1, 1, 1, 1))
        self.assertIn('approved-early-cancel', output)
        self.assertIn('strict_comparison=FAIL exit=1', output)

    def test_strict_match_is_not_labeled_as_approved_difference(self):
        self.write_evidence(strict=True)
        with patch.object(gate.early_cancel_difference, 'diagnose') as diagnosis:
            code, output, error = self.invoke()
        self.assertEqual(code, 0, output + error)
        diagnosis.assert_not_called()
        self.assertIn('strict-match', output)
        self.assertIn('strict_comparison=PASS exit=0', output)
        self.assertNotIn('approved-early-cancel', output)

    def test_forged_strict_match_cannot_hide_the_real_180_difference(self):
        (self.root / 'migration-input.json').write_text(json.dumps(outcomes(strict=True)),
                                                      encoding='ascii')
        (self.root / 'compare.log').write_text(comparison(strict=True), encoding='ascii')
        (self.root / 'early-cancel-diagnosis.log').write_text('', encoding='ascii')
        self.rejected()

    def test_diagnosis_log_cannot_forge_the_captured_forwarding_delay(self):
        for delay in ('11.000', '501.000', 'nan', '-1.000'):
            with self.subTest(delay=delay):
                (self.root / 'early-cancel-diagnosis.log').write_text(
                    DIAGNOSTIC.replace('10.000', delay), encoding='ascii')
                self.rejected()

    def test_well_formed_forwarded_180_with_changed_identity_is_not_approved(self):
        timestamp, source, destination, text = self.data['ksip']['client'][4]
        self.data['ksip']['client'][4] = (timestamp, source, destination,
                                         text.replace('tag=remote', 'tag=forged'))
        self.write_evidence()
        self.rejected()

    def test_incomplete_cli_inputs_fail_by_default(self):
        for name in ('migration-input.json', 'compare.log', 'early-cancel-diagnosis.log',
                     'reference-package.txt', 'reference-config.cfg',
                     'kamailio/results.json', 'ksip/results.json',
                     'kamailio/client.pcap', 'ksip/upstream.pcap',
                     'ksip/cancel-observed-result.json'):
            with self.subTest(missing=name):
                self.write_evidence()
                (self.root / name).unlink()
                self.rejected()

    def test_empty_or_forged_capture_cannot_be_replaced_by_passing_logs(self):
        for side in ('kamailio', 'ksip'):
            for leg in ('client', 'upstream'):
                for forged in (b'', b'PASS all captures verified\n', b'\xd4\xc3\xb2\xa1'):
                    with self.subTest(side=side, leg=leg, forged=forged):
                        self.write_evidence()
                        (self.root / side / f'{leg}.pcap').write_bytes(forged)
                        self.rejected()

    def test_independent_validator_rejection_cannot_pass(self):
        for module, function in ((gate.cancel_gate, 'main'), (gate.provisional_gate, 'main'),
                                 (gate.observed_cancel_gate, 'main'),
                                 (gate.early_cancel_difference, 'diagnose')):
            with self.subTest(validator=module.__name__):
                with patch.object(module, function, side_effect=ValueError('wire evidence rejected')):
                    self.rejected()

    def test_uncontrolled_validator_exception_cannot_issue_acceptance(self):
        for module, function in ((gate.cancel_gate, 'main'), (gate.provisional_gate, 'main'),
                                 (gate.observed_cancel_gate, 'main'),
                                 (gate.early_cancel_difference, 'diagnose')):
            with self.subTest(validator=module.__name__):
                output, error = io.StringIO(), io.StringIO()
                with patch.object(module, function, side_effect=RuntimeError('validator crashed')), \
                        contextlib.redirect_stdout(output), contextlib.redirect_stderr(error):
                    try:
                        code = gate.main([str(self.root)])
                    except RuntimeError:
                        pass
                    else:
                        self.assertNotEqual(code, 0)
                self.assertNotIn('migration_acceptance=PASS', output.getvalue())

    def test_forged_results_and_unrelated_wire_changes_fail(self):
        for side in ('kamailio', 'ksip'):
            for mutation in ('missing-result', 'failed-result', 'unrelated-timeout', 'forged-observed'):
                with self.subTest(side=side, mutation=mutation):
                    self.write_evidence()
                    if mutation in ('missing-result', 'failed-result'):
                        path = self.root / side / 'results.json'
                        rows = json.loads(path.read_text())
                        if mutation == 'missing-result':
                            rows.pop()
                        else:
                            rows[-1]['error'] = 'uncontrolled peer failure'
                        path.write_text(json.dumps(rows), encoding='ascii')
                    elif mutation == 'unrelated-timeout':
                        (self.root / side / 'timeout-client.log').write_text(
                            sip('INVITE', 503, call=f'{side}-timeout'), encoding='ascii', newline='')
                    else:
                        (self.root / side / 'cancel-observed-result.json').write_text(
                            '{"name":"cancel-observed","error":"peer failed"}', encoding='ascii')
                    self.rejected()

    def test_changed_reference_version_config_or_frozen_fixture_fails(self):
        for relative in ('reference-package.txt', 'reference-config.cfg', *gate.BASELINE_HASHES):
            with self.subTest(input=relative):
                self.write_evidence()
                path = self.root / relative
                path.write_bytes(path.read_bytes() + b'\nchanged input\n')
                self.rejected()

    def test_invalid_approval_status_json_and_wrong_cli_usage_fail(self):
        for content in ('', '{}', 'null', '[]', '{"approval_id":"forged"}',
                        json.dumps({**outcomes(), 'candidate': False}),
                        json.dumps(outcomes())[:-1] + ',"candidate":1,"candidate":0}'):
            with self.subTest(content=content):
                self.write_evidence()
                (self.root / 'migration-input.json').write_text(content, encoding='ascii')
                self.rejected()
        with contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
            self.assertNotEqual(gate.main([]), 0)
            self.assertNotEqual(gate.main([str(self.root), 'extra']), 0)


if __name__ == '__main__':
    unittest.main()
