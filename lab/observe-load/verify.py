"""Verify benchmark result invariants without treating TCP writes as receipt."""
import json
import re
import sys
from pathlib import Path

root = Path('/lab/out')
failed = []
paths = sorted(root.glob((sys.argv[1] if len(sys.argv) > 1 else '*') + '.json'))
for path in paths:
    d = json.loads(path.read_text())
    m = d.get('measured_metrics', d['metrics_before_reload'])
    offered = int(d['command'][d['command'].index('-m') + 1])
    checks = {
        'sipp': d['exit_code'] == 0,
        'rtt': d['rtt_count'] == offered,
        'admission conservation': m['attempted'] == sum(m[k] for k in
            ('filtered', 'invalid', 'oversize', 'quota', 'busy', 'admitted')),
        'completion conservation': m['admitted'] == sum(m[k] for k in
            ('sent', 'expired', 'unavailable', 'uncertain', 'revoked', 'retained')),
        'queue bound': d['peak_queue_bytes'] <= 131072,
        'receiver': not d['receiver_errors'],
    }
    log = path.with_suffix('.uac.log').read_text()
    for label, expected in (('Successful call', offered), ('Failed call', 0)):
        matches = re.findall(r'^\s*' + label + r'\s*\|\s*\d+\s*\|\s*(\d+)', log, re.MULTILINE)
        checks[label] = bool(matches) and int(matches[-1]) == expected
    if d['mode'] == 'disabled':
        checks['disabled fast path'] = m['attempted'] == 0
    if d['mode'] in ('healthy', 'sample'):
        checks['received frames'] = d.get('measured_receiver_frames', d['receiver_frames']) == m['sent']
        if 'call_frame_histogram' in d:
            checks['call coherence'] = (d['missing_call_id'] == 0 and
                                        set(d['call_frame_histogram']) == {'11'} and
                                        d['captured_calls'] == sum(d['call_frame_histogram'].values()))
    if d['mode'] == 'healthy':
        checks['reload and IDs'] = m['reloads'] == 3 and set(d.get('measured_receiver_ids', d['receiver_ids'])) == {'1001', '1002'}
    if d.get('warmup_calls'):
        checks['measured duration'] = d['seconds'] >= 60
    if d.get('recovery'):
        r = d['recovery']
        checks['recovery'] = r['exit_code'] == 0 and r['frames'] > 0 and r['sent_delta'] > 0
    errors = [name for name, passed in checks.items() if not passed]
    print(path.name, 'FAIL ' + ', '.join(errors) if errors else 'PASS')
    failed += errors
if not paths:
    failed.append('no results')
sys.exit(bool(failed))
