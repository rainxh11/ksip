"""Verify benchmark result invariants without treating TCP writes as receipt."""
import json
import sys
from pathlib import Path

root = Path('/lab/out')
failed = []
for path in sorted(root.glob('*.json')):
    d = json.loads(path.read_text())
    m = d['metrics_before_reload']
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
    if d['mode'] == 'disabled':
        checks['disabled fast path'] = m['attempted'] == 0
    if d['mode'] in ('healthy', 'sample'):
        checks['received frames'] = d['receiver_frames'] == m['sent']
    if d['mode'] == 'healthy':
        checks['reload and IDs'] = m['reloads'] == 3 and set(d['receiver_ids']) == {'1001', '1002'}
    if d.get('recovery'):
        r = d['recovery']
        checks['recovery'] = r['exit_code'] == 0 and r['frames'] > 0 and r['sent_delta'] > 0
    errors = [name for name, passed in checks.items() if not passed]
    print(path.name, 'FAIL ' + ', '.join(errors) if errors else 'PASS')
    failed += errors
if not list(root.glob('*.json')):
    failed.append('no results')
sys.exit(bool(failed))
