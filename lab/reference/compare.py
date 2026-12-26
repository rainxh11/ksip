"""Compare observed UAC response semantics, preserving order but removing duplicates and 100 Trying."""
import json
import re
import sys
from pathlib import Path

root = Path('/artifacts')
scenarios = ('retransmit', 'cancel', 'race', 'timeout')
errors = []
for side in ('kamailio', 'ksip'):
    results = json.loads((root / side / 'results.json').read_text())
    names = {item['name']: item['error'] for item in results}
    for name in ('ready', *scenarios):
        if name not in names or names[name]:
            errors.append(f'{side} {name}: failed or missing')

def semantic_trace(side, scenario):
    text = (root / side / f'{scenario}-client.log').read_text()
    result = []
    for packet in text.split('\n---\n'):
        status = re.search(r'^SIP/2[.]0 (\d{3}) ', packet)
        cseq = re.search(r'(?im)^CSeq:\s*\d+\s+(\w+)', packet)
        if not status or not cseq:
            raise ValueError(f'invalid response in {side} {scenario}')
        event = (cseq.group(1), int(status.group(1)))
        if event[1] != 100 and event not in result:
            result.append(event)
    return result

for name in scenarios:
    left, right = (semantic_trace(side, name) for side in ('kamailio', 'ksip'))
    print(f'{name}: reference={left} candidate={right}')
    if left != right:
        errors.append(f'{name}: different response semantics')
for error in errors:
    print('FAIL:', error, file=sys.stderr)
if errors:
    sys.exit(1)
print('PASS: reference and candidate normalized response traces match')
