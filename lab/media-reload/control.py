"""Publish phase barriers only after the shell has observed real audit lines."""
import hashlib
import json
import os
import re
import sys
import time
from pathlib import Path

out = Path('/artifacts')
action = sys.argv[1]
if action == 'initial':
    value = {'phase': 'initial', 'generation': 1,
             'component_sha256': hashlib.sha256(Path('/deploy/router.wasm').read_bytes()).hexdigest()}
    name = 'initial-generation'
elif action == 'marker':
    phase, generation = sys.argv[2], int(sys.argv[3])
    modes = {'denial': 'v2', 'rejection': 'invalid', 'rollback': 'rollback', 'retirement-2': 'rollback'}
    mode = modes[phase]
    value = json.loads((out / f'candidate-{mode}.json').read_text(encoding='utf-8'))
    audit = (out / f'{phase}-audit.log').read_text(encoding='utf-8').strip()
    if phase == 'retirement-2':
        assert generation == value['candidate_generation'] == 3
        assert re.search(r'Routing generation retired.*generation[=: ]+2([^0-9]|$)', audit), audit
    elif phase == 'rejection':
        assert generation == 2 and 'Routing generation rejected' in audit
    else:
        assert 'Routing generation activated' in audit
        assert re.search(r'generation[=: ]+' + str(generation) + r'([^0-9]|$)', audit), audit
        assert generation == value['candidate_generation']
    value.update({'phase': phase, 'generation': generation, 'audit_event': audit,
                  'observed_epoch_seconds': time.time()})
    name = phase + '-applied'
else:
    raise SystemExit('expected initial or marker PHASE GENERATION')
temporary = out / f'{name}.next'
temporary.write_text(json.dumps(value, indent=2) + '\n', encoding='utf-8')
temporary.chmod(0o644)
os.replace(temporary, out / f'{name}.json')
print(f'published {name}.json', flush=True)
