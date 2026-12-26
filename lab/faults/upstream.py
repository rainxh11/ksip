"""Start one bounded, real SIPp UAS scenario at a time on the lab-only network."""
import json
import socket
import subprocess
import time
from pathlib import Path

OUT = Path('/artifacts')
OUT.mkdir(parents=True, exist_ok=True)
SCENARIOS = {'retransmit', 'cancel', 'race', 'timeout'}
if Path('/lab/cancel-observed.xml').is_file():
    SCENARIOS.add('cancel-observed')
process = None
log = None

with socket.socket() as server:
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(('172.29.84.11', 9000))
    server.listen(4)
    while True:
        conn, _ = server.accept()
        with conn:
            conn.settimeout(5)
            request = json.loads(conn.makefile('rb').readline(4096))
            action = request.get('action')
            result = {'ok': True}
            if action == 'start':
                name = request.get('name')
                if name not in SCENARIOS or (process and process.poll() is None):
                    result = {'ok': False, 'error': 'invalid scenario or already running'}
                else:
                    if log:
                        log.close()
                    log = (OUT / f'uas-{name}.log').open('w')
                    process = subprocess.Popen(['sipp', '-i', '172.29.84.11', '-p', '5060', '-sf', f'/lab/{name}.xml',
                                                '-m', '1', '-timeout', '45s', '-timeout_error', '-nostdin',
                                                '-trace_msg', '-message_file', str(OUT / f'uas-{name}-messages.log')],
                                               stdout=log, stderr=subprocess.STDOUT)
                    time.sleep(.4)
                    if process.poll() is not None:
                        result = {'ok': False, 'error': f'SIPp exited {process.returncode} at startup'}
            elif action == 'stop':
                if process:
                    if process.poll() is None:
                        process.terminate()
                        try:
                            process.wait(timeout=3)
                        except subprocess.TimeoutExpired:
                            process.kill()
                            process.wait(timeout=3)
                    result['exit'] = process.returncode
                    process = None
                if log:
                    log.close()
                    log = None
            elif action == 'status':
                result['exit'] = None if process is None else process.poll()
            else:
                result = {'ok': False, 'error': 'unknown action'}
            conn.sendall((json.dumps(result) + '\n').encode())
