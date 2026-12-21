"""Bounded synthetic route adapters; private lab only, no guest-selected SQL or URLs."""
import json
from contextlib import closing
import os
import re
import socket
import socketserver
import threading
import time
from pathlib import Path

KIND = os.environ['ADAPTER_KIND']
if KIND not in ('rest', 'postgres', 'mariadb'):
    raise SystemExit('invalid adapter kind')
LOCK = threading.Lock()
COUNTS = {'total': 0, 'by_user': {}, 'db_completed': 0, 'db_by_user': {}, 'db_denied': 0, 'db_failure': 0}


def connect():
    password = Path('/run/lab-secret/secret').read_text(encoding='ascii').strip()
    if KIND == 'postgres':
        import psycopg2
        return psycopg2.connect(host='postgres', port=5432, dbname='ksip', user='labreader',
                                password=password, connect_timeout=1, options='-c statement_timeout=1000')
    import pymysql
    return pymysql.connect(host='mariadb', port=3306, database='ksip', user='labreader', password=password,
                           connect_timeout=1, read_timeout=2, write_timeout=1, autocommit=True)


def health():
    if KIND == 'rest':
        return True
    try:
        with closing(connect()) as connection:
            with connection.cursor() as cursor:
                cursor.execute('SELECT 1')
                return cursor.fetchone()[0] == 1
    except Exception:
        return False


def route(user):
    with LOCK:
        COUNTS['total'] += 1
        COUNTS['by_user'][user] = COUNTS['by_user'].get(user, 0) + 1
    if KIND == 'rest':
        if user == '106': time.sleep(1.2)
        if user == '107': time.sleep(2.7)
        if user == '108': return 503, b'unavailable'
        return 200, b'allow' if user in ('100', '106', '107') else b'deny'
    try:
        with closing(connect()) as connection:
            with connection.cursor() as cursor:
                cursor.execute('SELECT decision FROM routes WHERE extension = %s', (user,))
                row = cursor.fetchone()
        decision = row[0] if row else 'deny'
        if decision not in ('allow', 'deny'):
            raise ValueError('invalid stored decision')
        with LOCK:
            COUNTS['db_completed'] += 1
            COUNTS['db_by_user'][user] = COUNTS['db_by_user'].get(user, 0) + 1
            COUNTS['db_denied'] += int(decision == 'deny')
        return 200, decision.encode('ascii')
    except Exception:
        with LOCK: COUNTS['db_failure'] += 1
        return 503, b'unavailable'


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(2)
        data = bytearray()
        try:
            while b'\r\n\r\n' not in data:
                chunk = self.request.recv(512)
                if not chunk: return
                data.extend(chunk)
                if len(data) > 2048: return
            head, tail = bytes(data).split(b'\r\n\r\n', 1)
            if tail: return
            lines = head.decode('ascii').split('\r\n')
            if len(lines) > 32 or any(len(line) > 256 for line in lines): return
            parts = lines[0].split(' ')
            if len(parts) != 3 or parts[0] != 'GET' or parts[2] != 'HTTP/1.1': return
            headers = {}
            for line in lines[1:]:
                name, value = line.split(':', 1)
                key = name.strip().lower()
                if not key or key in headers: return
                headers[key] = value.strip()
            if headers.get('content-length', '0') != '0' or 'transfer-encoding' in headers: return
            path = parts[1]
            if path == '/health': status, body = (200, b'ok') if health() else (503, b'unavailable')
            elif path == '/metrics':
                with LOCK: body = json.dumps(COUNTS, sort_keys=True, separators=(',', ':')).encode('ascii')
                status = 200
            elif re.fullmatch(r'/route/[0-9]{3}', path): status, body = route(path[7:])
            else: status, body = 404, b'not-found'
            reason = {200: 'OK', 404: 'Not Found', 503: 'Service Unavailable'}[status]
            response = (f'HTTP/1.1 {status} {reason}\r\nContent-Type: text/plain\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n').encode('ascii') + body
            self.request.sendall(response)
        except (OSError, ValueError, UnicodeError):
            return


class Server(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True
    slots = threading.BoundedSemaphore(16)
    def process_request(self, request, address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try: super().process_request(request, address)
        except Exception:
            self.slots.release()
            raise
    def process_request_thread(self, request, address):
        try: super().process_request_thread(request, address)
        finally: self.slots.release()


if __name__ == '__main__':
    with Server(('0.0.0.0', 8080), Handler) as server:
        server.serve_forever(poll_interval=.1)
