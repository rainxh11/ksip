"""Local wake receiver. The test directory and database are private to one run."""
import sqlite3


class Sink:
    def __init__(self, path):
        self.path = path
        with sqlite3.connect(path) as db:
            db.execute('CREATE TABLE events (kind TEXT NOT NULL, call_id TEXT NOT NULL, token TEXT NOT NULL, PRIMARY KEY(kind, call_id))')

    def record(self, kind, call_id, token=''):
        assert kind in ('invite', 'cancel') and isinstance(call_id, str) and 0 < len(call_id) <= 256
        with sqlite3.connect(self.path, timeout=5) as db:
            db.execute('INSERT OR IGNORE INTO events VALUES (?, ?, ?)', (kind, call_id, token))
            stored = db.execute('SELECT token FROM events WHERE kind=? AND call_id=?', (kind, call_id)).fetchone()[0]
        return stored

    def count(self, kind, call_id):
        with sqlite3.connect(self.path, timeout=5) as db:
            return db.execute('SELECT count(*) FROM events WHERE kind=? AND call_id=?', (kind, call_id)).fetchone()[0]
