"""Synthetic adapter and real database smoke; runs inside the private lab."""
import json
import sys
import urllib.error
import urllib.request


def get(host, path):
    try:
        with urllib.request.urlopen(f'http://{host}:8080{path}', timeout=4) as response:
            return response.status, response.read().decode('ascii')
    except urllib.error.HTTPError as error:
        return error.code, error.read().decode('ascii')


def metrics(host):
    status, body = get(host, '/metrics')
    assert status == 200
    return json.loads(body)


def main():
    cases = [('rest', '100', '103'), ('postgres-adapter', '101', '104'), ('mariadb-adapter', '102', '105')]
    if sys.argv[1:] == ['outage']:
        for host, good, _ in cases[1:]:
            assert get(host, '/route/' + good)[0] == 503
            report = metrics(host)
            assert report['db_completed'] == 2 and report['db_failure'] == 1, (host, report)
            print(host, 'real database unavailable: HTTP 503, no completed SELECT')
        return
    if sys.argv[1:]: raise SystemExit('usage: check.py [outage]')
    for host, good, denied in cases:
        before = metrics(host)
        assert get(host, '/health') == (200, 'ok')
        assert metrics(host) == before, 'health changed route counters'
        assert get(host, '/route/' + good) == (200, 'allow')
        assert get(host, '/route/' + denied) == (200, 'deny')
        report = metrics(host)
        assert report['total'] == 2 and report['by_user'] == {good: 1, denied: 1}, (host, report)
        if host != 'rest':
            assert report['db_completed'] == 2 and report['db_denied'] == 1, (host, report)
            assert report['db_by_user'] == {good: 1, denied: 1}, (host, report)
        print(host, 'allow/deny and counters passed')

if __name__ == '__main__': main()
