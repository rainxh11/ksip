"""Assert synthetic HOMER search results, including an empty result."""
import json
import sys

call_id, expected = sys.argv[1], int(sys.argv[2])
rows = json.load(sys.stdin)
assert isinstance(rows, list) and len(rows) == expected, (call_id, len(rows), expected)
assert all(row.get("cid", row.get("session_id")) == call_id for row in rows)
if len(sys.argv) == 4:
    assert all(str(row["node_id"]) == sys.argv[3] for row in rows)
    for row in rows:
        payload = row["payload"]
        assert "Call-ID: " + call_id in payload
        assert "Content-Length: 0" in payload
        assert all(name not in payload.lower() for name in (
            "authorization:", "www-authenticate:", "pn-prid", "nonce=", "a=ice-pwd"))
print(f"PASS search {call_id} rows={len(rows)}")
