"""Assert synthetic HOMER search results, including an empty result."""
import json
import sys

call_id, expected = sys.argv[1], int(sys.argv[2])
rows = json.load(sys.stdin)
assert isinstance(rows, list) and len(rows) == expected, (call_id, len(rows), expected)
assert all(row.get("cid") == call_id for row in rows)
print(f"PASS search {call_id} rows={len(rows)}")
