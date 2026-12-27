"""Check HOMER CLI JSON from one synthetic proxy call on stdin."""
import json
import sys


def main():
    if len(sys.argv) != 3 or sys.argv[2] not in ("ksip", "both", "privacy"):
        raise SystemExit("usage: assert_search.py CALL_ID ksip|both|privacy")
    call_id, mode = sys.argv[1:]
    raw = sys.stdin.buffer.read()
    assert b"PRIVATEPROBE" not in raw
    rows = json.loads(raw)
    expected_ids = {"1001", "2001"} if mode == "both" else {"1001"}
    assert rows and {str(row["node_id"]) for row in rows} == expected_ids
    assert all(row["cid"] == call_id for row in rows)
    if mode == "privacy":
        assert sorted(row["method"] for row in rows) == ["200", "200", "OPTIONS", "OPTIONS"]
        print("PASS HOMER search returned both OPTIONS exchanges without sentinels")
        return
    required = {("INVITE", ""), ("100", "INVITE"), ("200", "INVITE"),
                ("ACK", ""), ("BYE", ""), ("200", "BYE")}
    for capture_id in expected_ids:
        observed = [row for row in rows if str(row["node_id"]) == capture_id]
        events = {(row["method"], row.get("cseq_method", "")
                   if row["method"].isdigit() else "") for row in observed}
        assert required <= events, (capture_id, required - events)
        assert all(row["src_ip"] != row["dst_ip"] for row in observed)
        addresses = {row[key] for row in observed for key in ("src_ip", "dst_ip")}
        assert addresses <= {"172.29.198.10", "172.29.198.11", "172.29.198.20"}
        assert "172.29.198.11" in addresses and "172.29.198.10" in addresses
        print(f"capture_id={capture_id} rows={len(observed)} required_events=6")


if __name__ == "__main__":
    main()
