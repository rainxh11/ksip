#!/usr/bin/env python3
"""Summarize a captured call suite without disclosing log content."""

import json
import re
import sys

CASES = (
    "unattended transfer", "attended transfer", "push reject",
    "push accept", "foreground reject", "foreground accept",
)
TRANSFERS = {"unattended transfer", "attended transfer"}
CALLER_AUDIO = TRANSFERS | {"push accept", "foreground accept"}
MAX_LINE = 65536
SGR = re.compile(r"\x1b\[[0-9;:]*m")
REFER_OUT = re.compile(r"\bLAB SIP out req ([0-9]{1,32}) REFER\b")
REFER_IN = re.compile(r"\bLAB SIP in 202 ([0-9]{1,32}) REFER\b")
UPDATE_403 = re.compile(r"\bLAB SIP out 403 [0-9]+ UPDATE\b")
BYE_403 = re.compile(r"\bLAB SIP out 403 [0-9]+ BYE\b")
FINAL = re.compile(r"(?:\d+:\d+(?::\d+)?\s+\+\d+(?:\s+-\d+)?:\s+)?All tests passed!?\s*\Z")


def audit(stream):
    counts = {"browser_pass": 0, "cases_started": 0, "cases_passed": 0,
              "final_pass": 0, "explicit_failures": 0, "signalr_error_lines": 0,
              "update_403_lines": 0, "bye_403_lines": 0, "invalid_lines": 0,
              "matched_transfers": 0, "audio_mute_checks": 0}
    seen = set()
    active = None
    caller = target = referred = False
    refer_number = None
    invalid = False
    while True:
        line = stream.readline(MAX_LINE + 1)
        if not line:
            break
        if len(line) > MAX_LINE:
            counts["invalid_lines"] += 1
            invalid = True
            break
        # Flutter can put a color escape directly before the SIP marker.
        text = SGR.sub("", line.rstrip("\r\n"))
        folded = text.casefold()
        counts["signalr_error_lines"] += "signalr" in folded and "error" in folded
        counts["update_403_lines"] += bool(UPDATE_403.search(text))
        counts["bye_403_lines"] += bool(BYE_403.search(text))
        counts["explicit_failures"] += bool(re.search(r"E2E (?:MEDIA )?FAIL\b|Some tests failed", text))
        if text == "Browser to browser audio passed.":
            counts["browser_pass"] += 1
            invalid |= active is not None or bool(seen) or counts["final_pass"] > 0
        elif text.startswith("E2E START "):
            case = text[len("E2E START "):]
            if case not in CASES or active is not None or case in seen or counts["browser_pass"] != 1 or counts["final_pass"]:
                invalid = True
            else:
                active = case
                seen.add(case)
                counts["cases_started"] += 1
                caller = target = referred = False
                refer_number = None
        elif text.startswith("E2E PASS "):
            case = text[len("E2E PASS "):]
            if case == "bidirectional audio and mute caller":
                caller |= active is not None
            elif case == "bidirectional audio and mute target":
                target |= active is not None
            elif case in CASES:
                if (case != active or (case in CALLER_AUDIO and not caller)
                        or (case == "attended transfer" and not target)
                        or (case in TRANSFERS and not referred)):
                    invalid = True
                else:
                    counts["cases_passed"] += 1
                    counts["matched_transfers"] += case in TRANSFERS
                    counts["audio_mute_checks"] += int(case in CALLER_AUDIO) + int(case == "attended transfer")
                active = None
        elif FINAL.fullmatch(text):
            counts["final_pass"] += 1
            invalid |= active is not None or counts["cases_passed"] != len(CASES)
        if active in TRANSFERS:
            outgoing = REFER_OUT.search(text)
            incoming = REFER_IN.search(text)
            if incoming and refer_number == incoming.group(1):
                referred = True
            if outgoing:
                refer_number = outgoing.group(1)
                if incoming and outgoing.end() <= incoming.start() and refer_number == incoming.group(1):
                    referred = True
    clean = (not invalid and counts["browser_pass"] == 1
             and counts["cases_started"] == len(CASES)
             and counts["cases_passed"] == len(CASES)
             and counts["final_pass"] == 1 and not counts["explicit_failures"]
             and not counts["signalr_error_lines"] and not counts["invalid_lines"])
    return counts, clean


def main():
    if len(sys.argv) != 2:
        return 1
    try:
        with open(sys.argv[1], encoding="utf-8", errors="strict") as stream:
            counts, clean = audit(stream)
    except (OSError, UnicodeError, ValueError):
        return 1
    print(json.dumps(counts, separators=(",", ":")))
    return 0 if clean else 2


if __name__ == "__main__":
    sys.exit(main())
