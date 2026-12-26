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


BACKGROUND = "E2E BACKGROUND Android paused and SIP disconnected before dial"
SIP_EVENT = re.compile(r"\bLAB SIP (in|out) (req|[0-9]{3}) ([0-9]{1,10}) (INVITE|ACK|BYE)\b")


class Incoming:
    """One synthetic incoming dialog per case, correlated by direction and CSeq."""

    def __init__(self, case):
        accepts = case.endswith(" accept")
        self.push = case.startswith("push ")
        self.expected = ["background"] if self.push else []
        self.expected.extend(["in req INVITE", "out 100 INVITE", "out 180 INVITE",
                              "out 200 INVITE" if accepts else "out 486 INVITE", "in req ACK"])
        if accepts:
            self.expected.extend(["audio", "out req BYE", "in 200 BYE"])
        self.position = 0
        self.numbers = {}
        self.failed = False

    def observe(self, text):
        if text == BACKGROUND:
            self.advance("background")
        elif text == "E2E PASS bidirectional audio and mute caller":
            self.advance("audio")
        else:
            for direction, code, number, method in SIP_EVENT.findall(text):
                key = "bye" if method == "BYE" else "invite"
                if self.numbers.setdefault(key, number) != number:
                    self.failed = True
                self.advance(f"{direction} {code} {method}")

    def advance(self, event):
        if self.position < len(self.expected) and event == self.expected[self.position]:
            self.position += 1
        elif event in ("background", "audio") or event not in self.expected[:self.position]:
            # Exact SIP retransmissions are allowed, contradictory finals are not.
            self.failed = True

    def complete(self):
        return not self.failed and self.position == len(self.expected)


def audit(stream):
    counts = {"browser_pass": 0, "cases_started": 0, "cases_passed": 0,
              "final_pass": 0, "explicit_failures": 0, "signalr_error_lines": 0,
              "update_403_lines": 0, "bye_403_lines": 0, "invalid_lines": 0,
              "matched_transfers": 0, "audio_mute_checks": 0,
              "background_checks": 0, "incoming_sequences": 0}
    dialog = None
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
        counts["signalr_error_lines"] += (
            "signalr" in folded and ("error" in folded or "signalr connection failed" in folded)
        )
        counts["update_403_lines"] += bool(UPDATE_403.search(text))
        counts["bye_403_lines"] += bool(BYE_403.search(text))
        counts["explicit_failures"] += bool(re.search(r"E2E (?:MEDIA )?FAIL\b|Some tests failed", text))
        if dialog is not None:
            dialog.observe(text)
        if text == "Browser to browser audio passed.":
            counts["browser_pass"] += 1
            invalid |= active is not None or bool(seen) or counts["final_pass"] > 0
        elif text.startswith("E2E START "):
            case = text[len("E2E START "):]
            if case not in CASES or active is not None or case in seen or counts["browser_pass"] != 1 or counts["final_pass"]:
                invalid = True
            else:
                active = case
                dialog = None if case in TRANSFERS else Incoming(case)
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
                        or (case in TRANSFERS and not referred)
                        or (dialog is not None and not dialog.complete())):
                    invalid = True
                else:
                    counts["cases_passed"] += 1
                    counts["matched_transfers"] += case in TRANSFERS
                    counts["audio_mute_checks"] += int(case in CALLER_AUDIO) + int(case == "attended transfer")
                    if dialog is not None:
                        counts["incoming_sequences"] += 1
                        counts["background_checks"] += dialog.push
                active = None
                dialog = None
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
