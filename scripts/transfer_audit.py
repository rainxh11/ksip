#!/usr/bin/env python3
"""Audit transfer marker order without printing private log data.

This independent gate supplements call_suite_audit.py. LAB SIP only records
direction, status/method and CSeq: matches below are limited to that evidence,
not full SIP transaction/dialog identity. In particular the first and second
outgoing INVITEs in attended transfer are the expected hold/target sequence;
their SDP, dialog tags and NOTIFY sipfrag bodies are not present in these logs.
"""

import json
import re
import sys

TRANSFERS = {"unattended transfer", "attended transfer"}
CASES = TRANSFERS | {"push reject", "push accept", "foreground reject", "foreground accept"}
MAX_LINE = 65536
MAX_INPUT = 64 * 1024 * 1024
MAX_LINES = 1_000_000
MAX_EVENTS = 4096
SGR = re.compile(r"\x1b\[[0-9;:]*m")
SIP = re.compile(r"\bLAB SIP (in|out) (req|[1-6][0-9]{2}) ([0-9]{1,10}) ([A-Z]{1,20})(?=\s|$)")
FAILURE = re.compile(r"E2E (?:MEDIA )?FAIL\b|Some tests failed")
AUDIO = "E2E PASS bidirectional audio and mute "


class Transfer:
    """Bounded ordered setup followed by independently matched transactions."""

    def __init__(self, case, counts):
        self.counts = counts
        self.expected = [
            ("in", "req", "INVITE", "caller"),
            ("out", "100", "INVITE", "caller"),
            ("out", "180", "INVITE", "caller"),
            ("out", "200", "INVITE", "caller"),
            ("in", "req", "ACK", "caller"),
            ("audio", "caller"),
        ]
        self.bye_count = 2 if case == "attended transfer" else 1
        if self.bye_count == 2:
            for role, ringing in (("hold", False), ("target", True)):
                self.expected.extend([
                    ("out", "req", "INVITE", role),
                    ("in", "100", "INVITE", role),
                ])
                if ringing:
                    self.expected.append(("in", "180", "INVITE", role))
                self.expected.extend([
                    ("in", "200", "INVITE", role),
                    ("out", "req", "ACK", role),
                ])
            self.expected.append(("audio", "target"))
        self.expected.extend([("out", "req", "REFER", "refer"),
                              ("in", "202", "REFER", "refer")])
        self.position = 0
        self.numbers = {}
        self.seen = set()
        self.notifications = {}
        self.byes = {}
        self.remote_byes = {}
        self.remote_bye_count = 0
        self.diagnostics = {}
        self.failed = False
        self.events = 0

    def audio(self, role):
        if (self.position < len(self.expected)
                and self.expected[self.position] == ("audio", role)):
            self.position += 1
            self.counts["audio_mute_checks"] += 1
        else:
            self.failed = True

    def ready_for_refer(self):
        return (not self.failed and self.position < len(self.expected)
                and self.expected[self.position] == ("out", "req", "REFER", "refer"))

    def observe(self, event):
        self.events += 1
        if self.events > MAX_EVENTS:
            self.failed = True
            return
        if event in self.seen:
            self.counts["retransmissions"] += 1
            return
        direction, code, number, method = event
        # An observed UPDATE rejection never fulfills a successful transaction.
        if method == "UPDATE":
            key = (method, number)
            if direction == "in" and code == "req":
                if self.position < 6:
                    self.failed = True
                    return
                self.diagnostics[key] = False
            elif direction == "out" and code == "403" and key in self.diagnostics:
                self.diagnostics[key] = True
                self.counts["update_403"] += 1
            else:
                self.failed = True
                return
        elif method == "BYE" and ((direction == "in" and code == "req")
                                  or (direction == "out" and code != "req")):
            if not self.remote_bye(direction, code, number):
                self.failed = True
                return
        elif self.position < len(self.expected):
            expected = self.expected[self.position]
            if len(expected) != 4 or (direction, code, method) != expected[:3]:
                self.failed = True
                return
            role = expected[3]
            if role in self.numbers:
                if self.numbers[role] != number:
                    self.failed = True
                    return
            else:
                # No dialog IDs are logged; distinct outgoing INVITE CSeqs
                # are necessary to distinguish the two observed sequences.
                if role == "target" and number == self.numbers.get("hold"):
                    self.failed = True
                    return
                self.numbers[role] = number
            self.position += 1
        elif method == "NOTIFY" and direction == "in" and code == "req":
            self.notifications[number] = False
        elif (method == "NOTIFY" and direction == "out" and code == "200"
              and number in self.notifications):
            self.notifications[number] = True
            self.counts["notify_transactions"] += 1
        elif method == "BYE" and direction == "out" and code == "req":
            if (not any(self.notifications.values())
                    or len(self.byes) >= self.bye_count - self.remote_bye_count
                    or "mixed_pending" in self.remote_byes.values()):
                self.failed = True
                return
            self.byes[number] = False
        elif method == "BYE" and direction == "in" and code == "200" and number in self.byes:
            self.byes[number] = True
            self.counts["local_bye_transactions"] += 1
        else:
            self.failed = True
            return
        self.seen.add(event)

    def remote_bye(self, direction, code, number):
        """Accept only the observed remote-first mixed or crossed-403 paths.

        CSeq matches request/response within a direction, never a dialog or a
        particular outgoing INVITE. A successful remote BYE cannot replace the
        required local BYE, and a rejected crossed BYE counts only diagnostically.
        """
        if (self.position != len(self.expected) or not self.notifications
                or not all(self.notifications.values())):
            return False
        if direction == "in" and code == "req":
            if self.byes:
                self.remote_byes[number] = "crossed_pending"
            elif (self.bye_count == 2 and not self.remote_bye_count
                  and "mixed_pending" not in self.remote_byes.values()):
                self.remote_byes[number] = "mixed_pending"
            else:
                return False
        elif (code == "200" and self.remote_byes.get(number) == "mixed_pending"
              and not self.byes):
            self.remote_byes[number] = "200"
            self.remote_bye_count += 1
            self.counts["remote_bye_transactions"] += 1
        elif code == "403" and self.remote_byes.get(number) == "crossed_pending":
            self.remote_byes[number] = "403"
            self.counts["crossed_bye_403"] += 1
        else:
            return False
        return True

    def complete(self):
        return (not self.failed and self.position == len(self.expected)
                and bool(self.notifications) and all(self.notifications.values())
                and len(self.byes) == self.bye_count - self.remote_bye_count
                and all(self.byes.values())
                and all(value in {"200", "403"} for value in self.remote_byes.values())
                and all(self.diagnostics.values()))


def audit(stream, *, observer=None):
    """Optionally check extra evidence against the current pre-event phase."""
    counts = {"transfer_phases_started": 0, "transfer_phases_passed": 0,
              "incoming_sequences": 0, "outgoing_invite_sequences": 0,
              "refer_transactions": 0, "notify_transactions": 0,
              "local_bye_transactions": 0, "remote_bye_transactions": 0,
              "audio_mute_checks": 0,
              "retransmissions": 0, "update_403": 0, "crossed_bye_403": 0,
              "explicit_failures": 0, "invalid_input": 0, "invalid_evidence": 0}
    active = None
    transfer = None
    started = set()
    total = lines = 0
    while True:
        line = stream.readline(MAX_LINE + 1)
        if not line:
            break
        total += len(line)
        lines += 1
        if len(line) > MAX_LINE or total > MAX_INPUT or lines > MAX_LINES:
            counts["invalid_input"] += 1
            break
        text = SGR.sub("", line.rstrip("\r\n"))
        counts["explicit_failures"] += bool(FAILURE.search(text))
        if observer is not None and not observer(text, active, transfer):
            counts["invalid_evidence"] += 1
        if text.startswith("E2E START "):
            case = text[len("E2E START "):]
            if active is not None or case not in CASES or (case in TRANSFERS and case in started):
                counts["invalid_evidence"] += 1
            active = case
            transfer = Transfer(case, counts) if case in TRANSFERS else None
            if transfer is not None:
                started.add(case)
                counts["transfer_phases_started"] += 1
        elif text.startswith(AUDIO):
            if transfer is not None:
                transfer.audio(text[len(AUDIO):])
            elif active not in CASES:
                counts["invalid_evidence"] += 1
        elif text.startswith("E2E PASS ") and text[len("E2E PASS "):] in CASES:
            case = text[len("E2E PASS "):]
            if case != active or (transfer is not None and not transfer.complete()):
                counts["invalid_evidence"] += 1
            elif transfer is not None:
                counts["transfer_phases_passed"] += 1
                counts["incoming_sequences"] += 1
                counts["outgoing_invite_sequences"] += 2 if case == "attended transfer" else 0
                counts["refer_transactions"] += 1
            active = transfer = None
        elif transfer is not None:
            events = list(SIP.finditer(text))
            # Malformed or truncated markers must not disappear silently.
            if text.count("LAB SIP ") != len(events):
                transfer.failed = True
            for match in events:
                transfer.observe(match.groups())
    clean = (started == TRANSFERS and counts["transfer_phases_passed"] == 2
             and transfer is None and not counts["explicit_failures"]
             and not counts["invalid_input"] and not counts["invalid_evidence"])
    return counts, clean


def main():
    if len(sys.argv) != 2:
        print(json.dumps({"invalid_input": 1}, separators=(",", ":")))
        return 2
    try:
        with open(sys.argv[1], encoding="utf-8", errors="strict") as stream:
            counts, clean = audit(stream)
    except (OSError, UnicodeError, ValueError):
        counts, clean = {"invalid_input": 1}, False
    print(json.dumps(counts, separators=(",", ":")))
    return 0 if clean else 2


if __name__ == "__main__":
    sys.exit(main())
