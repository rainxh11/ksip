#!/usr/bin/env python3
"""Audit sanitized dual-device frame markers, without emitting private data.

The harness logs no Call-ID, branch, CSeq, registration expiry, wake token or
raw media. Its PASS marker asserts some of those checks; this gate independently
checks only the observable frame counts, partial ordering and audio summaries.
In particular it cannot prove SIP identity, distinct Via branches, unregister
semantics, or wake-token correlation from these markers.
"""

import json
import re
import sys
from pathlib import Path

CASES = ("register", "live", "late-a", "late-b", "cancel",
         "cancel-before-wake", "refresh", "after-answer", "wrong-wake")
MAX_LINE = 65536
MAX_INPUT = 64 * 1024 * 1024
MAX_LINES = 1_000_000
MAX_EVENTS = 4096
SGR = re.compile(r"\x1b\[[0-9;:]*m")
FRAME = re.compile(r"(caller|a|b)([<>])(REGISTER|INVITE|CANCEL|ACK|BYE)([1-6][0-9]{2})?")
AUDIO = re.compile(r"AUDIO (caller|a|b) ([1-3]) ([0-9]{1,9}) ([0-9]{1,9}) ([0-9]{1,12})")


def audit_case(case: str, stream):
    counts = {key: 0 for key in (
        "starts", "passes", "register_requests", "register_successes",
        "cleanup_requests", "cleanup_successes", "caller_invites",
        "device_invites", "ringing_responses", "answers", "cancels",
        "cancel_successes", "terminated_invites", "acks", "bye_requests",
        "bye_successes", "audio_windows", "wake_invites", "wake_cancels",
        "explicit_failures", "invalid_input", "invalid_evidence")}
    if case not in CASES:
        counts["invalid_input"] += 1
        return counts, False

    phase = "before"
    pending = {role: False for role in ("caller", "a", "b")}
    registered = {role: 0 for role in pending}
    cleanup = {role: 0 for role in pending}
    events = {}
    audio = {role: set() for role in pending}
    audio_positions = []
    registration_positions = {role: [] for role in pending}
    position = {}
    attempts = {role: [] for role in pending}
    last_ring = 0
    total = lines = event_count = 0
    winner = "b" if case in {"live", "late-b", "refresh"} else "a"
    loser = "a" if winner == "b" else "b"
    devices = ({"a", "b"} if case in {"live", "late-a", "late-b", "refresh"}
               else {"a"} if case in {"cancel", "after-answer", "wrong-wake"}
               else set())

    def bad():
        counts["invalid_evidence"] += 1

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
        if re.match(r"^(?:FAIL\b|FAILED\b|Some tests failed\b)", text):
            counts["explicit_failures"] += 1
        if text.startswith("START ") or text == "START":
            if text != "START " + case or phase != "before":
                bad()
            else:
                phase = "active"
                counts["starts"] += 1
            continue
        if text.startswith("PASS ") or text == "PASS":
            expected_wake = 0 if case in {"register", "live"} else 1
            expected = f"PASS {case} invite/cancel {expected_wake} {expected_wake}"
            if text != expected or phase != "active" or any(pending.values()):
                bad()
            else:
                phase = "after"
                counts["passes"] += 1
                counts["wake_invites"] += expected_wake
                counts["wake_cancels"] += expected_wake
            continue
        m = FRAME.fullmatch(text)
        if m:
            event_count += 1
            if event_count > MAX_EVENTS:
                counts["invalid_input"] += 1
                break
            role, direction, method, status = m.groups()
            status = status or ""
            if phase == "before":
                bad()
                continue
            if method == "REGISTER":
                if direction == ">" and not status and not pending[role]:
                    pending[role] = True
                    if phase == "active":
                        attempts[role].append(event_count)
                    counts["cleanup_requests" if phase == "after" else "register_requests"] += 1
                elif direction == "<" and status == "200" and pending[role]:
                    pending[role] = False
                    (cleanup if phase == "after" else registered)[role] += 1
                    if phase == "active":
                        registration_positions[role].append(event_count)
                    counts["cleanup_successes" if phase == "after" else "register_successes"] += 1
                else:
                    bad()
                continue
            if phase != "active" or case == "register":
                bad()
                continue
            key = (role, direction, method, status)
            events[key] = events.get(key, 0) + 1
            position.setdefault(key, event_count)
            if events[key] > 1 and not (method == "INVITE" and status == "180"):
                bad()
            if method == "INVITE" and not status:
                if (role == "caller" and direction == ">"):
                    counts["caller_invites"] += 1
                elif role in devices and direction == "<" and registered[role]:
                    counts["device_invites"] += 1
                else:
                    bad()
            elif method == "INVITE" and status == "180":
                counts["ringing_responses"] += 1
                last_ring = event_count
            elif method == "INVITE" and status == "200":
                counts["answers"] += 1
            elif method == "INVITE" and status == "487":
                counts["terminated_invites"] += 1
            elif method == "CANCEL" and not status:
                counts["cancels"] += 1
            elif method == "CANCEL" and status == "200":
                counts["cancel_successes"] += 1
            elif method == "ACK" and not status:
                counts["acks"] += 1
            elif method == "BYE" and not status:
                counts["bye_requests"] += 1
            elif method == "BYE" and status == "200":
                counts["bye_successes"] += 1
            elif method != "INVITE" or status != "100":
                bad()
            continue
        m = AUDIO.fullmatch(text)
        if m:
            event_count += 1
            if event_count > MAX_EVENTS:
                counts["invalid_input"] += 1
                break
            role, window, packets, duration, energy = m.groups()
            if (phase != "active" or case in {"register", "cancel", "cancel-before-wake"}
                    or role not in {"caller", winner} or int(window) in audio[role]
                    or role != ("caller" if len(audio_positions) % 2 == 0 else winner)
                    or int(window) != len(audio[role]) + 1
                    or int(packets) < 10 or int(duration) < 300 or int(energy) < 100):
                bad()
            else:
                audio[role].add(int(window))
                audio_positions.append(event_count)
                counts["audio_windows"] += 1
            continue
        if ((phase != "before" and text.strip()) or text.startswith(("START", "PASS", "AUDIO"))
                or re.match(r"^(?:caller|a|b)[<>]", text)):
            bad()

    def require_sequence(*sequence):
        previous = 0
        for key in sequence:
            current = position.get(key, 0)
            if not current or current <= previous:
                bad()
                return
            previous = current

    def k(role, direction, method, status=""):
        return (role, direction, method, status)

    if phase != "after" or counts["starts"] != 1 or counts["passes"] != 1:
        bad()
    if any(cleanup[r] != 1 for r in cleanup):
        bad()
    expected_reg = {"caller": 1, "a": 1 if case in {"register", "live"} else 2, "b": 1}
    if case == "register":
        expected_reg.update(a=2, b=2)
    if case == "refresh":
        expected_reg["b"] = 2
    if registered != expected_reg or any(pending.values()):
        bad()
        return counts, False

    if case != "register":
        def at(role, direction, method, status=""):
            return position.get(k(role, direction, method, status), 0)

        dial = at("caller", ">", "INVITE")
        ring = at("caller", "<", "INVITE", "180")
        answer = at(winner, ">", "INVITE", "200")
        if not registration_positions["caller"][0] < registration_positions["a"][0] < dial:
            bad()
        if case == "live":
            if registration_positions["b"][0] >= dial:
                bad()
        elif min(attempts["a"][1], attempts["b"][0]) <= ring:
            bad()
        for role in devices:
            index = 1 if role == "a" and case != "live" else 0
            if at(role, "<", "INVITE") <= max(dial, registration_positions[role][index]):
                bad()
        if case in {"late-a", "late-b", "refresh"} and attempts["b"][0] <= at("a", ">", "INVITE", "180"):
            bad()
        if case == "refresh" and not (at("b", ">", "INVITE", "180") < attempts["b"][1]
                                      < registration_positions["b"][1] < answer):
            bad()
        require_sequence(k("caller", ">", "INVITE"), k("caller", "<", "INVITE", "100"),
                         k("caller", "<", "INVITE", "180"))
        for role in devices:
            require_sequence(k(role, "<", "INVITE"), k(role, ">", "INVITE", "100"),
                             k(role, ">", "INVITE", "180"))
        if counts["caller_invites"] != 1 or counts["device_invites"] != len(devices):
            bad()
        if case in {"cancel", "cancel-before-wake"}:
            require_sequence(k("caller", ">", "INVITE"), k("caller", ">", "CANCEL"),
                             k("caller", "<", "CANCEL", "200"))
            require_sequence(k("caller", ">", "CANCEL"), k("caller", "<", "INVITE", "487"),
                             k("caller", ">", "ACK"))
            if case == "cancel":
                require_sequence(k("a", "<", "INVITE"), k("a", "<", "CANCEL"),
                                 k("a", ">", "CANCEL", "200"))
                require_sequence(k("a", "<", "CANCEL"), k("a", ">", "INVITE", "487"),
                                 k("a", "<", "ACK"))
            cancel = at("caller", ">", "CANCEL")
            if last_ring >= cancel or attempts["b"][0] <= at("caller", ">", "ACK"):
                bad()
            if case == "cancel":
                if cancel >= at("a", "<", "CANCEL") or attempts["b"][0] <= at("a", "<", "ACK"):
                    bad()
            elif attempts["a"][1] <= at("caller", ">", "ACK"):
                bad()
        else:
            require_sequence(k(winner, "<", "INVITE"), k(winner, ">", "INVITE", "180"),
                             k(winner, ">", "INVITE", "200"), k(winner, "<", "ACK"))
            require_sequence(k("caller", ">", "INVITE"), k("caller", "<", "INVITE", "200"),
                             k("caller", ">", "ACK"), k("caller", ">", "BYE"),
                             k("caller", "<", "BYE", "200"))
            require_sequence(k(winner, "<", "ACK"), k(winner, "<", "BYE"),
                             k(winner, ">", "BYE", "200"))
            if len(devices) == 2:
                require_sequence(k(loser, "<", "INVITE"), k(loser, "<", "CANCEL"),
                                 k(loser, ">", "CANCEL", "200"))
                require_sequence(k(loser, "<", "CANCEL"), k(loser, ">", "INVITE", "487"),
                                 k(loser, "<", "ACK"))
            if audio["caller"] != {1, 2, 3} or audio[winner] != {1, 2, 3}:
                bad()
            if not last_ring < answer < at("caller", "<", "INVITE", "200"):
                bad()
            connected = max(at("caller", ">", "ACK"), at(winner, "<", "ACK"))
            if len(devices) == 2:
                if at(loser, "<", "CANCEL") <= answer:
                    bad()
                connected = max(connected, at(loser, "<", "ACK"))
            if case == "after-answer":
                if attempts["b"][0] <= connected:
                    bad()
                connected = registration_positions["b"][0]
            if audio_positions and not (connected < min(audio_positions) <= max(audio_positions)
                    < at("caller", ">", "BYE") < at(winner, "<", "BYE")):
                bad()
            if case == "wrong-wake" and registration_positions["b"][0] >= attempts["a"][1]:
                bad()

        allowed = {k("caller", ">", "INVITE"), k("caller", "<", "INVITE", "100"),
                   k("caller", "<", "INVITE", "180")}
        for role in devices:
            allowed.update({k(role, "<", "INVITE"), k(role, ">", "INVITE", "100"),
                            k(role, ">", "INVITE", "180")})
        if case in {"cancel", "cancel-before-wake"}:
            allowed.update({k("caller", ">", "CANCEL"), k("caller", "<", "CANCEL", "200"),
                            k("caller", "<", "INVITE", "487"), k("caller", ">", "ACK")})
            if case == "cancel":
                allowed.update({k("a", "<", "CANCEL"), k("a", ">", "CANCEL", "200"),
                                k("a", ">", "INVITE", "487"), k("a", "<", "ACK")})
        else:
            allowed.update({k(winner, ">", "INVITE", "200"), k(winner, "<", "ACK"),
                            k("caller", "<", "INVITE", "200"), k("caller", ">", "ACK"),
                            k("caller", ">", "BYE"), k("caller", "<", "BYE", "200"),
                            k(winner, "<", "BYE"), k(winner, ">", "BYE", "200")})
            if len(devices) == 2:
                allowed.update({k(loser, "<", "CANCEL"), k(loser, ">", "CANCEL", "200"),
                                k(loser, ">", "INVITE", "487"), k(loser, "<", "ACK")})
        if set(events) != allowed:
            bad()

    clean = not (counts["explicit_failures"] or counts["invalid_input"] or counts["invalid_evidence"])
    return counts, clean


def main():
    if len(sys.argv) != 2:
        print(json.dumps({"invalid_input": 1}, separators=(",", ":")))
        return 2
    results = {}
    clean = True
    for case in CASES:
        try:
            with (Path(sys.argv[1]) / (case + ".log")).open(encoding="utf-8", errors="strict") as stream:
                counts, case_clean = audit_case(case, stream)
        except (OSError, UnicodeError, ValueError):
            counts, case_clean = {"invalid_input": 1}, False
        results[case] = counts
        clean = clean and case_clean
    print(json.dumps(results, separators=(",", ":")))
    return 0 if clean else 2


if __name__ == "__main__":
    sys.exit(main())
