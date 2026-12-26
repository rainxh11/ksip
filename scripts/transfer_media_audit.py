#!/usr/bin/env python3
"""Check decoded bridge media alongside transfer signaling without logging phone data.

The optional handset fixture arms both browser receivers just before REFER.
Packet gaps sampled during hold are diagnostic. After bridge settlement each
receiver must independently decode audio in three consecutive 600 ms windows.
"""
import json
import sys

import transfer_audit

ARM = "E2E ARM TRANSFER"
MEDIA = "E2E TRANSFER MEDIA "
ROLES = ("caller", "target")


def unique_object(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate field")
    return result


def integer(value, lower, upper):
    return type(value) is int and lower <= value <= upper


def parse_payload(raw, attended):
    if len(raw) > 850 or not raw.isascii():
        return None
    try:
        data = json.loads(raw, object_pairs_hook=unique_object)
    except (ValueError, RecursionError):
        return None
    limits = {
        "targetAtArm": (int(attended), int(attended)),
        "postBridgeWindows": (3, 3),
        "maxSampleMs": (1, 750),
    }
    for role in ROLES:
        limits[role + "Samples"] = (2, 300)
        limits[role + "NoPacketGrowthMs"] = (0, 45000)
    if not isinstance(data, dict) or set(data) != set(limits) | {"callerWindows", "targetWindows"}:
        return None
    if not all(integer(data[key], *bounds) for key, bounds in limits.items()):
        return None
    for role in ROLES:
        windows = data[role + "Windows"]
        if not isinstance(windows, list) or len(windows) != 3:
            return None
        for window in windows:
            if not isinstance(window, list) or len(window) != 3:
                return None
            # Packet count, decoded duration (ms), totalAudioEnergy delta (millionths).
            if not all(integer(v, minimum, 2**31 - 1)
                       for v, minimum in zip(window, (10, 300, 100))):
                return None
    return data


def audit(stream):
    armed = set()
    results = {}

    def observe(text, case, transfer):
        if ARM in text:
            if text != ARM or transfer is None or case in armed:
                return False
            # All required pre-transfer audio checks must already have passed.
            if not transfer.ready_for_refer():
                return False
            armed.add(case)
        elif "E2E TRANSFER MEDIA" in text:
            if (not text.startswith(MEDIA) or case not in armed or case in results
                    or transfer is None or not transfer.complete()):
                return False
            data = parse_payload(text[len(MEDIA):], case == "attended transfer")
            if data is None:
                return False
            results[case] = data
        return True

    counts, clean = transfer_audit.audit(stream, observer=observe)
    counts["measured_transfers"] = len(results)
    counts["receiver_windows"] = 6 * len(results)
    for case, data in results.items():
        prefix = case.split()[0]
        counts[prefix + "_sample_max_ms"] = data["maxSampleMs"]
        for role in ROLES:
            counts[prefix + "_" + role + "_growth_gap_ms"] = data[role + "NoPacketGrowthMs"]
    return counts, clean and set(results) == transfer_audit.TRANSFERS


def main():
    counts, clean = {"invalid_input": 1}, False
    if len(sys.argv) == 2:
        try:
            with open(sys.argv[1], encoding="utf-8", errors="strict") as stream:
                counts, clean = audit(stream)
        except (OSError, UnicodeError, ValueError):
            pass
    print(json.dumps(counts, separators=(",", ":")))
    return 0 if clean else 2


if __name__ == "__main__":
    sys.exit(main())
