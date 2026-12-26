#!/usr/bin/env python3
"""Inspect an inactive push reservation journal without changing it."""

import fcntl
import hashlib
import json
import os
import re
import stat
import sys

MAX_IDS = 4096
MAX_CONFIGURED_IDS = 1_048_576
VALID_ID = re.compile(rb"[A-Za-z0-9_.:-]{1,128}\Z")
EFFECT = re.compile(rb"(wake|cancel):([0-9a-f]{64})\Z")


def audit(path, max_ids=MAX_IDS):
    if not isinstance(max_ids, int) or isinstance(max_ids, bool) or not MAX_IDS <= max_ids <= MAX_CONFIGURED_IDS:
        raise ValueError
    max_file = max_ids * 129
    if not path or path.endswith("/"):
        raise ValueError
    parent, name = os.path.split(path)
    if not name or name in (".", ".."):
        raise ValueError
    parent = parent or "."
    directory = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        directory_meta = os.fstat(directory)
        if not stat.S_ISDIR(directory_meta.st_mode) or directory_meta.st_mode & 0o077:
            raise ValueError
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, dir_fd=directory)
        try:
            meta = os.fstat(fd)
            if (not stat.S_ISREG(meta.st_mode) or meta.st_mode & 0o077
                    or meta.st_uid != directory_meta.st_uid or meta.st_nlink != 1
                    or meta.st_size > max_file):
                raise ValueError
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            ids = set()
            wakes = cancels = paired = other = total_bytes = 0
            with os.fdopen(fd, "rb", closefd=False) as journal:
                while True:
                    # 128 ID bytes plus optional CR and mandatory LF.
                    line = journal.readline(130)
                    if not line:
                        break
                    total_bytes += len(line)
                    if total_bytes > max_file or not line.endswith(b"\n"):
                        raise ValueError
                    line = line[:-1]
                    # Rust str::lines strips the CR in CRLF.
                    if line.endswith(b"\r"):
                        line = line[:-1]
                    digest = hashlib.sha256(line).digest()
                    if not VALID_ID.fullmatch(line) or digest in ids:
                        raise ValueError
                    ids.add(digest)
                    if len(ids) > max_ids:
                        raise ValueError
                    effect = EFFECT.fullmatch(line)
                    if effect is None:
                        other += 1
                    else:
                        kind, token = effect.groups()
                        if kind == b"wake":
                            wakes += 1
                            counterpart = b"cancel:" + token
                        else:
                            cancels += 1
                            counterpart = b"wake:" + token
                        if hashlib.sha256(counterpart).digest() in ids:
                            paired += 1
            return {"records": len(ids), "remaining": max_ids - len(ids),
                    "wake": wakes, "cancel": cancels, "paired": paired,
                    "wake_only": wakes - paired, "cancel_only": cancels - paired,
                    "other": other}, max_file - total_bytes
        finally:
            os.close(fd)
    finally:
        os.close(directory)


def main():
    args = sys.argv[1:]
    max_ids = MAX_IDS
    if len(args) == 3 and args[0] == "--max-ids":
        if not re.fullmatch(r"[0-9]{1,7}", args[1]):
            print("Journal unavailable or invalid", file=sys.stderr)
            return 1
        max_ids = int(args[1])
        args = args[2:]
    if len(args) != 1:
        print("Usage: python3 -B scripts/push_journal_audit.py [--max-ids N] JOURNAL", file=sys.stderr)
        return 1
    try:
        result, bytes_available = audit(args[0], max_ids)
    except (OSError, ValueError):
        print("Journal unavailable or invalid", file=sys.stderr)
        return 1
    print(json.dumps(result, separators=(",", ":")))
    # One native wake and its matching cancellation require 70 + 72 bytes.
    return 0 if result["remaining"] >= 2 and bytes_available >= 142 else 2


if __name__ == "__main__":
    sys.exit(main())
