#!/usr/bin/env python3
"""Inspect an inactive push reservation journal without changing it."""

import fcntl
import json
import os
import re
import stat
import sys

MAX_IDS = 4096
MAX_FILE = MAX_IDS * 129
VALID_ID = re.compile(rb"[A-Za-z0-9_.:-]{1,128}\Z")
EFFECT = re.compile(rb"(wake|cancel):([0-9a-f]{64})\Z")


def audit(path):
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
                    or meta.st_size > MAX_FILE):
                raise ValueError
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            chunks = []
            remaining = MAX_FILE + 1
            while remaining:
                chunk = os.read(fd, min(65536, remaining))
                if not chunk:
                    break
                chunks.append(chunk)
                remaining -= len(chunk)
            content = b"".join(chunks)
            if len(content) > MAX_FILE or (content and not content.endswith(b"\n")):
                raise ValueError
            ids = set()
            wakes = set()
            cancels = set()
            other = 0
            for line in content.split(b"\n")[:-1]:
                # Rust str::lines strips the CR in CRLF.
                if line.endswith(b"\r"):
                    line = line[:-1]
                if not VALID_ID.fullmatch(line) or line in ids:
                    raise ValueError
                ids.add(line)
                if len(ids) > MAX_IDS:
                    raise ValueError
                effect = EFFECT.fullmatch(line)
                if effect is None:
                    other += 1
                elif effect.group(1) == b"wake":
                    wakes.add(effect.group(2))
                else:
                    cancels.add(effect.group(2))
            paired = len(wakes & cancels)
            return {"records": len(ids), "remaining": MAX_IDS - len(ids),
                    "wake": len(wakes), "cancel": len(cancels), "paired": paired,
                    "wake_only": len(wakes) - paired, "cancel_only": len(cancels) - paired,
                    "other": other}
        finally:
            os.close(fd)
    finally:
        os.close(directory)


def main():
    if len(sys.argv) != 2:
        print("Usage: python3 -B scripts/push_journal_audit.py JOURNAL", file=sys.stderr)
        return 1
    try:
        result = audit(sys.argv[1])
    except (OSError, ValueError):
        print("Journal unavailable or invalid", file=sys.stderr)
        return 1
    print(json.dumps(result, separators=(",", ":")))
    return 0 if result["remaining"] >= 2 else 2


if __name__ == "__main__":
    sys.exit(main())
