#!/usr/bin/env python3
"""Create or verify an offline CycloneDX inventory from extracted release inputs.

Use Python 3.11+. Inputs must be taken from the image being inventoried; the
caller supplies its immutable image ID and source revision. Components are
explicitly declared as NAME=PATH; an empty list means none were declared.
The manifest contains no input paths, source URLs, timestamps, or credentials.
Cargo.lock describes locked build inputs, not necessarily linked dependencies.
"""

import argparse
import hashlib
import json
import re
import sys
import tomllib
from pathlib import Path
from urllib.parse import quote


SHA256 = re.compile(r"[0-9a-f]{64}\Z")
REVISION = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})\Z")
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+~-]{0,127}\Z")
VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+~:-]{0,255}\Z")
LICENSE = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._+()/-]{0,255}\Z")


class InventoryError(ValueError):
    pass


def digest(data):
    return hashlib.sha256(data).hexdigest()


def read_file(path):
    try:
        data = Path(path).read_bytes()
    except OSError as exc:
        raise InventoryError("cannot read an input file") from exc
    if not data:
        raise InventoryError("an input file is empty")
    return data


def checked(value, pattern, label):
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise InventoryError("invalid " + label)
    return value


def alpine_packages(data):
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise InventoryError("invalid Alpine database encoding") from exc
    packages = []
    names = set()
    for record in re.split(r"\n\s*\n", text.strip()):
        fields = {}
        for line in record.splitlines():
            if len(line) < 2 or line[1] != ":":
                raise InventoryError("invalid Alpine database record")
            key, value = line[0], line[2:]
            if key in {"P", "V", "L"}:
                if key in fields:
                    raise InventoryError("duplicate Alpine package field")
                fields[key] = value
        name = checked(fields.get("P"), NAME, "Alpine package name")
        version = checked(fields.get("V"), VERSION, "Alpine package version")
        license_name = checked(fields.get("L"), LICENSE, "Alpine package license")
        if name in names:
            raise InventoryError("duplicate Alpine package")
        names.add(name)
        packages.append({"type": "library", "name": name, "version": version,
                         "purl": "pkg:apk/alpine/" + quote(name, safe="") + "@" + quote(version, safe=""),
                         "licenses": [{"license": {"name": license_name}}]})
    return sorted(packages, key=lambda item: (item["name"], item["version"]))


def locked_packages(data):
    try:
        lock = tomllib.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise InventoryError("invalid Cargo.lock") from exc
    if not isinstance(lock.get("version"), int) or not isinstance(lock.get("package"), list) or not lock["package"]:
        raise InventoryError("invalid Cargo.lock package list")
    packages = []
    seen = set()
    for package in lock["package"]:
        if not isinstance(package, dict):
            raise InventoryError("invalid locked package")
        name = checked(package.get("name"), NAME, "locked package name")
        version = checked(package.get("version"), VERSION, "locked package version")
        source = package.get("source")
        if source is None:
            kind = "workspace-or-path"
        elif isinstance(source, str) and source.startswith("registry+"):
            kind = "registry"
        elif isinstance(source, str) and source.startswith("git+"):
            kind = "git"
        else:
            raise InventoryError("unsupported locked package source")
        checksum = package.get("checksum")
        if checksum is not None:
            checked(checksum, SHA256, "locked package checksum")
        if kind == "registry" and checksum is None:
            raise InventoryError("registry package has no checksum")
        key = (name, version, kind)
        if key in seen:
            raise InventoryError("ambiguous locked package identity")
        seen.add(key)
        packages.append({"name": name, "version": version, "source_kind": kind,
                         "checksum_sha256": checksum})
    return sorted(packages, key=lambda item: (item["name"], item["version"], item["source_kind"]))


def build_manifest(binary, apk_db, cargo_lock, image_id, revision, components):
    if not image_id.startswith("sha256:") or not SHA256.fullmatch(image_id[7:]):
        raise InventoryError("invalid image ID")
    checked(revision, REVISION, "source revision")
    artifacts = []
    names = set()
    for declaration in components:
        name, separator, path = declaration.partition("=")
        checked(name, NAME, "component name")
        if not separator or not path or name in names:
            raise InventoryError("invalid or duplicate component declaration")
        names.add(name)
        artifacts.append({"name": name, "sha256": digest(read_file(path))})
    binary_data, apk_data, lock_data = map(read_file, (binary, apk_db, cargo_lock))
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "metadata": {"properties": [
            {"name": "ksip:image-id", "value": image_id},
            {"name": "ksip:source-revision", "value": revision},
            {"name": "ksip:runtime-binary-sha256", "value": digest(binary_data)},
            {"name": "ksip:alpine-installed-db-sha256", "value": digest(apk_data)},
            {"name": "ksip:cargo-lock-sha256", "value": digest(lock_data)},
            {"name": "ksip:declared-wasm-components", "value": json.dumps(sorted(artifacts, key=lambda x: x["name"]), sort_keys=True, separators=(",", ":"))},
            {"name": "ksip:locked-inputs-scope", "value": "Cargo.lock superset; not a linked dependency inventory"},
            {"name": "ksip:locked-inputs", "value": json.dumps(locked_packages(lock_data), sort_keys=True, separators=(",", ":"))},
        ]},
        "components": alpine_packages(apk_data),
    }


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise InventoryError("duplicate JSON field")
        result[key] = value
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("generate", "verify"))
    parser.add_argument("--binary", required=True)
    parser.add_argument("--apk-db", required=True)
    parser.add_argument("--cargo-lock", required=True)
    parser.add_argument("--image-id", required=True)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--component", action="append", default=[], metavar="NAME=PATH")
    parser.add_argument("--manifest", required=True)
    args = parser.parse_args(argv)
    try:
        manifest = build_manifest(args.binary, args.apk_db, args.cargo_lock, args.image_id, args.revision, args.component)
        if args.mode == "generate":
            input_paths = [args.binary, args.apk_db, args.cargo_lock] + [c.partition("=")[2] for c in args.component]
            target = Path(args.manifest)
            if target.is_symlink() or (target.exists() and any(target.samefile(p) for p in input_paths)):
                raise InventoryError("manifest must not overwrite an input")
            Path(args.manifest).write_text(json.dumps(manifest, sort_keys=True, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")
        else:
            try:
                existing = json.loads(read_file(args.manifest), object_pairs_hook=unique_object)
            except (ValueError, UnicodeDecodeError) as exc:
                raise InventoryError("invalid manifest JSON") from exc
            # Python considers True equal to 1. JSON comparisons must preserve the type.
            if json.dumps(existing, sort_keys=True) != json.dumps(manifest, sort_keys=True):
                raise InventoryError("manifest does not match fresh inputs")
        return 0
    except (InventoryError, OSError) as exc:
        # Avoid printing filesystem paths or raw untrusted input on failure.
        print("release inventory: " + (str(exc) if isinstance(exc, InventoryError) else "file operation failed"), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
