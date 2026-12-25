#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Shared input reading and exit codes for the supply-chain checks in tools/supply/.

Exit codes of every check: 0 pass, 1 violation, 2 could not check.
"""
import pathlib
import re
import sys
import tomllib

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from cargo_tree import CRATES_IO  # noqa: E402
from lint_io import CannotCheck, read, walk  # noqa: E402,F401

CRATE_NAME = re.compile(r"[A-Za-z0-9_-]{1,64}")
VERSION = re.compile(r"[0-9A-Za-z.+-]{1,128}")


def lines(path):
    """(line number, stripped line) of a text input, without blank and '#' lines."""
    for number, line in enumerate(read(path).splitlines(), 1):
        line = line.strip()
        if line and not line.startswith("#"):
            yield number, line


def lock_packages(path):
    """The [[package]] entries of a Cargo.lock as dicts with name, version, source, checksum."""
    try:
        lock = tomllib.loads(read(path))
    except tomllib.TOMLDecodeError as e:
        raise CannotCheck(f"{path}: {e}") from e
    entries = lock.get("package")
    if not isinstance(entries, list) or not entries:
        raise CannotCheck(f"{path}: no [[package]] entries")
    out, seen = [], set()
    for entry in entries:
        if not isinstance(entry, dict):
            raise CannotCheck(f"{path}: package entry is not a table")
        pkg = {key: entry.get(key) for key in ("name", "version", "source", "checksum")}
        if not (isinstance(pkg["name"], str) and CRATE_NAME.fullmatch(pkg["name"])
                and isinstance(pkg["version"], str) and VERSION.fullmatch(pkg["version"])
                and all(pkg[k] is None or isinstance(pkg[k], str) for k in ("source", "checksum"))):
            raise CannotCheck(f"{path}: malformed package entry {entry.get('name')!r}")
        key = (pkg["name"], pkg["version"], pkg["source"])
        if key in seen:
            raise CannotCheck(f"{path}: duplicate package {pkg['name']} {pkg['version']}")
        seen.add(key)
        out.append(pkg)
    return out


def _manifest(path):
    try:
        return tomllib.loads(read(path))
    except tomllib.TOMLDecodeError as e:
        raise CannotCheck(f"{path}: {e}") from e


def first_party(root):
    """(name, version) of the manifests at root/crates/* and root/crates/*/fuzz.

    Only these may appear in a lock file without a source; anything else there is a path or
    [patch] crate that no registry check covers.
    """
    crates = set()
    for pattern in ("crates/*/Cargo.toml", "crates/*/fuzz/Cargo.toml"):
        for path in sorted(root.glob(pattern)):
            manifest = _manifest(path)
            package = manifest.get("package")
            if not (isinstance(package, dict) and isinstance(package.get("name"), str)):
                raise CannotCheck(f"{path}: no package name")
            version = package.get("version", "0.0.0")  # cargo's default
            if isinstance(version, dict) and version.get("workspace") is True:
                workspace = manifest.get("workspace")
                if workspace is None:
                    workspace = _manifest(root / "Cargo.toml").get("workspace", {})
                version = workspace.get("package", {}).get("version")
            if not isinstance(version, str):
                raise CannotCheck(f"{path}: no package version")
            crates.add((package["name"], version))
    if not crates:
        raise CannotCheck(f"{root}: no first-party crates under crates/")
    return crates


def run(name, check):
    """Run `check()` -> (violations, notes, summary) and turn it into an exit code.

    Anything that stops the check, including an unexpected error, is exit 2.
    """
    try:
        violations, notes, summary = check()
    except CannotCheck as e:
        print(f"{name}: CANNOT CHECK: {e}", file=sys.stderr)
        return 2
    except Exception as e:  # noqa: BLE001 - fail closed, never pass or look like a finding
        print(f"{name}: CANNOT CHECK: {type(e).__name__}: {e}", file=sys.stderr)
        return 2
    for note in notes:
        print(f"{name}: {note}")
    for violation in violations:
        print(f"{name}: FAIL: {violation}", file=sys.stderr)
    print(f"{name}: {summary}; {len(violations)} violation(s)")
    return 1 if violations else 0
