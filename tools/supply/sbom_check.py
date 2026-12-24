#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""SBOM completeness: every Cargo.lock package is a component of the given CycloneDX JSON
(RM0-17; 28 SCM-043).

A package counts as present only through a "pkg:cargo/<name>@<version>" purl. Where the
component carries a SHA-256, it must equal the lock checksum. Several SBOMs (scripts/sbom.sh
writes one per crate) are checked as their union.

The reference is Cargo.lock, not `cargo auditable` data (not built here), so SCM-043 is not
met by this check alone. CycloneDX version, CBOM and signatures are not checked.

Usage: python3 tools/supply/sbom_check.py [--lock Cargo.lock] SBOM.cdx.json [...]
"""
import argparse
import json
import pathlib
import sys
import urllib.parse

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from common import CannotCheck, lock_packages, read, run  # noqa: E402

MAX_SBOM_BYTES = 32 * 1024 * 1024


def _unique(pairs):
    out = dict(pairs)
    if len(out) != len(pairs):
        raise CannotCheck("duplicate key in SBOM JSON")
    return out


def cargo_components(path):
    """{(name, version): set of SHA-256} of the cargo components of one CycloneDX file."""
    try:
        bom = json.loads(read(path, MAX_SBOM_BYTES), object_pairs_hook=_unique)
    except json.JSONDecodeError as e:
        raise CannotCheck(f"{path}: {e}") from e
    if not (isinstance(bom, dict) and bom.get("bomFormat") == "CycloneDX"
            and isinstance(bom.get("specVersion"), str)):
        raise CannotCheck(f"{path}: not a CycloneDX JSON document")
    metadata = bom.get("metadata", {})
    todo = list(bom.get("components", []))
    if "component" in metadata:
        todo.append(metadata["component"])
    found = {}
    while todo:
        component = todo.pop()
        todo += component.get("components", [])
        purl = component.get("purl")
        if not (isinstance(purl, str) and purl.startswith("pkg:cargo/")):
            continue
        package = purl[len("pkg:cargo/"):].split("#")[0].split("?")[0]
        name, at, version = package.partition("@")
        if not (name and at and version):
            raise CannotCheck(f"{path}: cargo purl without name and version: {purl}")
        hashes = found.setdefault((urllib.parse.unquote(name), urllib.parse.unquote(version)), set())
        hashes.update(h["content"].lower() for h in component.get("hashes", []) if h["alg"] == "SHA-256")
    return found


def check(lock, sboms):
    found = {}
    for path in sboms:
        for key, hashes in cargo_components(path).items():
            found.setdefault(key, set()).update(hashes)
    violations, keys = [], set()
    packages = lock_packages(lock)
    for p in packages:
        key = (p["name"], p["version"])
        keys.add(key)
        if key not in found:
            violations.append(f"{key[0]}@{key[1]}: not in the SBOM")
        elif p["checksum"] and found[key] - {p["checksum"].lower()}:
            violations.append(f"{key[0]}@{key[1]}: SBOM SHA-256 differs from the lock checksum")
    notes = [f"NOTE: in the SBOM but not in the lock file: {n}@{v}" for n, v in sorted(set(found) - keys)]
    return violations, notes, f"{len(packages)} lock package(s) checked against {len(sboms)} SBOM file(s)"


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--lock", type=pathlib.Path, default=pathlib.Path("Cargo.lock"))
    ap.add_argument("sbom", type=pathlib.Path, nargs="+")
    args = ap.parse_args(argv)
    return run("sbom-check", lambda: check(args.lock, args.sbom))


if __name__ == "__main__":
    sys.exit(main())
