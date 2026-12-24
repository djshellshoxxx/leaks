#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""SBOM completeness: every Cargo.lock package is a component of the given CycloneDX JSON
(RM0-17; 28 SCM-043).

A package counts as present only through a "pkg:cargo/<name>@<version>" purl. A crates.io
lock entry needs a checksum and a component whose purl names no other origin (download_url,
vcs_url, repository_url) and that carries its SHA-256. A path or git entry with the same name
and version as a crates.io entry needs its own component, one that names an origin. Several SBOMs
(scripts/sbom.sh writes one per crate) are checked as their union.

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
from common import CRATES_IO, CannotCheck, lock_packages, read, run  # noqa: E402

MAX_SBOM_BYTES = 32 * 1024 * 1024
# purl qualifiers that say a component did not come from crates.io
ORIGINS = {"download_url", "vcs_url", "repository_url"}


def _unique(pairs):
    out = dict(pairs)
    if len(out) != len(pairs):
        raise CannotCheck("duplicate key in SBOM JSON")
    return out


def cargo_components(path):
    """{(name, version, from crates.io): set of SHA-256} of the cargo components of one file."""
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
        package, _, query = purl[len("pkg:cargo/"):].split("#")[0].partition("?")
        registry = not ORIGINS & {item.split("=")[0].lower() for item in query.split("&")}
        name, at, version = package.partition("@")
        if not (name and at and version):
            raise CannotCheck(f"{path}: cargo purl without name and version: {purl}")
        key = (urllib.parse.unquote(name), urllib.parse.unquote(version), registry)
        hashes = found.setdefault(key, set())
        hashes.update(h["content"].lower() for h in component.get("hashes", []) if h["alg"] == "SHA-256")
    return found


def check(lock, sboms):
    found = {}
    for path in sboms:
        for key, hashes in cargo_components(path).items():
            found.setdefault(key, set()).update(hashes)
    violations, keys = [], set()
    packages = lock_packages(lock)
    present = {(name, version) for name, version, _ in found}
    registry_keys = {(p["name"], p["version"]) for p in packages if p["source"] == CRATES_IO}
    for p in packages:
        key = (p["name"], p["version"])
        keys.add(key)
        label = f"{key[0]}@{key[1]}"
        from_registry = p["source"] == CRATES_IO
        # A twin of a crates.io package must not be covered by that package's component.
        wanted = (True,) if from_registry else (False,) if key in registry_keys else (True, False)
        match = [found[(*key, registry)] for registry in wanted if (*key, registry) in found]
        hashes = set().union(*match)
        if key not in present:
            violations.append(f"{label}: not in the SBOM")
        elif not match:
            other = "non-registry" if from_registry else "registry"
            violations.append(f"{label}: only a {other} component in the SBOM")
        elif from_registry and not p["checksum"]:
            violations.append(f"{label}: no checksum in the lock file")
        elif p["checksum"] and not hashes:
            violations.append(f"{label}: no SHA-256 in the SBOM")
        elif p["checksum"] and hashes != {p["checksum"].lower()}:
            violations.append(f"{label}: SBOM SHA-256 differs from the lock checksum")
    notes = [f"NOTE: in the SBOM but not in the lock file: {n}@{v}" for n, v in sorted(present - keys)]
    return violations, notes, f"{len(packages)} lock package(s) checked against {len(sboms)} SBOM file(s)"


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--lock", type=pathlib.Path, default=pathlib.Path("Cargo.lock"))
    ap.add_argument("sbom", type=pathlib.Path, nargs="+")
    args = ap.parse_args(argv)
    return run("sbom-check", lambda: check(args.lock, args.sbom))


if __name__ == "__main__":
    sys.exit(main())
