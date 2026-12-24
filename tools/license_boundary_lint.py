#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Licence boundary lint (specs/24 §4, BIZ-001, BIZ-002; ADR-020, ADR-031; 36 §review table).

Checks, offline and from the tree only:
  1. every first-party crate (crates/*, crates/*/fuzz) declares the licence the specs
     require: `Apache-2.0 OR MIT` for candor-core and candor-safefs, else AGPL-3.0-or-later;
  2. every source file has an SPDX header in its first 5 lines that matches its crate
     (AGPL-3.0-or-later outside crates);
  3. no crate depends on a git/alternative-registry source, on a path crate outside the
     inventory, or (permissive crates, non-dev) on an AGPL crate; no [patch]/[replace];
  4. deny.toml does not allow a non-OSI source-available licence (BIZ-002).
Licences of third-party registry crates are cargo-deny's job, not this lint's.

Every crate in this repository is Trust Path (LICENSE; ADR-020: EE modules are separate
works kept elsewhere). Departures are listed in DEVIATIONS / HEADER_DEBT below, each dated.

Exit codes: 0 clean (deviations are printed), 1 violations, 2 could not check
(unreadable or malformed input, symlink, or a size/count bound exceeded).

Usage: python3 tools/license_boundary_lint.py [--root DIR] [--self-test]
"""
import argparse
import os
import pathlib
import re
import sys
import tomllib
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent

AGPL = "AGPL-3.0-or-later"
DUAL = "Apache-2.0 OR MIT"
SPEC_DUAL = frozenset({"candor-core", "candor-safefs"})  # ADR-031, BIZ-001

# crate -> (licence tolerated, date recorded, reason). An entry that no longer applies is an ERROR.
DEVIATIONS = {
    "candor-safe-read": (DUAL, "2026-12-24",
                         "ADR-031 and BIZ-001 name only candor-core and candor-safefs; "
                         "awaiting the owner's decision (amend the specs or relicense)"),
}
# Files known to lack a header: path -> date recorded. A fixed entry is a WARN (remove it).
HEADER_DEBT = {
    "crates/candor-safe-read/Cargo.toml": "2026-12-24",
    "crates/candor-safefs/Cargo.toml": "2026-12-24",
    "crates/candor-source-ui/Cargo.toml": "2026-12-24",
    ".github/workflows/fuzz-nightly.yml": "2026-12-24",
    "Cargo.toml": "2026-12-24",
}
FORBIDDEN_IDS = ("BUSL-", "SSPL-", "Elastic-", "FSL-", "LicenseRef-")  # BIZ-002

SCAN_DIRS = ("crates", "tools", "scripts", "deploy", ".github")  # not supply-chain/: cargo-vet rewrites those files
ROOT_FILES = ("Cargo.toml", "Makefile", "deny.toml", "clippy.toml")
SUFFIXES = frozenset(".rs .sh .py .sql .toml .html .css .ftl .yml .yaml .service .socket .timer .nft .conf".split())
SKIP_DIRS = frozenset({"target", "corpus", "artifacts", "coverage", "__pycache__", "node_modules"})
SKIP_PREFIXES = ("tools/tests/fixtures",)
MAX_FILES = 20000
MAX_BYTES = 2 * 1024 * 1024
HEADER_LINES = 5
SPDX_RE = re.compile(r"SPDX-License-Identifier:[ \t]*(.*?)[ \t]*(?:\*/|-->|-?#\}|$)")


class CannotCheck(Exception):
    pass


class Result:
    def __init__(self):
        self.errors, self.warnings, self.deviations = [], [], []
        self.crates = self.files = 0


def read(path):
    if path.is_symlink():
        raise CannotCheck(f"{path}: symlink")
    with path.open("rb") as f:
        data = f.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise CannotCheck(f"{path}: larger than {MAX_BYTES} bytes")
    return data.decode("utf-8")


def load_toml(path):
    try:
        return tomllib.loads(read(path))
    except tomllib.TOMLDecodeError as e:
        raise CannotCheck(f"{path}: {e}") from e


def walk(root):
    """Sorted repo-relative source files in the scanned areas."""
    out = [n for n in ROOT_FILES if (root / n).is_file()]
    seen = 0
    for top in SCAN_DIRS:
        for base, dirs, files in os.walk(root / top):
            rel = pathlib.Path(base).relative_to(root).as_posix()
            for d in dirs:
                if (pathlib.Path(base) / d).is_symlink():
                    raise CannotCheck(f"{rel}/{d}: symlink")
            dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and f"{rel}/{d}" not in SKIP_PREFIXES)
            seen += len(files)
            if seen > MAX_FILES:
                raise CannotCheck(f"more than {MAX_FILES} files")
            out += [f"{rel}/{f}" for f in files if pathlib.PurePosixPath(f).suffix in SUFFIXES]
    return sorted(out)


def expected_licence(name):
    return DUAL if name in SPEC_DUAL else AGPL


def inventory(root, ws, res):
    """crate dir (repo-relative) -> {name, licence, toml}."""
    crates = {}
    dirs = sorted(root.glob("crates/*/Cargo.toml")) + sorted(root.glob("crates/*/fuzz/Cargo.toml"))
    for manifest in dirs:
        toml = load_toml(manifest)
        pkg = toml.get("package", {})
        rel = manifest.parent.relative_to(root).as_posix()
        lic = pkg.get("license")
        if isinstance(lic, dict) and lic.get("workspace") is True:
            lic = ws.get("package", {}).get("license")
        fuzz = rel.endswith("/fuzz")
        # A fuzz crate takes the licence of the crate it fuzzes.
        owner = rel.split("/")[1]
        crates[rel] = {"name": pkg.get("name", owner), "owner": owner, "fuzz": fuzz,
                       "licence": lic if isinstance(lic, str) else None, "toml": toml}
    if not crates:
        raise CannotCheck("no crates found under crates/")
    res.crates = len(crates)
    return crates


def check_licences(crates, res):
    for rel, c in crates.items():
        where = f"{rel}/Cargo.toml"
        if c["licence"] is None:
            res.errors.append((where, "no `license` SPDX expression (license-file is not accepted)"))
            continue
        want = expected_licence(c["owner"])
        dev = DEVIATIONS.get(c["owner"])
        if dev and c["licence"] == dev[0]:
            res.deviations.append(f"{where}: {c['owner']} is '{dev[0]}' (recorded {dev[1]}): {dev[2]}")
            continue
        if dev and c["licence"] == want:
            res.errors.append((where, f"stale DEVIATIONS entry for {c['owner']}: licence now matches; remove it"))
        if c["licence"] != want:
            res.errors.append((where, f"licence '{c['licence']}'; specs/24 requires '{want}'"))


def dependency_tables(toml):
    tables = [toml] + list(toml.get("target", {}).values())
    for t in tables:
        for kind in ("dependencies", "dev-dependencies", "build-dependencies"):
            for name, spec in t.get(kind, {}).items():
                yield kind, name, spec


def check_dependencies(root, ws, crates, res):
    permissive = {c["owner"] for c in crates.values() if c["licence"] == DUAL}
    ws_deps = ws.get("workspace", {}).get("dependencies", {})
    for section in ("patch", "replace"):
        if section in ws:
            res.errors.append(("Cargo.toml", f"[{section}] can substitute an unreviewed source"))
    for rel, c in crates.items():
        where = f"{rel}/Cargo.toml"
        for kind, name, spec in dependency_tables(c["toml"]):
            base = root / rel
            if isinstance(spec, dict) and spec.get("workspace") is True:
                spec, base = ws_deps.get(name), root
                if spec is None:
                    res.errors.append((where, f"dependency '{name}': not in [workspace.dependencies]"))
                    continue
            if not isinstance(spec, dict):
                continue
            if any(k in spec for k in ("git", "registry", "registry-index")):
                res.errors.append((where, f"dependency '{name}': git or alternative-registry source"))
                continue
            if "path" not in spec:
                continue
            target = os.path.relpath(os.path.normpath(base / spec["path"]), root).replace(os.sep, "/")
            dep = crates.get(target)
            if dep is None or dep["licence"] not in (AGPL, DUAL):
                res.errors.append((where, f"dependency '{name}': path '{target}' is not an allowed first-party crate"))
            elif c["owner"] in permissive and dep["owner"] not in permissive and kind != "dev-dependencies" \
                    and not c["fuzz"]:
                res.errors.append((where, f"dependency '{name}': permissive crate depends on a {AGPL} crate"))


def check_headers(root, crates, files, res):
    debt_seen = set()
    for rel in files:
        parts = rel.split("/")
        owner = None
        if parts[0] == "crates" and len(parts) > 2:
            key = "/".join(parts[:3]) if parts[2] == "fuzz" else "/".join(parts[:2])
            owner = crates.get(key) or crates.get("/".join(parts[:2]))
        want = AGPL
        if owner is not None:
            # Headers follow the declared licence; a wrong declaration is reported once, above.
            want = owner["licence"] or expected_licence(owner["owner"])
        head = read(root / rel).splitlines()[:HEADER_LINES]
        found = next((m.group(1) for m in map(SPDX_RE.search, head) if m), None)
        res.files += 1
        if rel in HEADER_DEBT:
            debt_seen.add(rel)
            if found is None:
                res.deviations.append(f"{rel}: missing SPDX header (recorded {HEADER_DEBT[rel]})")
                continue
            res.warnings.append(f"{rel}: has a header now; remove it from HEADER_DEBT")
        if found is None:
            res.errors.append((rel, "missing SPDX-License-Identifier header"))
        elif found != want:
            res.errors.append((rel, f"SPDX '{found}' differs from required '{want}'"))


def check_deny(root, res):
    path = root / "deny.toml"
    if not path.is_file():
        raise CannotCheck("deny.toml not found")
    lic = load_toml(path).get("licenses", {})
    ids = list(lic.get("allow", []))
    for exc in lic.get("exceptions", []):
        ids += exc.get("allow", [])
    for i in ids:
        if str(i).startswith(FORBIDDEN_IDS):
            res.errors.append(("deny.toml", f"allows '{i}' (BIZ-002: no source-available licence)"))


def run_lint(root=ROOT):
    root = pathlib.Path(root).resolve()
    res = Result()
    if not (root / "Cargo.toml").is_file():
        raise CannotCheck(f"{root}: no Cargo.toml")
    ws = load_toml(root / "Cargo.toml")
    crates = inventory(root, ws, res)
    check_licences(crates, res)
    check_dependencies(root, ws, crates, res)
    check_headers(root, crates, walk(root), res)
    check_deny(root, res)
    res.errors.sort()
    return res


def self_test():
    suite = unittest.defaultTestLoader.discover(str(ROOT / "tools" / "tests"), "test_license_boundary_lint.py")
    return 0 if unittest.TextTestRunner(verbosity=1).run(suite).wasSuccessful() else 1


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--root", default=ROOT)
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args(argv)
    if args.self_test:
        return self_test()
    try:
        res = run_lint(args.root)
    except (CannotCheck, OSError, UnicodeDecodeError) as e:
        print(f"CANNOT CHECK {e}", file=sys.stderr)
        return 2
    for d in res.deviations:
        print(f"DEVIATION {d}")
    for w in res.warnings:
        print(f"WARN      {w}")
    for where, msg in res.errors:
        print(f"ERROR     {where}: {msg}")
    print(f"{res.crates} crates, {res.files} files; {len(res.errors)} errors, "
          f"{len(res.warnings)} warnings, {len(res.deviations)} known deviations")
    return 1 if res.errors else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
