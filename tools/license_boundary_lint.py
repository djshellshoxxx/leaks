#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Licence boundary lint (specs/24 §4, BIZ-001, BIZ-002; ADR-020, ADR-031; 36 §review table).

Checks, offline and from the tree only:
  1. every crate is in the inventory (crates/*, crates/*/fuzz; any other manifest or workspace
     member is an error) and declares the licence the specs require: `Apache-2.0 OR MIT` for
     candor-core and candor-safefs, else AGPL-3.0-or-later;
  2. every file of the tree that spdx_headers.EXEMPT does not name has an SPDX header in its
     first 5 lines that matches its crate (AGPL-3.0-or-later outside crates), and no second
     header with another licence;
  3. target paths, build scripts, #[path] and include! stay inside their crate;
  4. no crate depends on a git/alternative-registry source, on a path crate outside the
     inventory, or (permissive crates, non-dev) on an AGPL crate; no [patch]/[replace] in any
     manifest, no source-changing key in any .cargo/config{,.toml}, and every Cargo.lock names
     only first-party crates and crates.io;
  5. deny.toml allows only the reviewed licences in DENY_ALLOW, without exceptions,
     relabelling (clarify), ignored private crates or excluded crates (BIZ-002).
Licences of third-party registry crates are cargo-deny's job, not this lint's.

Every crate in this repository is Trust Path (LICENSE; ADR-020: EE modules are separate
works kept elsewhere). Departures are listed in DEVIATIONS below and in
spdx_headers.HEADER_DEBT, each dated.

Exit codes: 0 clean (deviations are printed), 1 violations, 2 could not check
(unreadable or malformed input, symlink, or a size/count bound exceeded).

Usage: python3 tools/license_boundary_lint.py [--root DIR] [--self-test]
"""
import argparse
import pathlib
import posixpath
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import cargo_tree  # noqa: E402
import spdx_headers  # noqa: E402
from lint_io import MAX_BYTES, CannotCheck  # noqa: E402,F401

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

# BIZ-002: the reviewed allow-list of deny.toml (36 §4, 28 §5.2). A new licence is added here in
# the same reviewed change; a missing one is only stricter.
DENY_ALLOW = frozenset({
    AGPL, "Apache-2.0", "Apache-2.0 WITH LLVM-exception", "MIT", "MIT-0", "BSD-2-Clause", "BSD-3-Clause",
    "ISC", "0BSD", "Zlib", "CC0-1.0", "Unlicense", "BSL-1.0", "Unicode-3.0", "Unicode-DFS-2016", "MPL-2.0",
    "CDLA-Permissive-2.0"})
DENY_LICENCE_KEYS = frozenset({"allow", "confidence-threshold", "exceptions", "private",
                               "unused-allowed-license", "unused-license-exception"})
MIN_CONFIDENCE = 0.8  # cargo-deny's default


class Result:
    def __init__(self):
        self.errors, self.warnings, self.deviations = [], [], []
        self.crates = self.files = 0


def expected_licence(name):
    return DUAL if name in SPEC_DUAL else AGPL


def check_licences(crates, res):
    for rel, c in crates.items():
        where = f"{rel}/Cargo.toml"
        if c["licence"] is None:
            res.errors.append((where, "no `license` SPDX expression (license-file is not accepted)"))
            continue
        if "license-file" in c["toml"].get("package", {}):
            res.errors.append((where, "`license-file` beside `license` names a second licence text"))
        want = expected_licence(c["owner"])
        dev = DEVIATIONS.get(c["owner"])
        if dev and c["licence"] == dev[0]:
            res.deviations.append(f"{where}: {c['owner']} is '{dev[0]}' (recorded {dev[1]}): {dev[2]}")
            continue
        if dev and c["licence"] == want:
            res.errors.append((where, f"stale DEVIATIONS entry for {c['owner']}: licence now matches; remove it"))
        if c["licence"] != want:
            res.errors.append((where, f"licence '{c['licence']}'; specs/24 requires '{want}'"))


def header_licence(crates):
    """Headers follow the declared licence; a wrong declaration is reported once, above."""
    def wanted(rel):
        parts = rel.split("/")
        if parts[0] != "crates" or len(parts) < 3:
            return AGPL
        owner = crates.get("/".join(parts[:3])) or crates.get("/".join(parts[:2]))
        return (owner and owner["licence"]) or expected_licence(parts[1])
    return wanted


def check_deny(root, tree, res):
    def error(msg):
        res.errors.append(("deny.toml", msg))

    if "deny.toml" not in tree:
        raise CannotCheck("deny.toml not found")
    for f in tree:
        if posixpath.basename(f) in ("deny.toml", ".deny.toml") and f != "deny.toml":
            res.errors.append((f, "second cargo-deny configuration"))
    deny = cargo_tree.load_toml(root, "deny.toml")
    lic, graph = deny.get("licenses", {}), deny.get("graph", {})
    for i in lic.get("allow", []):
        if i not in DENY_ALLOW:
            error(f"allows '{i}', which is not on the reviewed list (BIZ-002)")
    for exc in lic.get("exceptions", []):
        error(f"licence exception for '{exc.get('crate', exc.get('name'))}': {exc.get('allow')}")
    for key in sorted(set(lic) - DENY_LICENCE_KEYS):
        error(f"[licenses] {key} is not a reviewed key; it can relabel or hide a licence")
    if lic.get("private", {}).get("ignore", False) is not False:
        error("[licenses.private] ignore hides first-party crates")
    if lic.get("confidence-threshold", MIN_CONFIDENCE) < MIN_CONFIDENCE:
        error(f"[licenses] confidence-threshold is below {MIN_CONFIDENCE}")
    for key in ("exclude", "exclude-unpublished"):
        if graph.get(key):
            error(f"[graph] {key} hides crates from cargo-deny")


def run_lint(root=ROOT):
    root = pathlib.Path(root).resolve()
    res = Result()
    if not (root / "Cargo.toml").is_file():
        raise CannotCheck(f"{root}: no Cargo.toml")
    try:
        cargo = cargo_tree.Cargo(root, cargo_tree.scan(root))
        res.crates = len(cargo.crates)
        checked = [f for f in cargo.tree if spdx_headers.exempt(f) is None]
        cargo_tree.check_inventory(cargo, res.errors)
        check_licences(cargo.crates, res)
        cargo_tree.check_sources(cargo, frozenset(checked), res.errors)
        cargo_tree.check_dependencies(cargo, (AGPL, DUAL), DUAL, res.errors)
        cargo_tree.check_substitution(cargo, res.errors)
        spdx_headers.check_headers(root, checked, header_licence(cargo.crates), res)
        check_deny(root, cargo.tree, res)
    except (AttributeError, TypeError, ValueError) as e:
        raise CannotCheck(f"a manifest or configuration has an unexpected structure ({e})") from e
    res.errors = sorted(set(res.errors))
    return res


def self_test():
    suite = unittest.defaultTestLoader.discover(str(ROOT / "tools" / "tests"), "test_license_*.py")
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
    except (CannotCheck, OSError) as e:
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
