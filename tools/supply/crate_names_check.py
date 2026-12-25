#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""New crate names against an allow-list, with typosquat hints (RM0-20; SCM-017; ST-135 in CI).

Every Cargo.lock package with a source must be a crates.io package whose name is in the
allow-list. An unlisted name fails; if it resembles a listed name it is reported as a
LOOKALIKE. The hint is a heuristic: a name without one can still be a typosquat.
A package without a source (path or [patch] crate) must be a crate under ROOT/crates, at its
manifest's version, whose name is not in the allow-list.

CI must pass the allow-list of the base revision, or a change can list its own names.
This is not the mirror-side control of SCM-017; no mirror exists.

Usage: python3 tools/supply/crate_names_check.py [--lock Cargo.lock] [--allow FILE]
           [--root DIR (default: the lock file's directory)]
"""
import argparse
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from common import (CRATE_NAME, CRATES_IO, CannotCheck, first_party, lines,  # noqa: E402
                    lock_packages, run)

ALLOW = pathlib.Path(__file__).resolve().parent / "crate-names.allow"
CONFUSABLE = (("rn", "m"), ("vv", "w"), ("0", "o"), ("1", "l"), ("i", "l"))


def allow_list(path):
    names = set()
    for number, line in lines(path):
        if not CRATE_NAME.fullmatch(line):
            raise CannotCheck(f"{path}:{number}: not a crate name")
        if line in names:
            raise CannotCheck(f"{path}:{number}: duplicate name {line}")
        names.add(line)
    if not names:
        raise CannotCheck(f"{path}: empty allow-list")
    return names


def skeleton(name):
    """The name with case, separators and confusable characters folded."""
    name = name.lower().replace("-", "").replace("_", "")
    for seen, means in CONFUSABLE:
        name = name.replace(seen, means)
    return name


def distance(a, b):
    """Edit distance with adjacent transposition (optimal string alignment)."""
    previous2, previous = [], list(range(len(b) + 1))
    for i, x in enumerate(a, 1):
        current = [i]
        for j, y in enumerate(b, 1):
            best = min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + (x != y))
            if i > 1 and j > 1 and x == b[j - 2] and y == a[i - 2]:
                best = min(best, previous2[j - 2] + 1)
            current.append(best)
        previous2, previous = previous, current
    return previous[-1]


def lookalikes(name, allowed):
    limit = 1 if len(name) <= 5 else 2
    return sorted(other for other in allowed
                  if skeleton(name) == skeleton(other) or distance(name.lower(), other.lower()) <= limit)


def check(lock, allow, root):
    allowed = allow_list(allow)
    local = first_party(root)
    violations, present = [], set()
    for p in lock_packages(lock):
        name = p["name"]
        if p["source"] is None:
            if (name, p["version"]) not in local:
                violations.append(f"{name}@{p['version']}: no source and not a first-party crate")
            elif name in allowed:
                violations.append(f"{name}@{p['version']}: local crate has the name of an "
                                  "allow-listed registry crate")
            continue
        present.add(name)
        if p["source"] != CRATES_IO:
            violations.append(f"{name}@{p['version']}: source is not crates.io: {p['source']}")
        if name not in allowed:
            near = lookalikes(name, allowed)
            what = f"LOOKALIKE of {', '.join(near)}" if near else "not in the allow-list"
            violations.append(f"{name}@{p['version']}: {what}")
    notes = [f"NOTE: allow-listed but not in the lock file: {n}" for n in sorted(allowed - present)]
    return violations, notes, f"{len(present)} registry crate name(s) checked against {len(allowed)}"


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--lock", type=pathlib.Path, default=pathlib.Path("Cargo.lock"))
    ap.add_argument("--allow", type=pathlib.Path, default=ALLOW)
    ap.add_argument("--root", type=pathlib.Path, help="tree that holds the first-party crates/")
    args = ap.parse_args(argv)
    return run("crate-names-check", lambda: check(args.lock, args.allow, args.root or args.lock.parent))


if __name__ == "__main__":
    sys.exit(main())
