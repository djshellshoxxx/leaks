#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""14-day dependency cooldown over Cargo.lock (RM0-19; SCM-012; 28 §5.1 item 4).

Offline: publication times come from a file, one line per crate version:

    <name> <version> <crates.io created_at as YYYY-MM-DDTHH:MM:SSZ>

This tool does not fetch or verify those times; the result is only as good as the file.
A checked package without a time, or from a source other than crates.io, fails.
A package without a source must be a crate under ROOT/crates, at its manifest's version; those
are counted, not checked.

Usage: python3 tools/supply/cooldown_check.py --published FILE [--lock Cargo.lock]
           [--base-lock FILE] [--security-fix NAME@VERSION ...] [--now TIME]
           [--root DIR (default: the lock file's directory)]
"""
import argparse
import datetime as dt
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from common import CRATES_IO, CannotCheck, first_party, lines, lock_packages, run  # noqa: E402

MIN_AGE = dt.timedelta(days=14)


def timestamp(text):
    try:
        return dt.datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.UTC)
    except ValueError as e:
        raise CannotCheck(f"not a YYYY-MM-DDTHH:MM:SSZ time: {text!r}") from e


def published_times(path):
    times = {}
    for number, line in lines(path):
        fields = line.split()
        if len(fields) != 3:
            raise CannotCheck(f"{path}:{number}: expected '<name> <version> <time>'")
        key = (fields[0], fields[1])
        if key in times:
            raise CannotCheck(f"{path}:{number}: second entry for {fields[0]} {fields[1]}")
        times[key] = timestamp(fields[2])
    return times


def check(lock, published, now, root, base_lock=None, security_fix=()):
    """`base_lock` limits the check to entries that are not already in it, unchanged."""
    times = published_times(published)
    own = first_party(root)
    packages = lock_packages(lock)
    if base_lock is not None:
        old = [tuple(p.values()) for p in lock_packages(base_lock)]
        packages = [p for p in packages if tuple(p.values()) not in old]
    waivable = set(security_fix)
    violations, notes, checked, local = [], [], 0, 0
    for p in packages:
        label = f"{p['name']}@{p['version']}"
        if p["source"] is None:
            if (p["name"], p["version"]) in own:
                local += 1
            else:
                violations.append(f"{label}: no source and not a first-party crate; "
                                  "its age cannot be checked")
            continue
        checked += 1
        if p["source"] != CRATES_IO:
            violations.append(f"{label}: source is not crates.io: {p['source']}")
            continue
        when = times.get((p["name"], p["version"]))
        young = when is None or now - when < MIN_AGE
        if young and label in waivable:
            waivable.discard(label)
            notes.append(f"WAIVED (--security-fix): {label}; this tool does not verify "
                         "the label or the diff review")
        elif when is None:
            violations.append(f"{label}: no publication time in {published}")
        elif young:
            violations.append(f"{label}: published {when:%Y-%m-%d %H:%M}Z, "
                              f"younger than {MIN_AGE.days} days")
    violations += [f"--security-fix {w}: matches no package that needs it" for w in sorted(waivable)]
    scope = "new or changed against base" if base_lock is not None else "all"
    return violations, notes, f"{checked} registry package(s) checked ({scope}), {local} local skipped"


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--lock", type=pathlib.Path, default=pathlib.Path("Cargo.lock"))
    ap.add_argument("--published", type=pathlib.Path, required=True)
    ap.add_argument("--base-lock", type=pathlib.Path)
    ap.add_argument("--security-fix", action="append", default=[], metavar="NAME@VERSION")
    ap.add_argument("--now", help="check time; default: the current UTC time")
    ap.add_argument("--root", type=pathlib.Path, help="tree that holds the first-party crates/")
    args = ap.parse_args(argv)
    return run("cooldown-check", lambda: check(
        args.lock, args.published,
        timestamp(args.now) if args.now else dt.datetime.now(dt.UTC),
        args.root or args.lock.parent, args.base_lock, args.security_fix))


if __name__ == "__main__":
    sys.exit(main())
