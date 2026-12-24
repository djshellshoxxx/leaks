#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Compare the artefacts of two builders byte for byte (RM7 R25; 28 SCM-031; 33 §5.3).

Each side is a directory of artefacts (hashed here) or a SHA256SUMS file, such as the
REPRO_SUMS_OUT of scripts/repro-check.sh. --expect lists the artefact names a release must
have, one per line; a missing or unlisted artefact fails.

A pass means only that the two inputs hold the same names and hashes. It does not show that
two independent builders made them, or check signatures, tags or provenance.

Usage: python3 tools/supply/compare_builds.py --expect FILE BUILD_A BUILD_B
"""
import argparse
import hashlib
import os
import pathlib
import re
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from common import CannotCheck, lines, run, walk  # noqa: E402

SUM_LINE = re.compile(r"([0-9a-f]{64}) [ *](.+)")


def sha256_file(path):
    if not path.is_file():
        raise CannotCheck(f"{path}: not a regular file")
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def artefacts(source):
    """{name: sha256} of one side."""
    if source.is_dir():
        out = {name: sha256_file(source / name) for name in walk(source)}
    else:
        out = {}
        for number, line in lines(source):
            match = SUM_LINE.fullmatch(line)
            if not match:
                raise CannotCheck(f"{source}:{number}: not a sha256sum line")
            name = match.group(2).removeprefix("./")
            if name in out:
                raise CannotCheck(f"{source}:{number}: second entry for {name}")
            out[name] = match.group(1)
    if not out:
        raise CannotCheck(f"{source}: no artefacts")
    return out


def check(a, b, expect):
    if os.path.samefile(a, b):
        raise CannotCheck("both sides are the same file or directory")
    wanted = {line.removeprefix("./") for _, line in lines(expect)}
    if not wanted:
        raise CannotCheck(f"{expect}: no expected artefacts")
    left, right = artefacts(a), artefacts(b)
    violations = []
    for name in sorted(wanted | set(left) | set(right)):
        if name not in wanted:
            violations.append(f"{name}: not in {expect}")
        for side, have in (("A", left), ("B", right)):
            if name not in have:
                violations.append(f"{name}: missing from build {side}")
        if name in left and name in right and left[name] != right[name]:
            violations.append(f"{name}: differs (A {left[name]}, B {right[name]})")
    notes = ["NOTE: builder independence, signatures and provenance are not checked"]
    return violations, notes, f"{len(wanted)} expected artefact(s) compared"


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--expect", type=pathlib.Path, required=True)
    ap.add_argument("build_a", type=pathlib.Path)
    ap.add_argument("build_b", type=pathlib.Path)
    args = ap.parse_args(argv)
    return run("compare-builds", lambda: check(args.build_a, args.build_b, args.expect))


if __name__ == "__main__":
    sys.exit(main())
