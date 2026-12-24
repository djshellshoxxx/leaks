#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Report (not a gate): which ST-* / AT-* ids of specs/29 and specs/30 are mentioned in
no test, fuzz target, script or workflow.

A mention is textual evidence only: it does not show the test exists or passes.
Counted: `ST-040`, slash lists (`ST-040/041`), and functions whose name starts with the id
(`fn st_040_...`, `def test_st_040_...`). Not counted: `ST-003-like` / `-class`; src files
outside their `#[cfg(test)]` items (tests.rs and src/tests/ count in full); README and other
prose. A line that says the id is not covered (`ST-006 is not implemented yet`) is not
counted and is listed. Ranges (`AT-020..024`) count the first id only and are listed, never
expanded.

Exit codes: 0 report produced (whatever it says), 2 could not produce it (no catalog,
unreadable input, symlink, or a size/count bound exceeded).

Usage: python3 tools/test_map.py [--root DIR] [--json] [--out FILE] [--self-test]
"""
import argparse
import json
import pathlib
import re
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from cargo_tree import WORK_DIRS  # noqa: E402
from lint_io import CannotCheck, read, walk  # noqa: E402
from rust_regions import test_only  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parent.parent
CATALOGS = ("specs/29-SECURITY-TESTING.md", "specs/30-ANONYMITY-TESTING.md")
SCAN_DIRS = ("crates", "scripts", "tools", "deploy", ".github")
SELF = ("tools/test_map.py", "tools/tests/test_test_map.py")

ROW_RE = re.compile(r"^\|\s*\**((?:ST|AT)-\d{3})\**\s*\|")
MENTION_RE = re.compile(r"(?<![A-Za-z0-9_-])(ST|AT)-(\d{3})((?:/\d{3})*)(?![0-9])(-like|-class)?")
FUNCTION_RE = re.compile(r"\b(?:fn|def)\s+(?:test_)?(st|at)_(\d{3})(?![0-9])|^\s*(st|at)_(\d{3})(?:_\w*)?\s*\(\)")
NOT_COVERED_RE = re.compile(
    r"(?i)(?:\b(?:not|never|no)|n't)\s+(?:\w+\s+){0,2}(?:covered|implemented|tested|checked|exercised|automated|"
    r"written|started|done|run|here|yet)\b|\b(?:untested|unimplemented|uncovered|todo|planned|pending|deferred|"
    r"skipped|out of scope)\b|\bmissing\s+tests?\b|\b(?:is|are|tests?)\s+missing\b")
RANGE_RE = re.compile(r"(?<![A-Za-z0-9_-])(?:ST|AT)-\d{3} ?(?:\.\.\.?|\u2013|\u2026) ?(?:(?:ST|AT)-)?\d{3}(?![0-9])")


def kind_of(rel):
    """test / fuzz / script / workflow, or None if the file cannot carry a mention."""
    p = rel.split("/")
    suffix = pathlib.PurePosixPath(rel).suffix
    if rel in SELF or rel.startswith("tools/tests/fixtures/"):
        return None
    if p[0] == ".github":
        return "workflow" if suffix in (".yml", ".yaml") else None
    if "fuzz" in p[:-1]:
        return "fuzz" if suffix in (".rs", ".toml", ".sh") else None
    if suffix == ".rs":
        return "test" if p[0] == "crates" else None
    if suffix in (".sh", ".py"):
        return "test" if "tests" in p[:-1] else "script"
    return None


def test_region(rel, text):
    """Blank out non-test code of src files, keeping line numbers."""
    p = rel.split("/")
    if not rel.endswith(".rs") or "tests" in p[:-1] or p[-1] == "tests.rs" or "fuzz" in p:
        return text
    return test_only(text)


def catalog(root):
    ids = set()
    for name in CATALOGS:
        path = root / name
        if not path.is_file():
            raise CannotCheck(f"{name}: not found")
        ids |= {m.group(1) for m in map(ROW_RE.match, read(path).splitlines()) if m}
    if not ids:
        raise CannotCheck("no ST-/AT- rows in the catalogs")
    return ids


def report(root=ROOT):
    root = pathlib.Path(root).resolve()
    ids = catalog(root)
    mentioned, ranges, negated = {}, [], []
    for rel in walk(root, SCAN_DIRS, prune=lambda d: WORK_DIRS.fullmatch(d) is not None):
        kind = kind_of(rel)
        if kind is None:
            continue
        for n, line in enumerate(test_region(rel, read(root / rel)).split("\n"), 1):
            found = []
            for m in MENTION_RE.finditer(line):
                if not m.group(4):
                    found += [f"{m.group(1)}-{d}" for d in [m.group(2), *m.group(3).split("/")[1:]]]
            if found and NOT_COVERED_RE.search(line):
                negated.append({"file": rel, "line": n, "ids": sorted(set(found))})
                found = []
            found += [f"{(a or c).upper()}-{b or d}" for a, b, c, d in FUNCTION_RE.findall(line)]
            ranges += [{"file": rel, "line": n, "text": m.group(0)} for m in RANGE_RE.finditer(line)]
            for i in found:
                mentioned.setdefault(i, {}).setdefault(kind, set()).add(rel)
    return {
        "schema": 1,
        "catalog": {p: sum(1 for i in ids if i.startswith(p)) for p in ("AT", "ST")},
        "mentioned": {i: {k: sorted(v) for k, v in sorted(mentioned[i].items())}
                      for i in sorted(ids & set(mentioned))},
        "unmentioned": sorted(ids - set(mentioned)),
        "unknown": sorted(set(mentioned) - ids),
        "ranges": ranges,
        "negated": negated,
    }


def table(r):
    out = ["family  defined  mentioned  unmentioned"]
    for p, total in r["catalog"].items():
        missing = [i for i in r["unmentioned"] if i.startswith(p)]
        out.append(f"{p:<6}  {total:>7}  {total - len(missing):>9}  {len(missing):>11}")
    for p in r["catalog"]:
        missing = [i[3:] for i in r["unmentioned"] if i.startswith(p)]
        for k in range(0, len(missing), 16):
            out.append(f"unmentioned {p}: {' '.join(missing[k:k + 16])}")
    if r["unknown"]:
        out.append(f"mentioned but not defined: {' '.join(r['unknown'])}")
    out += [f"says not covered (not counted): {x['file']}:{x['line']}: {' '.join(x['ids'])}" for x in r["negated"]]
    out += [f"range (not expanded): {x['file']}:{x['line']}: {x['text']}" for x in r["ranges"]]
    return "\n".join(out)


def self_test():
    suite = unittest.defaultTestLoader.discover(str(ROOT / "tools" / "tests"), "test_test_map.py")
    return 0 if unittest.TextTestRunner(verbosity=1).run(suite).wasSuccessful() else 1


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--root", default=ROOT)
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--out", type=pathlib.Path)
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args(argv)
    if args.self_test:
        return self_test()
    try:
        r = report(args.root)
        text = json.dumps(r, indent=1, sort_keys=True)
        if args.out:
            args.out.write_text(text + "\n", encoding="utf-8")
    except (CannotCheck, OSError) as e:
        print(f"CANNOT CHECK {e}", file=sys.stderr)
        return 2
    print(text if args.json else table(r))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
