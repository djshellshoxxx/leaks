#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Report (not a gate): which ST-* / AT-* ids of specs/29 and specs/30 are mentioned in
no test, fuzz target, script or workflow.

A mention is textual evidence only: it does not show the test exists or passes.
Nothing is inferred. Counted: `ST-040`, slash lists (`ST-040/041`), snake-case test
names (`st_040_...`). Not counted: `ST-003-like` / `-class`, comments outside test
code (src files count only from their first `#[cfg(test)]`, except tests.rs and
src/tests/), README and other prose. Ranges (`AT-020..024`) count the first id only
and are listed, never expanded.

Exit codes: 0 report produced (whatever it says), 2 could not produce it (no catalog,
unreadable input, symlink, or a size/count bound exceeded).

Usage: python3 tools/test_map.py [--root DIR] [--json] [--out FILE] [--self-test]
"""
import argparse
import json
import os
import pathlib
import re
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
MAX_FILES = 20000
MAX_BYTES = 2 * 1024 * 1024
CATALOGS = ("specs/29-SECURITY-TESTING.md", "specs/30-ANONYMITY-TESTING.md")
SCAN_DIRS = ("crates", "scripts", "tools", "deploy", ".github")
SKIP_DIRS = frozenset({"target", "corpus", "artifacts", "coverage", "seeds", "__pycache__", "node_modules"})
SELF = ("tools/test_map.py", "tools/tests/test_test_map.py")

ROW_RE = re.compile(r"^\|\s*\**((?:ST|AT)-\d{3})\**\s*\|")
MENTION_RE = re.compile(r"(?<![A-Za-z0-9_-])(ST|AT)-(\d{3})((?:/\d{3})*)(?![0-9])(-like|-class)?")
SNAKE_RE = re.compile(r"(?<![A-Za-z0-9])(st|at)_(\d{3})(?![0-9])")
CFG_TEST_RE = re.compile(r"#!?\[cfg\((?:all\()?test\b")
RANGE_RE = re.compile(r"(?<![A-Za-z0-9_-])(?:ST|AT)-\d{3} ?(?:\.\.\.?|\u2013|\u2026) ?(?:(?:ST|AT)-)?\d{3}(?![0-9])")


class CannotCheck(Exception):
    pass


def read(path):
    if path.is_symlink():
        raise CannotCheck(f"{path}: symlink")
    with path.open("rb") as f:
        data = f.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise CannotCheck(f"{path}: larger than {MAX_BYTES} bytes")
    return data.decode("utf-8")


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
    m = CFG_TEST_RE.search(text)
    if m is None:
        return "\n" * text.count("\n")
    return "\n" * text.count("\n", 0, m.start()) + text[m.start():]


def walk(root):
    out, seen = [], 0
    for top in SCAN_DIRS:
        for base, dirs, files in os.walk(root / top):
            dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
            seen += len(files)
            if seen > MAX_FILES:
                raise CannotCheck(f"more than {MAX_FILES} files")
            rel = pathlib.Path(base).relative_to(root).as_posix()
            out += [f"{rel}/{f}" for f in files]
    return sorted(out)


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
    mentioned, ranges = {}, []
    for rel in walk(root):
        kind = kind_of(rel)
        if kind is None:
            continue
        for n, line in enumerate(test_region(rel, read(root / rel)).split("\n"), 1):
            found = []
            for m in MENTION_RE.finditer(line):
                if not m.group(4):
                    found += [f"{m.group(1)}-{d}" for d in [m.group(2), *m.group(3).split("/")[1:]]]
            found += [f"{a.upper()}-{b}" for a, b in SNAKE_RE.findall(line)]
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
    except (CannotCheck, OSError, UnicodeDecodeError) as e:
        print(f"CANNOT CHECK {e}", file=sys.stderr)
        return 2
    print(text if args.json else table(r))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
