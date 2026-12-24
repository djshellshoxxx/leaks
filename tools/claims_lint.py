#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Banned-claims lint (specs/DECISIONS.md §0 honest-language rules).

Scans the *.md files at the root (not AGENTS.md), docs/** (the planned Pages source),
crates/*/README.md, the `description` of every crate manifest, and the source UI
(candor-source-ui locales, templates, static, src) for:
  * absolute claims ('unhackable', '100% secure', 'perfectly anonymous', 'untraceable',
    'guaranteed anonymity', 'military-grade', 'airtight'): every occurrence is an error;
  * assurance claims ('audited', 'certified', 'passed ... audit', 'independent' or
    'external audit/review'): an error unless a qualifier is bound to the claim
    (claims_rules.py). Every audit to date is AI-assisted and internal.
The only exceptions are exact sentences in claims_allow.py: ALLOW (honest wording) and DEBT
(known false wording that waits for its owner, printed on every run).

It is a wording check, not proof that a claim is true. Not scanned: process/, specs/, crate
SPEC-NOTES.md, comments in manifests, text put together at run time.

Exit codes: 0 clean, 1 violations (or stale ALLOW entries), 2 could not check (unreadable or
unknown input, symlink, a size/count bound exceeded, or an area that yields no file).

Usage: python3 tools/claims_lint.py [--root DIR] [--self-test]
"""
import argparse
import collections
import pathlib
import re
import sys
import tomllib
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from claims_allow import ALLOW, DEBT  # noqa: E402
from claims_rules import find  # noqa: E402
from claims_text import KINDS, blocks  # noqa: E402
from lint_io import CannotCheck, read, walk  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parent.parent
# Work is linear in the input; these bounds keep a hostile file to seconds. Today's tree has
# 275 files, 18 MB in all, 147 KB in the largest file and 36,000 sentences.
MAX_FILES = 2000
MAX_BYTES = 512 * 1024
MAX_TOTAL = 64 * 1024 * 1024
MAX_SENTENCES = 250_000
MAX_HITS = 2000

# Every area must yield a file, or the lint would pass by scanning nothing.
UI = "crates/candor-source-ui"
AREAS = {
    "README.md": re.compile(r"README\.md"),
    "SECURITY.md": re.compile(r"SECURITY\.md"),
    "root documents": re.compile(r"[^/]+\.md"),
    "docs/": re.compile(r"docs/.+"),
    "crate READMEs": re.compile(r"crates/[^/]+/(?:fuzz/)?README\.md"),
    "crate manifests": re.compile(r"crates/[^/]+/(?:fuzz/)?Cargo\.toml"),
    "UI catalogue": re.compile(rf"{UI}/locales/.+"),
    "UI templates": re.compile(rf"{UI}/templates/.+"),
    "UI sources": re.compile(rf"{UI}/(?:src|static)/.+"),
}
NO_TEXT = frozenset(".png .jpg .jpeg .gif .webp .ico .woff2".split())  # images and fonts
NO_TEXT_NAMES = frozenset({"docs/.nojekyll"})
SKIP_DIRS = re.compile(r"crates/[^/]+/(?:target|fuzz/(?:target|corpus|artifacts|coverage|seeds))")

Hit = collections.namedtuple("Hit", "file line rule sentence")


class Result:
    def __init__(self):
        self.errors, self.debt, self.warnings = [], [], []
        self.allowed = self.files = 0


def files(root):
    """Sorted (path, kind) of everything in AREAS."""
    found = sorted(p.name for p in root.glob("*.md") if p.name != "AGENTS.md")
    found += walk(root, ("crates", "docs"), prune=lambda d: SKIP_DIRS.fullmatch(d) is not None)
    out, seen = [], set()
    for rel in found:
        areas = [a for a, pat in AREAS.items() if pat.fullmatch(rel)]
        suffix = pathlib.PurePosixPath(rel).suffix
        if not areas or suffix in NO_TEXT or rel in NO_TEXT_NAMES:
            continue
        kind = "toml" if suffix == ".toml" else KINDS.get(suffix)
        if kind is None:
            raise CannotCheck(f"{rel}: unknown file type, so its text is not checked")
        seen.update(areas)
        out.append((rel, kind))
    missing = [a for a in AREAS if a not in seen]
    if missing:
        raise CannotCheck(f"nothing to scan for: {', '.join(missing)}")
    if len(out) > MAX_FILES:
        raise CannotCheck(f"more than {MAX_FILES} files")
    return out


def description(rel, text):
    """The published description of a manifest, on its own line of the file."""
    try:
        value = tomllib.loads(text).get("package", {}).get("description", "")
    except (tomllib.TOMLDecodeError, AttributeError) as e:
        raise CannotCheck(f"{rel}: {e}") from e
    m = re.search(r"(?m)^\s*description\s*=", text)
    return "\n" * (text.count("\n", 0, m.start()) if m else 0) + str(value)


def run_lint(root=ROOT, allow=None, debt=None):
    root = pathlib.Path(root).resolve()
    debt = (DEBT if allow is None else ()) if debt is None else debt
    allow = ALLOW if allow is None else allow
    if not root.is_dir():
        raise CannotCheck(f"{root}: not a directory")
    res, used, total, count = Result(), set(), 0, 0
    known = {(f, s): (table, i) for table in (allow, debt) for i, (f, s, _) in enumerate(table)}
    todo = files(root)
    for rel, kind in todo:
        text = read(root / rel, MAX_BYTES)
        total += len(text)
        if total > MAX_TOTAL:
            raise CannotCheck(f"more than {MAX_TOTAL} characters in all")
        if kind == "toml":
            text, kind = description(rel, text), "md"
        res.files += 1
        for block in blocks(text, kind):
            for sentence, at in block.sentences():
                count += 1
                if count > MAX_SENTENCES:
                    raise CannotCheck(f"{rel}: more than {MAX_SENTENCES} sentences in all")
                found = find(sentence)
                if not found:
                    continue
                if (rel, sentence) in known:
                    used.add((rel, sentence))
                    if known[rel, sentence][0] is allow:
                        res.allowed += len(found)
                    else:
                        res.debt.append(Hit(rel, block.line(at), found[0][1], sentence))
                    continue
                res.errors += [Hit(rel, block.line(at + i), rule, sentence) for i, rule in found]
                if len(res.errors) > MAX_HITS:
                    raise CannotCheck(f"{rel}: more than {MAX_HITS} violations")
    here = {rel for rel, _ in todo}
    res.errors += [Hit(f, 0, "stale allow entry", s) for f, s, _ in allow if f in here and (f, s) not in used]
    res.warnings += [f"{f}: DEBT entry matches nothing, remove it: {s[:120]}" for f, s, _ in debt
                     if f in here and (f, s) not in used]
    res.errors.sort()
    return res


def self_test():
    suite = unittest.defaultTestLoader.discover(str(ROOT / "tools" / "tests"), "test_claims_*.py")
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
    for h in res.debt:
        print(f"DEBT  {h.file}:{h.line}: {h.rule}: {h.sentence[:200]}")
    for w in res.warnings:
        print(f"WARN  {w}")
    for h in res.errors:
        print(f"ERROR {h.file}:{h.line}: {h.rule}: {h.sentence[:200]}")
    print(f"{res.files} files; {len(res.errors)} errors; {res.allowed} allow-listed matches; "
          f"{len(res.debt)} known debt")
    return 1 if res.errors else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
