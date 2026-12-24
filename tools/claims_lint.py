#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Banned-claims lint (specs/DECISIONS.md §0 honest-language rules).

Scans README.md, docs/**/*.{md,html}, crates/*/README.md and the source UI
(candor-source-ui locales, templates, src) for:
  * absolute claims ('unhackable', '100% secure', 'perfectly anonymous', 'untraceable',
    'guaranteed anonymity', 'military-grade'): every occurrence is an error unless its
    exact sentence is in ALLOW for that file;
  * assurance claims ('audited', 'certified', 'passed ... audit'): an error unless the
    same clause qualifies them (negated, internal / AI-assisted, or a requirement) or the
    sentence is in ALLOW. 'Independent audit/review' is itself such a claim: every audit
    to date is AI-assisted and internal. The work logs in LOGS are exempt from these.

It is a wording check, not proof that a claim is true. process/ and specs/ are not scanned.

Exit codes: 0 clean, 1 violations (or stale ALLOW entries), 2 could not check
(unreadable input, symlink, or a size/count bound exceeded).

Usage: python3 tools/claims_lint.py [--root DIR] [--self-test]
"""
import argparse
import collections
import html
import pathlib
import re
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
MAX_FILES = 2000
MAX_BYTES = 2 * 1024 * 1024

GLOBS = ("README.md", "docs/**/*.md", "docs/**/*.html", "crates/*/README.md",
         "crates/candor-source-ui/locales/**/*.ftl", "crates/candor-source-ui/templates/**/*.html",
         "crates/candor-source-ui/src/**/*.rs")

_SEP = r"[\s\-\u2010-\u2015]*"
ABSOLUTE = {
    "unhackable": rf"\bun{_SEP}hackable\b",
    "100% secure": rf"\b100\s?(%|percent|per cent){_SEP}secure\b",
    "perfectly anonymous": rf"\bperfect(ly)?{_SEP}anonym(ous|ity)\b",
    "untraceable": rf"\bun{_SEP}tr(a|ac)eable\b",
    "guaranteed anonymity": rf"\bguarantee(d|s)?{_SEP}(your\s|complete\s|total\s|full\s)?anonymity\b",
    "military-grade": rf"\bmilitary{_SEP}grade\b",
}
ASSURANCE = {
    "audited": r"\baudited\b(?!\s+access\b)",  # "audited access" = access that is audit-logged
    "certified": r"\bcertified\b",
    "audit passed": r"\bpass(ed|es)\b[^.;:]{0,60}?\baudits?\b(?!/)",
    "independent audit": r"\bindependent(ly)?\s+(\w+\s+)?(audit|auditor|review|reviewer)s?\b",
}
ABSOLUTE = {k: re.compile(v, re.I) for k, v in ABSOLUTE.items()}
ASSURANCE = {k: re.compile(v, re.I) for k, v in ASSURANCE.items()}
# Qualifiers, searched only in the clause (between , ; : . ( ) and dashes) holding the claim.
QUALIFIED = re.compile(
    r"(?i)\b(not|never|nor|no|without|nothing|none|cannot|must|should|"
    r"requires?d?|pending|internal(ly)?|ai[- ]assisted|ai auditor)\b|n't\b")
# Work logs that record and quote assurance wording: assurance rules are not applied there
# (absolute claims still are).
LOGS = ("docs/audits/", "docs/handoffs/", "docs/CI-QUALIFICATION-RUNBOOK.md")
CLAUSE_BREAK = re.compile(r"[,;:.()\u2013\u2014]|\s-\s")

# (file, exact normalised sentence, reason). An entry that matches nothing is an error.
_NEG = "negates the claim"
LOG_LP = ('SOURCE-SENSITIVE counters (in-memory, monthly), k = 10 primary + complementary suppression audited by exact rational LP against an attacker who knows the suppression pattern, per-channel folding, release history persisted through a caller ReleaseHistory (differencing defence survives restarts), integer (branch-and-bound) disclosure audit, counts only (no magnitude statistics, AUD-RM1-LOG-18), M3 rounding')
ALLOW = [
    ("README.md", 'Candor is not "unhackable", "perfectly anonymous" or "untraceable".', _NEG),
    ("docs/wiki/Home.md", 'Candor is not "unhackable", "perfectly anonymous" or "untraceable".', _NEG),
    ("docs/index.html", "No system is unhackable or perfectly anonymous; every protection in the design "
                        "states what it protects, from whom, and what risk remains.", _NEG),
    ("crates/candor-ekv/README.md", "The source and its tests are distinct from an independently audited and "
                                    "integrated key-destruction workflow.", _NEG),
    ("crates/candor-notify/README.md", "Its existence does not establish a complete authenticated, deployed or "
                                       "audited sender/scheduler integration.", _NEG),
    ("crates/candor-log/README.md", LOG_LP, "technical: a computation checks the suppression, not a review of Candor"),
    ("crates/candor-source-ui/README.md", "This does not merge PR #13, substitute for independent review, or "
                                          "qualify the full workspace.", _NEG),
]

Hit = collections.namedtuple("Hit", "file line rule sentence")


class CannotCheck(Exception):
    pass


class Result:
    def __init__(self):
        self.errors, self.allowed, self.files = [], 0, 0


def read(path):
    if path.is_symlink():
        raise CannotCheck(f"{path}: symlink")
    with path.open("rb") as f:
        data = f.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise CannotCheck(f"{path}: larger than {MAX_BYTES} bytes")
    return data.decode("utf-8")


def files(root):
    found = set()
    for g in GLOBS:
        for p in root.glob(g):
            if p.is_file() or p.is_symlink():
                found.add(p)
            if len(found) > MAX_FILES:
                raise CannotCheck(f"more than {MAX_FILES} files")
    return sorted(found)


BLOCK_START = re.compile(r"\s*([#|>]|[-*+]\s|\d+\.\s|<(p|h\d|li|tr|div|title|meta)\b)", re.I)


def blocks(text, per_line):
    """Yield lists of (line number, line): paragraphs, or single lines for code and catalogs."""
    cur = []
    for n, line in enumerate(text.splitlines(), 1):
        if per_line or not line.strip() or BLOCK_START.match(line):
            if cur:
                yield cur
            cur = []
        if line.strip():
            cur.append((n, line))
            if line.lstrip().startswith(("#", "|")):
                yield cur
                cur = []
    if cur:
        yield cur


BLOCK_TAG = re.compile(r"</?(p|h\d|li|tr|td|th|div|title|table|br)\b[^<>]*>", re.I)
TAG = re.compile(r"<!--.*?-->|</?[A-Za-z][^<>]*>|<![^<>]*>")
ATTR_TEXT = re.compile(r'\b(?:content|alt|title|aria-label)="([^"<>]*)"')


def clean(line):
    """Drop markup but keep human-readable attribute values."""
    line = BLOCK_TAG.sub(lambda m: m.group(0) + " | ", line)
    line = TAG.sub(lambda m: " " + " ".join(ATTR_TEXT.findall(m.group(0))) + " ", line)
    line = html.unescape(line).replace("\u201c", '"').replace("\u201d", '"').replace("\u2019", "'")
    return " ".join(re.sub(r"[*_`]|\\$", "", line).lstrip(" #>-+").split())


def sentences(block):
    """Yield (sentence, offset->line function) for one block."""
    text, starts = "", []
    for n, raw in block:
        part = clean(raw)
        if part:
            starts.append((len(text) + (1 if text else 0), n))
            text = f"{text} {part}" if text else part
    pos = 0
    for s in re.split(r'(?<=[.!?])\s+|(?<=[.!?]")\s+|\s*\|\s*', text):
        if not s:
            continue
        at = text.index(s, pos)
        pos = at + len(s)
        yield s, lambda i, at=at: next(n for off, n in reversed(starts) if off <= at + i)


def clause(sentence, start, end):
    left = 0
    for m in CLAUSE_BREAK.finditer(sentence, 0, start):
        left = m.end()
    m = CLAUSE_BREAK.search(sentence, end)
    return sentence[left:m.start() if m else len(sentence)]


def run_lint(root=ROOT, allow=None):
    root = pathlib.Path(root).resolve()
    allow = ALLOW if allow is None else allow
    if not root.is_dir():
        raise CannotCheck(f"{root}: not a directory")
    res, used = Result(), set()
    for path in files(root):
        rel = path.relative_to(root).as_posix()
        res.files += 1
        allowed = {s: i for i, (f, s, _) in enumerate(allow) if f == rel}
        for block in blocks(read(path), per_line=path.suffix in (".rs", ".ftl")):
            for sentence, line_of in sentences(block):
                found = []
                for rule, pat in ABSOLUTE.items():
                    found += [(rule, m) for m in pat.finditer(sentence)]
                for rule, pat in () if rel.startswith(LOGS) else ASSURANCE.items():
                    found += [(rule, m) for m in pat.finditer(sentence)
                              if not QUALIFIED.search(clause(sentence, m.start(), m.end()))]
                if not found:
                    continue
                if sentence in allowed:
                    used.add(allowed[sentence])
                    res.allowed += len(found)
                    continue
                res.errors += [Hit(rel, line_of(m.start()), rule, sentence) for rule, m in found]
    res.errors += [Hit(f, 0, "stale allow entry", s) for i, (f, s, _) in enumerate(allow)
                   if i not in used and (root / f).is_file()]
    res.errors.sort()
    return res


def self_test():
    suite = unittest.defaultTestLoader.discover(str(ROOT / "tools" / "tests"), "test_claims_lint.py")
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
    for h in res.errors:
        print(f"ERROR {h.file}:{h.line}: {h.rule}: {h.sentence[:200]}")
    print(f"{res.files} files; {len(res.errors)} errors; {res.allowed} allow-listed matches")
    return 1 if res.errors else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
