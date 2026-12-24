#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Finding-to-regression-test mapping report (SG-21; IMP-RM6-012; SL-R-014).

For every closed finding in process/audits/AUDIT-*.md it looks for:
  test  test code (test files, `#[cfg(test)]` items, fuzz targets) that names the finding id
        (in text or as `fn xyz01_...`), or a test the report itself cites. A name in a
        "tests `a`, `b`" statement may be any function or file of test code; any other
        backticked name counts only if it is a `#[test]` function, a `def test_` or a test file;
  rule  only a lint, check script, workflow or lint configuration names the id.
A closed finding with neither is unmapped.

Not evidence (see evidence.py): a line that says it is not covered (listed as such),
commented-out tests, `#[ignore]` or skipped tests with the comments directly above them.
A report with no parsable finding, or a row or status statement for an id that no report
defines, is a violation: the finding would otherwise vanish.

This is textual evidence. It does not run a test and cannot show that a test failed before
the fix (the red-to-green half of IMP-RM6-012 stays a review step).

Usage: python3 tools/release/regression_map.py [--root DIR] [--json] [--report-only]
Exit codes: 0 every closed finding is mapped (or --report-only), 1 unmapped findings,
findings without a readable status or findings that could not be read, 2 could not check.
"""
import argparse
import json
import pathlib
import re
import sys

from toolpath import ROOT, CannotCheck, guarded, read, walk
import audit_findings
import evidence
from cargo_tree import WORK_DIRS
from test_map import SCAN_DIRS, kind_of, test_region

AUDITS = "process/audits"
RULE_FILES = ("clippy.toml", "deny.toml")
OWN_TESTS = "tools/release/tests/"  # seeded ids in fixtures must not count
_FULL = re.compile(r"(?<![A-Za-z0-9-])AUD-(?:[A-Z0-9]+-)*?([A-Z]+)-(\d{2})((?:/\d{2})*)(?![0-9])")
_SHORT = re.compile(r"(?<![A-Za-z0-9_-])([A-Z]{3,4})-(\d{2})((?:/\d{2})*)(?![0-9])")
_ID_IN_NAME = re.compile(r"\b(?:fn|def)\s+(?:test_)?([a-z]{3,4})_?(\d{2})(?=[_(<])")
_ATTRIBUTED = re.compile(r"#\[(?:\w+::)*test\b[^\]]*\]\s*(?:#\[[^\]]*\]\s*)*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+(\w+)"
                         r"|^\s*def\s+(test_\w+)", re.M)
_WHOLE_FILE = re.compile(r"^\s*#!\[cfg\(test\)\]", re.M)
_TEST_MOD = re.compile(r"^\s*#\[cfg\(test\)\]\s*(?:#\[[^\]]*\]\s*)*(?:pub(?:\([^)]*\))?\s+)?mod\s+(\w+)\s*;", re.M)
_FUNCTIONS = {".rs": re.compile(r"\bfn\s+([a-z0-9_]+)"), ".py": re.compile(r"^\s*def\s+([a-z0-9_]+)", re.M),
              ".sh": re.compile(r"^\s*([a-z0-9_]+)\s*\(\)", re.M)}


def reports(root):
    directory = root / AUDITS
    if not directory.is_dir():
        raise CannotCheck(f"{AUDITS}: not found")
    out = {}
    for rel in walk(root, (AUDITS,)):
        name = rel.rsplit("/", 1)[-1]
        if name.startswith("AUDIT-") and name.endswith(".md"):
            out[rel] = audit_findings.parse_report(name, read(root / rel))
    if not any(findings for findings, _ in out.values()):
        raise CannotCheck(f"{AUDITS}: no findings parsed")
    return out


def test_modules(root, paths):
    """Files that are test code as a whole: `#![cfg(test)]`, or declared `#[cfg(test)] mod x;`."""
    known, out = set(paths), set()
    for rel in paths:
        if not rel.endswith(".rs"):
            continue
        text = read(root / rel)
        if _WHOLE_FILE.search(text):
            out.add(rel)
        path = pathlib.PurePosixPath(rel)
        base = path.parent if path.name in ("lib.rs", "main.rs", "mod.rs") else path.parent / path.stem
        for module in _TEST_MOD.findall(text):
            out |= known & {f"{base}/{module}.rs", f"{base}/{module}/mod.rs"}
    return out


def _ids(line):
    """Full and short finding ids named in `line`, slash lists written out."""
    out = []
    for pattern, full in ((_FULL, True), (_SHORT, False)):
        for m in pattern.finditer(line):
            prefix = m.group(0).rsplit("-", 1)[0] if full else m.group(1)
            out += [f"{prefix}-{n}" for n in (m.group(2), *m.group(3).split("/")[1:])]
    return out


def index(root):
    """(mentions {full or short id: {kind: files}}, any test-code name, real test names,
    test files, lines not counted because they say "not covered")."""
    mentions, names, tests, files, negated = {}, {}, {}, set(), []
    paths = walk(root, SCAN_DIRS, prune=lambda d: WORK_DIRS.fullmatch(d) is not None)
    paths += [f for f in RULE_FILES if (root / f).is_file()]
    whole = test_modules(root, paths)
    for rel in paths:
        if rel.startswith(OWN_TESTS):
            continue
        kind = "rule" if rel in RULE_FILES else "test" if rel in whole else kind_of(rel)
        if kind is None:
            continue
        kind = "test" if kind in ("test", "fuzz") else "rule"
        text = read(root / rel)
        if kind == "test":
            text = text if rel in whole else test_region(rel, text)
            text, code = evidence.live(rel, text)
            files.add(rel)
            path = pathlib.PurePosixPath(rel)
            pattern = _FUNCTIONS.get(path.suffix)
            for name in pattern.findall(code) if pattern else ():
                names.setdefault(name, set()).add(rel)
            if "tests" in path.parts[:-1]:  # an integration or UI test file is itself a test
                names.setdefault(path.stem, set()).add(rel)
                tests.setdefault(path.stem, set()).add(rel)
            for a, b in _ATTRIBUTED.findall(code):
                tests.setdefault(a or b, set()).add(rel)
            for area, number in _ID_IN_NAME.findall(code):
                mentions.setdefault(f"{area.upper()}-{number}", {}).setdefault(kind, set()).add(rel)
        for n, line in enumerate(text.split("\n"), 1):
            found = _ids(line)
            if found and evidence.says_not_covered(line):
                negated.append({"file": rel, "line": n, "ids": sorted(set(found))})
                continue
            for key in found:
                mentions.setdefault(key, {}).setdefault(kind, set()).add(rel)
    return mentions, names, tests, files, negated


def _named(finding_names, names, files):
    """{cited name: [files]} for the cited names that exist as test code."""
    out = {}
    for name in sorted(finding_names):
        if "/" in name:
            hits = sorted(f for f in files if f == name or f.endswith("/" + name))
        else:
            hits = sorted(names.get(name, ()))
        if hits:
            out[name] = hits
    return out


def report(root=ROOT):
    root = pathlib.Path(root).resolve()
    parsed = reports(root)
    mentions, names, tests, files, negated = index(root)
    everything = [f for findings, _ in parsed.values() for f in findings.values()]
    idents, shorts = {}, {}
    for f in everything:
        idents.setdefault(f.ident, []).append(f.report)
        shorts.setdefault(f.short, set()).add(f.ident)
    out = {"schema": 1, "findings": [], "duplicate_ids": {i: sorted(r) for i, r in sorted(idents.items())
                                                          if len(r) > 1},
           "not_counted": negated,
           "reports_without_findings": sorted(rel for rel, (found, _) in parsed.items() if not found),
           # an id some report defines is a cross-reference; any other one was lost
           "undefined_ids": {rel: lost for rel, (_, foreign) in sorted(parsed.items())
                             if (lost := [i for i in foreign if i not in shorts])}}
    for f in sorted(everything, key=lambda f: (f.report, f.ident)):
        hits = [mentions.get(f.ident, {})]
        if len(shorts[f.short]) == 1:  # a short id used by two areas proves nothing
            hits.append(mentions.get(f.short, {}))
        by_id = sorted(set().union(*(h.get("test", set()) for h in hits)))
        rules = sorted(set().union(*(h.get("rule", set()) for h in hits)))
        named = {**_named(f.cited, tests, files), **_named(f.claimed, names, files)}
        mapping = "test" if by_id or named else "rule" if rules else "none"
        out["findings"].append({
            "id": f.ident, "report": f.report, "severity": f.severity, "state": f.state,
            "status": f.status[:120], "mapping": mapping, "tests_naming_id": by_id, "tests_cited": named,
            "rules": rules, "cited_but_missing": sorted(f.claimed - set(named))})
    return out


def violations(r):
    closed = [f for f in r["findings"] if f["state"] == "closed" and f["mapping"] == "none"]
    unread = [f for f in r["findings"] if f["state"] in ("none", "unclear")]
    lost = [f"NO FINDINGS PARSED {rel}" for rel in r["reports_without_findings"]]
    lost += [f"ROW OR STATUS FOR AN UNDEFINED ID {i} in {rel}"
             for rel, ids in r["undefined_ids"].items() for i in ids]
    return closed, unread, lost


def table(r):
    count = {}
    for f in r["findings"]:
        count.setdefault(f["state"], []).append(f)
    closed = count.get("closed", [])
    out = [f"findings {len(r['findings'])}: " + ", ".join(f"{k} {len(v)}" for k, v in sorted(count.items()))]
    out.append("closed: " + ", ".join(f"mapped to {k} {sum(f['mapping'] == k for f in closed)}"
                                      for k in ("test", "rule", "none")))
    unmapped, unread, lost = violations(r)
    out += [f"UNMAPPED {f['id']} ({f['severity']}) {f['report']}" for f in unmapped]
    out += [f"NO READABLE STATUS {f['id']} {f['report']}: {f['status']!r}" for f in unread]
    out += lost
    out += [f"says not covered (not counted): {x['file']}:{x['line']}: {' '.join(x['ids'])}"
            for x in r["not_counted"]]
    out += [f"rule only (no regression test) {f['id']}: {', '.join(f['rules'])}"
            for f in closed if f["mapping"] == "rule"]
    out += [f"cited test not found {f['id']}: {', '.join(f['cited_but_missing'])}"
            for f in closed if f["cited_but_missing"]]
    out += [f"WARN id used twice, evidence cannot be told apart: {i} in {', '.join(rs)}"
            for i, rs in r["duplicate_ids"].items()]
    out.append("Textual evidence only: nothing was run, and failure before the fix is not checked.")
    return "\n".join(out)


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--root", type=pathlib.Path, default=ROOT)
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--report-only", action="store_true")
    args = ap.parse_args(argv)

    def run():
        r = report(args.root)
        print(json.dumps(r, indent=1, sort_keys=True) if args.json else table(r))
        return 0 if args.report_only or not any(violations(r)) else 1

    return guarded(run)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
