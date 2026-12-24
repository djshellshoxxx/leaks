#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Release gate map (RM-0 step 0.10; SDL-046, SDL-063).

Maps every anonymity and security test id of specs/29 and specs/30 to the release gates of
specs/27 §13.1 and reports the ids that no gate names. The catalogue and the "is the id
mentioned by any test or script" data come from tools/test_map.py.

A mapping says which gate is meant to require a test. It does not show that the test
exists, runs or passes.

Usage: python3 tools/release/gate_map.py [--root DIR] [--json] [--report-only]
Exit codes: 0 every id is in a gate (or --report-only), 1 unmapped ids, 2 could not check.
An id that a gate names but no catalogue defines is printed as a warning (a gate range can
span a number that was never used).
"""
import argparse
import json
import pathlib
import re
import sys

from toolpath import ROOT, CannotCheck, guarded, read
import test_map

GATES = "specs/27-SECURE-DEVELOPMENT.md"
MATRIX = "specs/29-SECURITY-TESTING.md"
MAX_RANGE = 500
_IDS = re.compile(r"(?<![A-Za-z0-9_-])(ST|AT)-(\d{3})((?:\s*/\s*\d{3})*)(?:\s*\.\.\s*(?:(ST|AT)-)?(\d{3}))?(?![0-9])")
_GATE = re.compile(r"^\|\s*(SG-\d{2})\s*\|\s*([^|]*?)\s*\|(.*)$")


def expand(text):
    """All ids named in `text`, with `..` ranges and `/` lists written out."""
    out = set()
    for m in _IDS.finditer(text):
        family, first, listed, other, last = m.groups()
        numbers = [first, *re.findall(r"\d{3}", listed)]
        out |= {f"{family}-{n}" for n in numbers}
        if last is not None:
            start, end = int(numbers[-1]), int(last)
            if other not in (None, family) or not start < end <= start + MAX_RANGE:
                raise CannotCheck(f"cannot read the range {m.group(0)!r}")
            out |= {f"{family}-{n:03d}" for n in range(start, end + 1)}
    return out


def section(text, heading):
    """Lines under the first heading that starts with `heading`, up to the next one."""
    lines = text.split("\n")
    start = next((i for i, line in enumerate(lines) if line.startswith(heading)), None)
    if start is None:
        raise CannotCheck(f"heading {heading!r} not found")
    level = len(heading) - len(heading.lstrip("#"))
    end = next((i for i in range(start + 1, len(lines))
                if re.match(rf"#{{1,{level}}} ", lines[i])), len(lines))
    return lines[start + 1:end]


def gates(text):
    """{gate id: (name, set of test ids)} from the gate table."""
    out = {}
    for line in section(text, "### 13.1"):
        m = _GATE.match(line)
        if m:
            if m.group(1) in out:
                raise CannotCheck(f"{m.group(1)} is defined twice")
            out[m.group(1)] = (m.group(2), expand(m.group(3)))
    if not out:
        raise CannotCheck("no gate rows found")
    return out


def report(root=ROOT):
    root = pathlib.Path(root).resolve()
    catalog = test_map.catalog(root)
    table = gates(read(root / GATES))
    mentioned = set(test_map.report(root)["mentioned"])
    matrix = set()
    if (root / MATRIX).is_file():
        for line in section(read(root / MATRIX), "## 4"):
            if line.startswith("|"):
                matrix |= expand(line)
    mapped = set().union(*(ids for _, ids in table.values()))
    return {
        "schema": 1,
        "gates": {g: {"name": name, "ids": sorted(ids & catalog), "mentioned": len(ids & mentioned)}
                  for g, (name, ids) in sorted(table.items())},
        "catalog_size": len(catalog),
        "unmapped": sorted(catalog - mapped),
        "unmapped_but_in_matrix": sorted((catalog - mapped) & matrix),
        "unknown": sorted(mapped - catalog),
    }


def table_text(r):
    out = ["gate   ids  mentioned  name"]
    out += [f"{g}  {len(v['ids']):>3}  {v['mentioned']:>9}  {v['name']}" for g, v in r["gates"].items()]
    out.append(f"catalogue ids {r['catalog_size']}, in no release gate {len(r['unmapped'])} "
               f"({len(r['unmapped_but_in_matrix'])} of them are in the 29 §4 gating matrix)")
    for k in range(0, len(r["unmapped"]), 10):
        out.append(f"UNMAPPED {' '.join(r['unmapped'][k:k + 10])}")
    if r["unknown"]:
        out.append(f"WARN in a gate but in no catalogue: {' '.join(r['unknown'])}")
    out.append("'mentioned' is textual (tools/test_map.py); it does not show that a test passes.")
    return "\n".join(out)


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--root", type=pathlib.Path, default=ROOT)
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--report-only", action="store_true")
    args = ap.parse_args(argv)

    def run():
        r = report(args.root)
        print(json.dumps(r, indent=1, sort_keys=True) if args.json else table_text(r))
        return 0 if args.report_only or not r["unmapped"] else 1

    return guarded(run)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
