#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Report duplicated integer literals that match a registry constant (report only).

Scans crates/*/src/**/*.rs outside candor-limits for integer literals equal to an
integer value in tools/constants.json and prints each hit with the constant name(s),
so an owner can replace the literal with a candor-limits constant. Nothing is
edited; the exit status is 0 whatever is found.

Heuristics (acceptable for a report): comments are stripped naively, string
literals are respected only for `//`, the scan of a file stops at its first
`#[cfg(test)]` line, and values below --min-value (default 10) are ignored
because small numbers such as 2 or 4 occur everywhere.

Usage: python3 crates/candor-limits/scripts/lint_literals.py [--min-value N]
"""
import json
import pathlib
import re
import sys

CRATE = pathlib.Path(__file__).resolve().parent.parent
ROOT = CRATE.parent.parent
REGISTRY = ROOT / "tools" / "constants.json"
OWN_CRATE = "candor-limits"
LITERAL_RE = re.compile(r"(?<![\w.])(\d[\d_]*)(?:u8|u16|u32|u64|usize|i32|i64)?(?![\w.])")
DEFAULT_MIN = 10


def strip_comment(line):
    """Drop a trailing // comment that sits outside a string literal."""
    in_str = False
    i = 0
    while i < len(line):
        ch = line[i]
        if ch == "\\" and in_str:
            i += 2
            continue
        if ch == '"':
            in_str = not in_str
        elif not in_str and line.startswith("//", i):
            return line[:i]
        i += 1
    return line


def integer_values(min_value):
    """Map each integer registry value (>= min_value) to the constant names using it."""
    names = {}
    for entry in json.loads(REGISTRY.read_text(encoding="utf-8")):
        value = entry.get("value", "")
        if value.isdigit() and value == str(int(value)) and int(value) >= min_value:
            names.setdefault(int(value), []).append(entry["name"])
    return names


def rust_sources():
    for crate in sorted((ROOT / "crates").iterdir()):
        if not crate.is_dir() or crate.name == OWN_CRATE:
            continue
        yield from sorted((crate / "src").rglob("*.rs"))


def main(argv):
    min_value = int(argv[argv.index("--min-value") + 1]) if "--min-value" in argv else DEFAULT_MIN
    values = integer_values(min_value)
    hits = 0
    for path in rust_sources():
        text = path.read_text(encoding="utf-8")
        for lineno, line in enumerate(text.splitlines(), 1):
            if line.lstrip().startswith("#[cfg(test)]"):
                break
            for match in LITERAL_RE.finditer(strip_comment(line)):
                number = int(match.group(1).replace("_", ""))
                if number in values:
                    hits += 1
                    rel = path.relative_to(ROOT)
                    print(f"{rel}:{lineno}: literal {match.group(1)} = {', '.join(values[number])}")
    print(f"candor-limits literal lint: {hits} hit(s), min-value {min_value}, report only")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
