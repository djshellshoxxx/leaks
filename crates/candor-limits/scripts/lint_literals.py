#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Report duplicated integer literals that match a registry constant (report only).

Scans crates/*/src/**/*.rs outside candor-limits for integer literals equal to an
integer value in tools/constants.json and prints each hit with the candidate
constant name(s), so an owner can replace the literal with a candor-limits
constant. Nothing is edited; the exit status is 0 whatever is found.

Comments, strings and `#[cfg(test)]` items are skipped (tools/rust_regions.py).
Decimal, hex, octal, binary and `a << b` literals are read, and a KiB, MiB or
GiB constant also matches its size in bytes.

Heuristics (acceptable for a report): a hit is a value match only, so a
candidate can be unrelated; other arithmetic (`64 * 1024`) is not evaluated; a
test module kept in its own file is scanned; values below --min-value (default
10) are ignored because small numbers occur everywhere, and the summary names
the constants that this hides.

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
DEFAULT_MIN = 10
BYTE_FACTOR = {"KiB": 2**10, "MiB": 2**20, "GiB": 2**30}

sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / "tools"))
from rust_regions import mask, test_only  # noqa: E402

_NUM = r"(?:0x[0-9a-fA-F_]+|0o[0-7_]+|0b[01_]+|\d[\d_]*)(?:[ui](?:8|16|32|64|128|size))?"
# The look-behind rejects identifiers and float tails, but keeps range ends (`0..64`).
LITERAL_RE = re.compile(rf"(?:(?<![\w.])|(?<=\.\.))({_NUM})(?:\s*<<\s*({_NUM}))?(?!\w|\.\d)")


def number(literal):
    """Value of a Rust integer literal."""
    digits = re.sub(r"[ui](?:8|16|32|64|128|size)$", "", literal).replace("_", "")
    return int(digits, 0) if digits[:2] in ("0x", "0o", "0b") else int(digits, 10)


def integer_values(entries):
    """Map each integer registry value (and byte size) to the candidate names."""
    names = {}
    for entry in entries:
        value = entry.get("value", "")
        if not re.fullmatch(r"0|[1-9][0-9]*", value):
            continue
        names.setdefault(int(value), []).append(entry["name"])
        unit = entry.get("unit", "").split(" ")[0]
        if unit in BYTE_FACTOR:
            names.setdefault(int(value) * BYTE_FACTOR[unit], []).append(f"{entry['name']} (in bytes)")
    return names


def literals(text):
    """(line number, source text, value) of each literal outside test-only items."""
    skipped = {n for n, line in enumerate(test_only(text).splitlines(), 1) if line.strip()}
    for lineno, line in enumerate(mask(text).splitlines(), 1):
        if lineno in skipped:
            continue
        for match in LITERAL_RE.finditer(line):
            value = number(match.group(1))
            if match.group(2):
                shift = number(match.group(2))
                if shift >= 64:
                    continue
                value <<= shift
            yield lineno, match.group(0), value


def rust_sources():
    for crate in sorted((ROOT / "crates").iterdir()):
        if not crate.is_dir() or crate.name == OWN_CRATE:
            continue
        yield from sorted((crate / "src").rglob("*.rs"))


def main(argv):
    min_value = int(argv[argv.index("--min-value") + 1]) if "--min-value" in argv else DEFAULT_MIN
    values = integer_values(json.loads(REGISTRY.read_text(encoding="utf-8")))
    hidden = sorted(name for value, names in values.items() if value < min_value for name in names)
    hits = 0
    for path in rust_sources():
        for lineno, source, value in literals(path.read_text(encoding="utf-8")):
            if value >= min_value and value in values:
                hits += 1
                rel = path.relative_to(ROOT)
                print(f"{rel}:{lineno}: literal {source}, candidate(s) {', '.join(values[value])}")
    if hidden:
        print(f"not scanned (value below {min_value}): {', '.join(hidden)}")
    print(f"candor-limits literal lint: {hits} hit(s), min-value {min_value}, value match only, report only")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
