# SPDX-License-Identifier: AGPL-3.0-or-later
"""Text-level reading of Rust source: comments, literals, attributes and test code.

Not a Rust parser. It does not expand macros or `include!`, and ignores
`#[path]`; code it cannot place in a test is treated as production code.
"""

from __future__ import annotations

import posixpath
import re

RUST_TOKEN_RE = re.compile(
    r"""
    (?P<line>//[^\n]*)
  | (?P<block>/\*)
  | (?P<raw>\b[bc]?r(?P<hashes>\#*)".*?"(?P=hashes))
  | (?P<string>[bc]?"(?:\\.|[^"\\])*")
  | (?P<char>b?'(?:\\[^']*|[^'\\])')
    """,
    re.S | re.X,
)
ATTR_RE = re.compile(r"#\s*(?P<inner>!?)\s*\[")
# Attribute text with all whitespace removed. `any(test, ...)` is not test-only.
TEST_ATTR_RE = re.compile(r"^#!?\[(cfg\((test|all\(test\b.*\))\)|test|tokio::test(\(.*\))?)\]$")
MOD_RE = re.compile(r"(?:pub(?:\([^)]*\))?\s+)?mod\s+(\w+)\s*;")


def strip_rust(source: str) -> str:
    """Remove comments and literal contents, keeping line breaks."""
    out: list[str] = []
    pos = 0
    while True:
        m = RUST_TOKEN_RE.search(source, pos)
        if m is None:
            out.append(source[pos:])
            return "".join(out)
        out.append(source[pos : m.start()])
        end = m.end()
        if m.lastgroup == "block":
            depth = 1
            while depth:
                nxt = re.compile(r"/\*|\*/").search(source, end)
                if nxt is None:
                    end = len(source)
                    break
                depth += 1 if nxt.group() == "/*" else -1
                end = nxt.end()
        removed = source[m.start() : end]
        out.append('""' if m.lastgroup in ("raw", "string", "char") else " ")
        out.append("\n" * removed.count("\n"))
        pos = end


def _closing(code: str, start: int, opening: str, closing: str) -> int:
    """Index after the bracket that closes the one at `start`."""
    depth = 0
    for i in range(start, len(code)):
        if code[i] == opening:
            depth += 1
        elif code[i] == closing:
            depth -= 1
            if depth == 0:
                return i + 1
    return len(code)


def attributes(code: str) -> list[tuple[int, int, bool, str]]:
    """Every attribute of stripped source: (start, end, is_inner, compact text)."""
    found = []
    pos = 0
    while m := ATTR_RE.search(code, pos):
        end = _closing(code, m.end() - 1, "[", "]")
        found.append((m.start(), end, bool(m.group("inner")), "".join(code[m.start() : end].split())))
        pos = end
    return found


def _item_end(code: str, start: int) -> int:
    """End of the item beginning at `start`: its `;` or its closing brace."""
    depth = 0
    for i in range(start, len(code)):
        c = code[i]
        if c in "([":
            depth += 1
        elif c in ")]":
            depth -= 1
        elif depth == 0 and c == ";":
            return i + 1
        elif depth == 0 and c == "{":
            return _closing(code, i, "{", "}")
    return len(code)


def test_regions(code: str) -> tuple[list[tuple[int, int]], list[str]]:
    """Spans compiled only for tests, and names of out-of-line test modules."""
    regions: list[tuple[int, int]] = []
    modules: list[str] = []
    attrs = attributes(code)
    i = 0
    while i < len(attrs):
        start, end, inner, text = attrs[i]
        if inner:
            before = code[:start]
            if TEST_ATTR_RE.match(text) and before.count("{") == before.count("}"):
                regions.append((0, len(code)))
            i += 1
            continue
        group = [text]
        while i + 1 < len(attrs) and not attrs[i + 1][2] and not code[end : attrs[i + 1][0]].strip():
            i += 1
            group.append(attrs[i][3])
            end = attrs[i][1]
        i += 1
        if not any(TEST_ATTR_RE.match(t) for t in group):
            continue
        item = _item_end(code, end)
        regions.append((start, item))
        if m := MOD_RE.match(code[end:item].strip()):
            modules.append(m.group(1))
    return regions, modules


def test_only_files(sources: dict[str, str]) -> set[str]:
    """Files reached only through a `#[cfg(test)] mod name;` declaration."""
    prefixes: list[tuple[str, str]] = []
    for path, code in sources.items():
        regions, modules = test_regions(code)
        base = posixpath.dirname(path)
        if posixpath.basename(path) not in ("lib.rs", "main.rs", "mod.rs"):
            base = path.removesuffix(".rs")
        if (0, len(code)) in regions:
            prefixes.append((path, path.removesuffix(".rs") + "/"))
        for name in modules:
            prefixes.append((f"{base}/{name}.rs", f"{base}/{name}/"))
    return {p for p in sources for exact, tree in prefixes if p == exact or p.startswith(tree)}
