# SPDX-License-Identifier: AGPL-3.0-or-later
"""Text-level reading of Rust source: comments, literals, attributes and test code.

Not a Rust parser. It does not expand macros or follow `include!` or `#[path]`;
code it cannot place in a test is treated as production code.
"""

from __future__ import annotations

import posixpath
import re

RUST_TOKEN_RE = re.compile(
    r"""
    # rustc drops a first line "#!..." unless it opens an attribute. A comment
    # after "#!" is left as code rather than guessed at.
    (?P<shebang>\A\ufeff?\#!(?![\s\u200e\u200f]*(?:\[|/[/*]))[^\n]*)
  | (?P<line>//[^\n]*)
  | (?P<block>/\*)
  | (?P<raw>\b[bc]?r(?P<hashes>\#*)".*?"(?P=hashes))
  | (?P<string>[bc]?"(?:\\.|[^"\\])*")
  | (?P<char>b?'(?:\\[^\n][^'\n]*|[^'\\\n])')
    """,
    re.S | re.X,
)
ATTR_RE = re.compile(r"#\s*(?P<inner>!?)\s*\[")
# Attribute text with all whitespace removed. `any(test, ...)` is not test-only.
TEST_ATTR_RE = re.compile(r"^#!?\[(cfg\((test|all\(test[,)].*)\)|test|tokio::test(\(.*\))?)\]$")
MOD_RE = re.compile(r"(?:pub(?:\([^)]*\))?\s+)?mod\s+(?:r#)?(\w+)\s*;")
MOD_DECL_RE = re.compile(r"\bmod\s+(?:r#)?(\w+)\s*;")
# What a test attribute may stand on to make a test region. A field, variant,
# match arm or statement does not end where `_item_end` looks, so gets none.
ITEM_RE = re.compile(
    r"""\s*(?:pub(?:\s*\([^)]*\))?\s+)?
    (?:(?:const|async|unsafe|default|auto|extern(?:\s*"")?)\s+)*
    (?:(?:mod|fn|impl|trait|struct|enum|use|const|static|type|extern)\b|union\s+\w|macro_rules\s*!)""",
    re.X,
)
# Pulls a file in under a name this reader cannot resolve.
REDIRECT_RE = re.compile(r"\binclude\s*!|#!?\s*\[\s*(?:r#)?(?:cfg_attr\b[^\]]*\b)?path\s*=")
INLINE_MOD_RE = re.compile(r"\bmod\s+(?:r#)?(\w+)\s*\{")
# Rust whitespace that Python's `\s` does not match.
MARKS = str.maketrans("\u200e\u200f", "  ")


def strip_rust(source: str) -> str:
    """Remove comments and literal contents, keeping line breaks."""
    source = source.removeprefix("\ufeff").translate(MARKS)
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
    """End of the item beginning at `start`: its `;` or its closing brace, and
    never past the delimiter that encloses it."""
    depth = 0
    for i in range(start, len(code)):
        c = code[i]
        if depth == 0 and c == "{":
            return _closing(code, i, "{", "}")
        if c in "([{":
            depth += 1
        elif c in ")]}":
            if depth == 0:
                return i
            depth -= 1
        elif depth == 0 and c == ";":
            return i + 1
    return len(code)


def _nested(code: str, at: int) -> bool:
    """Whether `at` lies inside any pair of delimiters."""
    return any(code.count(a, 0, at) != code.count(b, 0, at) for a, b in ("{}", "()", "[]"))


def test_regions(code: str) -> tuple[list[tuple[int, int]], list[str]]:
    """Spans compiled only for tests, and names of out-of-line test modules."""
    regions: list[tuple[int, int]] = []
    modules: list[str] = []
    attrs = attributes(code)
    i = 0
    head = 0  # end of the inner attributes that open the file
    while i < len(attrs):
        start, end, inner, text = attrs[i]
        if inner:
            # Only these cover the whole file; any other stays production code.
            if not code[head:start].strip():
                head = end
                if TEST_ATTR_RE.match(text):
                    regions.append((0, len(code)))
            i += 1
            continue
        group = [text]
        while i + 1 < len(attrs) and not attrs[i + 1][2] and not code[end : attrs[i + 1][0]].strip():
            i += 1
            group.append(attrs[i][3])
            end = attrs[i][1]
        i += 1
        if not any(TEST_ATTR_RE.match(t) for t in group) or not ITEM_RE.match(code, end):
            continue
        # After `<`, `,`, `(` and the like it is a generic parameter, a macro
        # argument or an expression, which `_item_end` cannot bound. `$(` opens a
        # macro repetition, which may hold whole items.
        if (before := code[:start].rstrip()) and before[-1] not in "{};]" and not before.endswith("$("):
            continue
        item = _item_end(code, end)
        regions.append((start, item))
        # Only a top-level declaration without `path` names a file we can find.
        if not _nested(code, start) and not any("path=" in t for t in group):
            if m := MOD_RE.match(code[end:item].strip()):
                modules.append(m.group(1))
    return regions, modules


def _module_target(base: str, name: str) -> tuple[str, str]:
    return f"{base}/{name}.rs", f"{base}/{name}/"


def test_only_files(sources: dict[str, str], roots: frozenset[str] | set[str] = frozenset()) -> set[str]:
    """Files reached only through a `#[cfg(test)] mod name;` declaration, and
    files that are test code from top to bottom.

    A file that production code also declares is not test-only, nor is one of
    `roots` (files Cargo compiles by itself) through a declaration. While
    production code uses `#[path]` or `include!`, only the latter files are."""
    whole: set[str] = set()
    trees: set[str] = set()  # directories below a whole-test file
    declared: set[tuple[str, str]] = set()
    scanned = {path: test_regions(code) for path, code in sources.items()}
    for path, (regions, modules) in scanned.items():
        base = posixpath.dirname(path)
        if posixpath.basename(path) not in ("lib.rs", "main.rs", "mod.rs"):
            base = path.removesuffix(".rs")
        if (0, len(sources[path])) in regions:
            whole.add(path)
            trees.add(path.removesuffix(".rs") + "/")
        declared.update(_module_target(base, name) for name in modules)
    while True:
        named = whole | ({exact for exact, _ in declared} - roots)
        below = tuple(trees | {tree for _, tree in declared})
        tests = {p for p in sources if p in named or (p.startswith(below) and p not in roots)}
        shipped: set[tuple[str, str]] = set()
        redirected = False
        for path, code in sources.items():
            if path in tests:
                continue
            regions = scanned[path][0]
            live = list(code)
            for a, b in regions:
                live[a:b] = " " * (b - a)
            live_code = "".join(live)
            redirected = redirected or REDIRECT_RE.search(live_code) is not None
            # An inline module takes the directory of a test module of that name.
            names = MOD_DECL_RE.findall(live_code) + [
                m.group(1) for m in INLINE_MOD_RE.finditer(live_code) if not _nested(live_code, m.start())
            ]
            # A crate root may sit anywhere, so try both places a child can be.
            for name in names:
                for base in (posixpath.dirname(path), path.removesuffix(".rs")):
                    shipped.add(_module_target(base, name))
        if redirected:
            shipped |= declared
        if not declared & shipped and not (redirected and trees):
            return tests
        declared -= shipped
        if redirected:
            trees = set()
