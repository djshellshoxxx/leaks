# SPDX-License-Identifier: AGPL-3.0-or-later
"""Text-level reading of Rust source: comments, literals, attributes and test code.

Not a Rust parser. It does not expand macros or follow `include!` or `#[path]`;
code it cannot place in a test is treated as production code.
"""

from __future__ import annotations

import posixpath
import re

# A character of an identifier, lifetime or literal suffix. Outside comments and
# literals, rustc takes non-ASCII only in identifiers and whitespace.
IDENT = r"[^\x00-\x2f\x3a-\x40\x5b-\x5e\x60\x7b-\x7f\x85\u200e\u200f\u2028\u2029]"
_TOKEN_RE = re.compile(
    rf"""
    (?P<line>//[^\n]*)
  | (?P<block>/\*)
    # `r` starts a raw string only at the start of a token.
  | (?P<raw>(?<!{IDENT})[bc]?r(?P<hashes>\#*)".*?"(?P=hashes){IDENT}*)
  | (?P<string>[bc]?"(?:\\.|[^"\\])*"{IDENT}*)
  | (?P<char>b?'(?:\\[^\n][^'\n]*|[^'\\\n])'{IDENT}*)
    # Lifetimes and raw identifiers: consumed whole, and they stay code.
  | (?P<code>'(?:r\#)?{IDENT}+|(?<!{IDENT})r\#{IDENT}+)
    # Rust whitespace that Python's `\s` does not match.
  | (?P<mark>[\u200e\u200f])
    """,
    re.S | re.X,
)
_SHEBANG_RE = re.compile(r"(?P<shebang>.*)", re.S)
_COMMENT_EDGE_RE = re.compile(r"/\*|\*/")
# Whitespace and comments that are not doc comments, up to a `/*`.
_SKIP_RE = re.compile(r"(?:[\t\n\v\f\r \x85\u200e\u200f\u2028\u2029]|//(?!!|/(?!/))[^\n]*)*")
_PLAIN_BLOCK_RE = re.compile(r"/\*(?!!|\*(?![*/]))")


def _comment_end(source: str, pos: int) -> int:
    """End of the block comment whose `/*` ends at `pos`; comments nest."""
    depth = 1
    while depth:
        edge = _COMMENT_EDGE_RE.search(source, pos)
        if edge is None:
            return len(source)
        depth += 1 if edge.group() == "/*" else -1
        pos = edge.end()
    return pos


def _shebang_end(source: str) -> int:
    """End of a first line that rustc drops, else 0. `#!` opens a shebang unless
    the next token after whitespace and non-doc comments is `[`; an unterminated
    comment is such a comment."""
    start = 1 if source.startswith("\ufeff") else 0
    if not source.startswith("#!", start):
        return 0
    pos = _SKIP_RE.match(source, start + 2).end()
    while _PLAIN_BLOCK_RE.match(source, pos):
        pos = _SKIP_RE.match(source, _comment_end(source, pos + 2)).end()
    if source.startswith("[", pos):
        return 0
    end = source.find("\n", start)
    return len(source) if end < 0 else end


class _Scanner:
    """`search(source, pos)` finds the next text to blank: a shebang line, a
    comment opener, a literal or a direction mark."""

    def search(self, source: str, pos: int = 0) -> re.Match[str] | None:
        if pos == 0 and (end := _shebang_end(source)):
            return _SHEBANG_RE.match(source, 0, end)
        while (m := _TOKEN_RE.search(source, pos)) and m.lastgroup == "code":
            pos = m.end()
        return m


RUST_TOKEN_RE = _Scanner()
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
# A macro invocation up to its opening delimiter.
MACRO_RE = re.compile(rf"{IDENT}\s*!\s*(?=[(\[{{])")
CLOSERS = {"(": ")", "[": "]", "{": "}"}
# Targets Cargo finds by itself; `_auto_target` adds build scripts.
AUTO_TARGET_RE = re.compile(r"(?:\A|/)src/(?:lib|main|bin/[^/]+(?:/main)?)\.rs\Z")
# Pulls a file in under a name this reader cannot resolve.
REDIRECT_RE = re.compile(r"\binclude\s*!|#!?\s*\[\s*(?:r#)?(?:cfg_attr\b[^\]]*\b)?path\s*=")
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
            end = _comment_end(source, end)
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
    """Every attribute of stripped source: (start, end, is_inner, compact text).
    The compact text has no raw-identifier prefixes: `r#name` means `name`."""
    found = []
    pos = 0
    while m := ATTR_RE.search(code, pos):
        end = _closing(code, m.end() - 1, "[", "]")
        text = re.sub(r"\br#", "", code[m.start() : end])
        found.append((m.start(), end, bool(m.group("inner")), "".join(text.split())))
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


def _macro_arguments(code: str) -> list[tuple[int, int]]:
    """Spans of the delimited arguments of `name!` invocations."""
    return [(m.end(), _closing(code, m.end(), code[m.end()], CLOSERS[code[m.end()]])) for m in MACRO_RE.finditer(code)]


def test_regions(code: str) -> tuple[list[tuple[int, int]], list[str]]:
    """Spans compiled only for tests, and names of out-of-line test modules."""
    regions: list[tuple[int, int]] = []
    modules: list[str] = []
    attrs = attributes(code)
    arguments = _macro_arguments(code)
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
        # A macro may discard the attribute and keep the item.
        if any(a < start < b for a, b in arguments):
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


def _auto_target(path: str) -> bool:
    parts = path.split("/")
    return AUTO_TARGET_RE.search(path) is not None or (parts[-1] == "build.rs" and "src" not in parts)


def test_only_files(sources: dict[str, str], roots: frozenset[str] | set[str] = frozenset()) -> set[str]:
    """Files reached only through a `#[cfg(test)] mod name;` declaration, and
    files that are test code from top to bottom.

    A file that production code also declares is not test-only, nor, through a
    declaration, is a target Cargo finds by itself or one of `roots` (targets a
    manifest names). No directory that holds such a target is a test directory:
    the target's modules lie there too. While production code uses `#[path]`,
    `include!` or `mod name;` inside a block, only the files that are test code
    from top to bottom are."""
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
    roots = set(roots) | {p for p in sources if _auto_target(p)}
    reached: set[str] = set()  # declared by production code from outside the test tree
    while True:
        named = whole | ({exact for exact, _ in declared} - roots)
        below = tuple(t for t in trees | {tree for _, tree in declared} if not any(r.startswith(t) for r in roots))
        tests = {p for p in sources if p in named or p.startswith(below)} - reached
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
            declarations = list(MOD_DECL_RE.finditer(live_code))
            # Inside a block the directory is not the file's own, so it counts as a redirect.
            redirected = (
                redirected
                or REDIRECT_RE.search(live_code) is not None
                or any(_nested(live_code, m.start()) for m in declarations)
            )
            # A crate root may sit anywhere, so try both places a child can be.
            for name in (m.group(1) for m in declarations):
                for base in (posixpath.dirname(path), path.removesuffix(".rs")):
                    shipped.add(_module_target(base, name))
        if redirected:
            shipped |= declared
        found = (tests - whole) & {exact for exact, _ in shipped}
        if not found and not declared & shipped and not (redirected and trees):
            return tests
        reached |= found
        declared -= shipped
        if redirected:
            trees = set()
