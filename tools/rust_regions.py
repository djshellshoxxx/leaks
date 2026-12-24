#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Finds the test-only items of a Rust source file without a compiler. Linear in the input.

An item is test-only when a `#[cfg(test)]` or `#[cfg(all(test, ...))]` stands on it; other
forms are not recognised, which only makes the region smaller.
"""
import re

TOKEN = re.compile(r"""//|/\*|\b(?:b|c)?r\#*"|"|'(?:\\[^\n]{1,10}?|[^\\\n])'""")
COMMENT_EDGE = re.compile(r"/\*|\*/")
STRING_END = re.compile(r'\\.|"', re.S)
CFG_TEST = re.compile(r"#(!?)\s*\[\s*cfg\s*\(\s*(?:all\s*\(\s*)?test\b")
BRACKETS = re.compile(r"[()\[\]{};]")
NOT_LINE_END = re.compile(r"[^\n]")


def mask(text):
    """`text` with the inside of comments, strings and character literals blanked out."""
    out, pos = [], 0
    while m := TOKEN.search(text, pos):
        start, token = m.start(), m.group(0)
        if token == "//":
            end = text.find("\n", start)
        elif token == "/*":
            depth, end = 0, -1
            for edge in COMMENT_EDGE.finditer(text, start):
                depth += 1 if edge.group(0) == "/*" else -1
                if depth == 0:
                    end = edge.end()
                    break
        elif token == '"':
            end = next((e.end() for e in STRING_END.finditer(text, m.end()) if e.group(0) == '"'), -1)
        elif token.endswith('"'):  # raw string
            close = '"' + "#" * token.count("#")
            end = text.find(close, m.end())
            end = end + len(close) if end >= 0 else -1
        else:
            end = m.end()
        end = len(text) if end < 0 else end
        out += [text[pos:start], NOT_LINE_END.sub(" ", text[start:end])]
        pos = end
    return "".join(out) + text[pos:]


def _item_end(code, pos):
    """End of the item that starts at `pos`: its body's closing brace, or its semicolon."""
    depth, body = 0, False
    for m in BRACKETS.finditer(code, pos):
        c = m.group(0)
        if c == ";":
            if depth == 0:
                return m.end()
        elif c in "([{":
            body = body or (c == "{" and depth == 0)
            depth += 1
        else:
            depth -= 1
            if depth < 0 or (depth == 0 and body):
                return m.end()
    return len(code)


def test_only(text):
    """`text` with everything but its test-only items blanked out, line numbers kept."""
    code, out, pos = mask(text), [], 0
    while m := CFG_TEST.search(code, pos):
        # `#![cfg(test)]` covers the rest of the block (or file) that it opens
        start = m.end() if m.group(1) else m.start()
        end = _block_end(code, start) if m.group(1) else _item_end(code, start)
        out += [NOT_LINE_END.sub("", text[pos:m.start()]), text[m.start():end]]
        pos = end
    return "".join(out) + NOT_LINE_END.sub("", text[pos:])


def _block_end(code, pos):
    depth = 1
    for m in re.finditer(r"[{}]", code[pos:]):
        depth += 1 if m.group(0) == "{" else -1
        if depth == 0:
            return pos + m.end()
    return len(code)
