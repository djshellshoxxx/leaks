#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Text extraction for tools/claims_lint.py: the prose a reader sees, with line numbers.

Joins what the reader sees as one text (wrapped paragraphs and block quotes, Fluent
continuation lines, Rust string continuations, tags and comments inside a sentence) and
returns text that is not in the flow (attribute values, comments, link targets) on its own.
Every step is linear in the input. Not handled: look-alike letters of other scripts, and
text put together at run time.
"""
import bisect
import html
import re
import unicodedata

JOIN = "\x1e"   # a line end that shows nothing between the two lines
BREAK = "\x1f"  # end of a block of text

CONTROL = re.compile(r"[\x00-\x08\x0e-\x1f\x7f]")
OPENERS = {"<!--": "-->", "{#": "#}"}
TAG = re.compile(r"</?[A-Za-z][^<>]*>|<[!?][^<>]*>|\{%[^{}]*%\}")
TAG_NAME = re.compile(r"</?([A-Za-z][A-Za-z0-9]*)")
ATTR = re.compile(r"""=\s*(?:"([^"]*)(?:"|$)|'([^']*)(?:'|$)|([^\s"'<>]+))""")
# Elements that end a block of text. Any other element is inline, as in a browser.
BLOCK_TAGS = frozenset("address article aside blockquote body caption dd details div dl dt fieldset "
                       "figcaption figure footer form h1 h2 h3 h4 h5 h6 head header hr html legend li "
                       "main meta nav ol option p pre script section select style summary svg table "
                       "tbody td textarea tfoot th thead title tr ul".split())
SPACED_TAGS = frozenset("br button img input label".split())
LITERAL = re.compile(r'\{{1,2}-?\s*"([^"{}]*)"\s*-?\}{1,2}')  # { "text" } in Fluent and templates
LINK = re.compile(r"\](?:\(([^()\n]*)\)|\[[^\[\]\n]*\])")
MD_ESCAPE = re.compile(r"\\([!-/:-@\[-`{-~])")
RUST_ESCAPE = re.compile(r"""\\(?:(\n\s*)|u\{([0-9A-Fa-f_]{1,8})\}|x([0-7][0-9A-Fa-f])|([nrt])|(["'\\]))""")
FTL_ESCAPE = re.compile(r"\\u([0-9A-Fa-f]{4})|\\U([0-9A-Fa-f]{6})")
ADJACENT = re.compile(r'"\s*,\s*"')  # concat!("100% ", "secure")
QUOTE = re.compile(r"\s*>[>\s]*")
ITEM = re.compile(r"\s*(?:#{1,6}(?:\s|$)|\||[-*+]\s|\d+[.)]\s)")
RUST_COMMENT = re.compile(r"\s*(?://[/!]?|/\*[*!]?|\*/?(?=\s|$))")
FTL_MESSAGE = re.compile(r"(-?[A-Za-z][\w-]*)\s*=")
FTL_PART = re.compile(r"\s+(?:\.[A-Za-z][\w-]*\s*=|\*?\[[^\[\]]*\])")
SENTENCE_END = re.compile(r'(?<=[.!?])\s+|(?<=[.!?]")\s+|\s*\|\s*')

KINDS = {".md": "md", ".txt": "md", ".html": "html", ".htm": "html", ".svg": "html",
         ".ftl": "ftl", ".rs": "rs", ".css": "plain", ".js": "plain", ".json": "plain"}


class Block:
    """One block of normalised text; `line(offset)` is the source line of a character."""

    def __init__(self, text, starts, lines):
        self.text, self._starts, self._lines = text, starts, lines

    def line(self, offset):
        return self._lines[max(bisect.bisect_right(self._starts, offset) - 1, 0)]

    def sentences(self):
        """Yield (sentence, offset of its first character)."""
        pos = 0
        for m in SENTENCE_END.finditer(self.text):
            if m.start() > pos:
                yield self.text[pos:m.start()], pos
            pos = m.end()
        if pos < len(self.text):
            yield self.text[pos:], pos


def _line_ends(text, start=0, end=None):
    end = len(text) if end is None else end
    return text.count("\n", start, end) + text.count(JOIN, start, end)


def _same_lines(text, shown=""):
    """What a removed construct leaves behind: its line ends, which show nothing."""
    return shown + JOIN * _line_ends(text)


def _split_comments(text):
    """Return (text without <!-- --> and {# #}, [(offset, comment)]). An unclosed comment stays text."""
    out, aside, pos = [], [], 0
    nxt = {o: text.find(o) for o in OPENERS}
    while any(i >= 0 for i in nxt.values()):
        opener = min((o for o in nxt if nxt[o] >= 0), key=nxt.get)
        start = nxt[opener]
        end = text.find(OPENERS[opener], start + len(opener))
        if end < 0:
            nxt[opener] = -1
            continue
        stop = end + len(OPENERS[opener])
        body = text[start + len(opener):end]
        out += [text[pos:start], _same_lines(body)]
        aside.append((start, body))
        pos = stop
        for o in nxt:
            if 0 <= nxt[o] < pos:
                nxt[o] = text.find(o, pos)
    return "".join(out) + text[pos:], aside


def _strip_tags(text, aside):
    line, last = 1, 0

    def show(m):
        nonlocal line, last
        line += _line_ends(text, last, m.start())
        last = m.start()
        tag, name = m.group(0), TAG_NAME.match(m.group(0))
        name = name.group(1).lower() if name else ""
        for a in ATTR.finditer(tag):
            value = a.group(1) or a.group(2) or a.group(3)
            if value:
                aside.append((line, value))
        return _same_lines(tag, BREAK if name in BLOCK_TAGS else " " if name in SPACED_TAGS else "")

    return TAG.sub(show, text)


def _char(code):
    c = chr(code) if code < 0x110000 and not 0xD800 <= code < 0xE000 else " "
    return " " if CONTROL.match(c) or c == "\n" else c


def _rust(m):
    if m.group(1):
        return _same_lines(m.group(1))
    if m.group(2):
        return _char(int(m.group(2).replace("_", "") or "20", 16))
    if m.group(3):
        return _char(int(m.group(3), 16))
    return " " if m.group(4) else m.group(5)


def _tidy(text):
    """Entities, compatibility forms, invisible characters and emphasis marks."""
    text = html.unescape(text)
    if not text.isascii():
        text = unicodedata.normalize("NFKC", text)
        text = "".join(c for c in text if unicodedata.category(c) not in ("Cf", "Mn"))
        text = text.translate({0x201C: '"', 0x201D: '"', 0x2019: "'"})
    return re.sub(r"[*_`~\[\]]|\\$", "", text)


def _groups(lines, kind):
    """Split (number, line, joined) rows into blocks, dropping list, quote and comment marks."""
    cur, state = [], None
    for n, line, joined in lines:
        new, now = False, None
        if kind == "ftl":
            if line.startswith("#"):
                now, line = "comment", line.lstrip("#")
                new = not line.strip()
            elif not line.strip():
                continue  # a blank line inside a message does not end it
            else:
                m = FTL_MESSAGE.match(line) or FTL_PART.match(line)
                new = m is not None
                if m:
                    yield [(n, m.group(0), False)]
                    line = line[m.end():]
        elif kind == "html":
            pass  # only tags (BREAK) end a block of text
        else:
            if kind == "rs":
                m = RUST_COMMENT.match(line)
                now = "comment" if m else "code"
                line = line[m.end():] if m else line
            quote = QUOTE.match(line) if kind != "plain" else None
            if quote:
                line = line[quote.end():]
                new = state is None or not line.strip()
                now = "quote"
            elif state == "quote" and line.strip():
                now = "quote"  # lazy continuation
            if not line.strip() or ITEM.match(line):
                new = True
        if (new or now != state) and not joined and cur:
            yield cur
            cur = []
        state = now
        if line.strip():
            cur.append((n, line, joined))
            if kind in ("md", "rs") and re.match(r"\s*(#{1,6}\s|\|)", line):
                yield cur
                cur = []
        elif kind == "md":
            state = None
    if cur:
        yield cur


def _block(rows):
    text, starts, lines, gap = [], [], [], False
    size = 0
    for n, raw, joined in rows:
        raw = _tidy(raw)
        part = " ".join(raw.split())
        if not part:
            gap = True
            continue
        if size and (gap or not joined or raw[:1].isspace()):
            text.append(" ")
            size += 1
        starts.append(size)
        lines.append(n)
        text.append(part)
        size += len(part)
        gap = raw[-1:].isspace()
    joined = "".join(text)
    lead = len(joined) - len(joined.lstrip(" #>-+"))
    return Block(joined[lead:], [max(s - lead, 0) for s in starts], lines) if joined[lead:] else None


def _rows(chunk, first):
    """(line number, text, joined to the line before) for one BREAK-free chunk."""
    n, joined = first, False
    for piece in re.split(f"([\n{JOIN}])", chunk):
        if piece == "\n" or piece == JOIN:
            n, joined = n + 1, piece == JOIN
        else:
            yield n, piece, joined


def blocks(text, kind):
    """Yield the Blocks of a file of the given kind ('md', 'html', 'ftl', 'rs' or 'plain')."""
    text = CONTROL.sub("", text.replace("\r\n", "\n").replace("\r", "\n"))
    text = text.replace("\x0b", " ").replace("\x0c", " ")
    if kind == "rs":
        text = ADJACENT.sub(lambda m: _same_lines(m.group(0), " "), RUST_ESCAPE.sub(_rust, text))
    elif kind == "ftl":
        text = FTL_ESCAPE.sub(lambda m: _char(int(m.group(1) or m.group(2), 16)), text)
    aside = []
    if kind != "plain":
        flow, comments = _split_comments(text)
        starts = [m.end() for m in re.finditer("\n", text)]
        aside = [(bisect.bisect_right(starts, at) + 1, body) for at, body in comments]
        text = LITERAL.sub(lambda m: _same_lines(m.group(0), m.group(1).replace("\n", " ")),
                           _strip_tags(flow, aside))
    if kind == "md":
        line, last = 1, 0

        def link(m):
            nonlocal line, last
            line += _line_ends(text, last, m.start())
            last = m.start()
            if m.group(1):
                aside.append((line, m.group(1)))
            return ""

        text = MD_ESCAPE.sub(r"\1", LINK.sub(link, text))
    n = 1
    for chunk in text.split(BREAK):
        for rows in _groups(_rows(chunk, n), kind):
            b = _block(rows)
            if b:
                yield b
        n += _line_ends(chunk)
    for first, body in aside:
        b = _block(_rows(body, first))
        if b:
            yield b
