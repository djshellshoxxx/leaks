#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Decides which parts of a file or an audit line can count as regression-test evidence.

Text that says something is not covered, commented-out tests and skipped or ignored tests are
not evidence. Line-based and textual, like the reports that use it. A clause that both negates
and speaks about testing is dropped, whether or not the negation is aimed at the test, so some
real evidence is lost on purpose. Only English is read; wording without such a pair of words, a
denial in another sentence without a status word after the id, or one on another line still
counts.
"""
import re

import toolpath  # noqa: F401  (puts tools/ on the import path)
from rust_regions import _item_end, mask
from test_map import NOT_COVERED_RE

# "Regression test: none", "no test covers this": denials that NOT_COVERED_RE does not match.
_NO_TEST = re.compile(r"(?i)\btests?\b\**\s*:\s*\**\s*(?:none|no|n/a)\b|\b(?:no|without)\s+(?:\w+\s+){0,2}tests?\b")
# "does not cover", "fails to test", "no coverage", "still needs a test", "FIXME".
_DENIAL = re.compile(
    r"(?i)(?:(?:\b(?:not|never|cannot)|n't)\s+(?:\w+\s+){0,2}(?:covers?|covering|tests?|testing|exercises?|exercising)"
    r"|\bfail(?:s|ed|ing)?\s+to\s+(?:\w+\s+)?(?:cover|test|exercise)"
    r"|\b(?:no|without)\s+(?:\w+\s+){0,2}coverage"
    r"|\b(?:lack|need)(?:s|ed|ing)?\s+(?:\w+\s+){0,3}(?:tests?|coverage)"
    r"|\b(?:fixme|tbd|tba|untestable|unexercised|unasserted|no\s+(?:\w+\s+)?regression))\b")
# Audit lines only; in a code comment "never reached" usually describes behaviour.
_NOT_COVERING = re.compile(r"(?i)(?:\b(?:not|never)|n't)\s+(?:\w+\s+){0,2}reach(?:es)?\b")
# "No regression test. See `x`.": the pointer belongs to the denial before it.
_POINTER = re.compile(r"(?i)^\W*(?:see|compare|refer to)\b")
# NOT_COVERED_RE also matches descriptions of behaviour ("restore-pending", "a bad entry is
# skipped"). Such a line denies coverage only if it says so outright or speaks about tests.
_OUTRIGHT = re.compile(
    r"(?i)\b(?:untested|unimplemented|uncovered|todo)\b|\bmissing\s+tests?\b"
    r"|(?:\b(?:not|never|no)|n't)\s+(?:\w+\s+){0,2}(?:covered|implemented|tested|exercised|automated|yet)\b")
_ABOUT_TESTS = re.compile(r"(?i)\b(?:tests?|coverage)\b")
_CLAUSE = re.compile(r";|(?<!\\)\||(?<=[.!?])\s+")
# Fail closed: a negation and a word about testing in one clause, whatever their order.
_NEGATION = re.compile(
    r"(?i)\b(?:no|not|never|none|nothing|nobody|neither|nor|without|cannot|unable|impossible|missing|absent|xxx"
    r"|lack\w*|fail(?:s|ed|ing)?\s+to|zero\s+(?:tests?|coverage)|to\s+be\s+(?:written|added|done)"
    r"|(?:will|should)\s+(?:\w+\s+)?(?:add|have)|need\w*\s+(?:testing|verification|verifying)"
    r"|(?:tests?|testing)\s+(?:\w+\s+)?later"
    r"|(?:tests?|coverage)(?:\s+for\s+\S+)?\s+(?:(?:is|was|were|got|has\s+been|have\s+been)\s+)?"
    r"(?:removed|deleted|disabled|dropped|ignored|skipped|quarantined))\b|n't\b")
_TESTING = re.compile(
    r"(?i)\b(?:tests?|tested|testing|testable|coverage|covers?|covered|covering|exercis\w*|checked|verif(?:ied|ies|ying|ication)|(?:to|can|could|not|never)\s+verify"
    r"|asserts|asserted|asserting|assertions?|reproduc\w+|validated|demonstrated|proven)\b")
# A status given to the finding itself ("<id>: deferred"), which needs no word about testing.
_STATUS = re.compile(
    r"(?i)(?<![A-Za-z0-9_])[A-Z]{3,4}-\d{2}(?:/\d{2})*\**\s*(?:[:=(\u2013\u2014]|-\s|\b(?:is|was|remains|stays|has)\b)"
    r"\s*(?:(?:is|still|currently)\s+)*"
    r"(?:(?:none|n/a|unverified|unchecked|waived|absent|pending|deferred|skipped|planned)"
    r"(?=\s*(?:$|[).,;]|(?:yet|so\s+far|to|until)\b))"
    r"|not\s+(?:yet|done|run|written|started|verified|checked)(?=\s*(?:$|[).,;]|(?:yet|here)\b)))")
# Identifiers are names, not prose: backticked words and snake_case.
_CODE = re.compile(r"`[^`]*`|\b[a-z0-9]*_[a-z0-9_]*\b")
_JOINED = re.compile(r"(?<=[A-Za-z])[-_](?=[A-Za-z])")

_IGNORED = re.compile(
    r"(?:#\[(?:[^\[\]]|\[[^\[\]]*\])*\]\s*)*"
    r"#\[\s*(?:ignore\b|cfg_attr\s*\([^\]]*\bignore\b)(?:[^\[\]]|\[[^\[\]]*\])*\]\s*"
    r"(?:#\[(?:[^\[\]]|\[[^\[\]]*\])*\]\s*)*"
    r"(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:unsafe\s+)?fn\s+\w+")
_SKIPPED = re.compile(r"^([ \t]*)@(?:unittest\.|pytest\.mark\.)?skip\b")
_COMMENTED = re.compile(r"/\*.*?\*/|(?:^[ \t]*//[^\n]*(?:\n|\Z))+", re.M | re.S)
_TEST_ATTRIBUTE = re.compile(r"#\[\s*(?:\w+::)*test\b")


def _blank(chunk):
    """Keeps only the line breaks, so that line numbers do not move."""
    return "\n" * chunk.count("\n")


def _plain(line):
    return line.replace("\u2019", "'")


def _denies(line):
    return bool(_NO_TEST.search(line) or _DENIAL.search(line) or _STATUS.search(line)
                or NOT_COVERED_RE.search(line) and (_OUTRIGHT.search(line) or _ABOUT_TESTS.search(line)))


def says_not_covered(line):
    line = _plain(line)
    prose = _JOINED.sub(" ", _CODE.sub(" ", line))  # "unit-test", "not-tested"
    return _denies(line) or _denies(prose) or any(
        _NEGATION.search(c) and _TESTING.search(c) for c in _CLAUSE.split(prose))


def affirmed(line):
    """An audit line without the clauses that deny a test, or that only point on from one."""
    kept, denied = [], False
    for c in _CLAUSE.split(_plain(line)):
        denied = bool(says_not_covered(c) or _NOT_COVERING.search(c) or denied and _POINTER.match(c))
        if not denied:
            kept.append(c)
    return "; ".join(kept)


def _comment_lines_above(text, start):
    """Start of the run of comment lines directly above the line that holds `start`."""
    start = text.rfind("\n", 0, start) + 1
    while start:
        above = text.rfind("\n", 0, start - 1) + 1
        if not text[above:start].lstrip().startswith("//"):
            break
        start = above
    return start


def _drop_rust(text):
    text = _COMMENTED.sub(lambda m: _blank(m.group(0)) if _TEST_ATTRIBUTE.search(m.group(0))
                          else m.group(0), text)
    code = mask(text)
    out, pos = [], 0
    for m in _IGNORED.finditer(code):
        if m.start() < pos:
            continue
        start = max(pos, _comment_lines_above(text, m.start()))
        end = _item_end(code, m.start())
        out += [text[pos:start], _blank(text[start:end])]
        pos = end
    return "".join(out) + text[pos:]


def _drop_python(text):
    out, skip = [], None  # skip = [indent, seen the def line]
    for line in text.split("\n"):
        indent = len(line) - len(line.lstrip())
        if skip is not None and line.strip() and indent <= skip[0]:
            if skip[1]:
                skip = None
            elif line.lstrip().startswith(("def ", "async def ", "class ")):
                skip[1] = True
                out.append("")
                continue
        decorator = _SKIPPED.match(line)
        if skip is None and decorator:
            skip = [len(decorator.group(1)), False]
        out.append("" if skip is not None else line)
    return "\n".join(out)


def live(rel, text):
    """(text that may mention a finding, code that may define a test) of a test file."""
    if rel.endswith(".rs"):
        text = _drop_rust(text)
        return text, mask(text)
    if rel.endswith(".py"):
        text = _drop_python(text)
    return text, re.sub(r"(?m)^[ \t]*#(?![!\[])[^\n]*", "", text)
