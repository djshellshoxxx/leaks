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
    r"(?:removed|deleted|disabled|dropped|ignored|skipped|quarantined|commented\s+out|omitted|outstanding|needed"
    r"|still\s+(?:needed|to\s+(?:do|be\s+done)))"
    r"|to\s+be\s+(?:tested|covered|verified)|unwritten|non[- ]?(?:existent|tested)"
    r"|partial(?:ly)?\s+(?:tested|covered|coverage|verified|exercised))\b|n't\b")
_TESTING = re.compile(
    r"(?i)\b(?:tests?|tested|testing|testable|coverage|covers?|covered|covering|exercis\w*|checked|verif(?:ied|ies|ying|ication)|(?:to|can|could|not|never)\s+verify"
    r"|asserts|asserted|asserting|assertions?|reproduc\w+|validated|demonstrated|proven)\b")
# A status, given to a finding ("<id>: deferred") or to its regression ("regression: none"),
# needs no word about testing. A status word followed by another word, or joined to one,
# describes behaviour ("deferred deletions", "skipped-entry"); before anything else, or at
# the end of the line, it is a status.
_NOT_DONE = (r"(?:(?:never|not)(?:[ _]+yet)?(?:[ _]+been)?[ _]+"
             r"(?:done|run|written|added|started|verified|checked|tested|covered|implemented|exercised|automated)"
             r"|not[ _]+yet)")
_IDLE = (r"(?:none|n/a|tbd|unverified|unchecked|waived|absent|missing|pending|deferred|skipped|planned"
         r"|omitted|outstanding|needed)")
_NO_WORD = r"(?![`*]*(?:\s+|-)?\w)"


def _ends(*words):
    """Lookahead: no further word follows, or one of `words` does."""
    return rf"(?:{_NO_WORD}|(?=[`*]*\s+(?:{'|'.join(words)})\b))"


_LATER = ("yet", "here", r"so\s+far", r"for\s+now")
# Between the id and its status: any punctuation and these linking words.
_GIVEN = (r"(?:[\W_]|\b(?:is|are|was|were|be|been|remains?|stays?|has|have|still|currently|now|status)\b)*"
          rf"(?:{_IDLE}{_ends(*_LATER, 'to', 'until')}|{_NOT_DONE}{_ends(*_LATER)})")
# "(High)", "[core]": a note that may stand between the id and its status.
_ASIDE = re.compile(r"\([^()]*\)|\[[^\[\]]*\]")
_ONE_ID = r"[A-Z]{3,4}-\d{2}(?:/\d{2})*"
_STATUS = re.compile(
    rf"(?i)(?<![A-Za-z0-9_]){_ONE_ID}"
    rf"(?:[`*]*(?:\s*(?:,|&|\+)|\s+and\b)(?:\s*and\b)?\s*[`*]*(?:AUD-(?:[A-Z0-9]+-)*)?{_ONE_ID})*{_GIVEN}")
_REGRESSION = re.compile(rf"(?i)\bregression(?:\s+tests?)?(?:\s+for\s+\S+)?{_GIVEN}")
# Audit lines only: a cited name said to be gone ("`x` was deleted"). Matches from the start of
# the clause, so that only what follows the last such statement can still cite a test.
_GONE = re.compile(
    r"(?i)^.*`[^`]+`\s*(?:\([^)]*\)\s*)?(?:(?:is|was|are|were|has|have|been|got|still)\s+)*"
    rf"(?:{_NOT_DONE}|missing|deleted|removed|skipped|disabled|ignored|commented\s+out){_ends(*_LATER)}")
# Identifiers are names, not prose: backticked words and snake_case.
_CODE = re.compile(r"`[^`]*`|\b[a-z0-9]*_[a-z0-9_]*\b")
_JOINED = re.compile(r"(?<=[A-Za-z])[-_](?=[A-Za-z])")
_BARE_CONTRACTION = re.compile(
    r"(?i)\b(doesn|isn|wasn|aren|weren|don|didn|hasn|haven|hadn|couldn|wouldn|shouldn|can|won)t\b")
_SPLIT_UN = re.compile(r"(?i)\b(un)-(?=(?:tested|covered|verified|checked|written|exercised|implemented)\b)")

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
    """One spelling for apostrophes, contractions that lack one, and "un-tested"."""
    line = _BARE_CONTRACTION.sub(r"\1't", line.replace("\u2019", "'"))
    return _SPLIT_UN.sub(r"\1", line)


def _denies(line):
    return bool(_NO_TEST.search(line) or _DENIAL.search(line)
                or any(p.search(t) for t in {line, _ASIDE.sub(" ", line)} for p in (_STATUS, _REGRESSION))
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
        rest, gone = _GONE.subn("", c)
        if not denied:
            kept.append(rest)
        denied = denied or bool(gone)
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
