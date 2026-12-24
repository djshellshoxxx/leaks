#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Rules for tools/claims_lint.py: which wording is a claim, and which qualifies it.

A qualifier counts only where it is bound to the claim: directly before or after it, with
nothing but the listed filler words between. A negation or 'internal' elsewhere in the
sentence proves nothing ("audited with no findings", "the internal zone passed an audit",
"not only audited but certified"). Honest wording that fits none of these forms goes into
claims_allow.py as an exact sentence.
"""
import bisect
import re

from lint_io import CannotCheck

_SEP = r"[\s\-\u2010-\u2015]*"
ABSOLUTE = {
    "unhackable": rf"\bun{_SEP}hackable\b",
    "100% secure": rf"\b100\s?(%|percent|per cent){_SEP}(secure|anonymous|private|untraceable)\b",
    "perfectly anonymous": rf"\bperfect(ly)?{_SEP}anonym(ous|ity)\b",
    "untraceable": rf"\bun{_SEP}tr(a|ac)eable\b",
    "guaranteed anonymity": rf"\bguarantee(d|s)?{_SEP}(your\s|complete\s|total\s|full\s)?anonymity\b",
    "military-grade": rf"\bmilitary{_SEP}grade\b",
    "airtight": rf"\bair{_SEP}tight\b",
}
_MID = r"(?:[\w/&-]+,?\s+){0,3}"
_REVIEW = r"(?:audit(?:s|ors?)?|review(?:s|ed|ers?)?)"  # 'audited' has its own rule
ASSURANCE = {
    # "audited access" = access that is audit-logged (15 §5.9); "audited access control" is a claim
    "audited": r"\baudited\b(?!\s+access(?:\s+events?)?(?:$|[\s]*[,.;:()]))",
    "certified": r"\bcertified\b",
    "audit passed": r"\baudits?\b(?!/)",  # only with a 'pass' near it, see _passed
    "independent audit": rf"\bindependent(?:ly)?\s+{_MID}{_REVIEW}\b",
    "external audit": rf"\b(?:external|third[- ]party|outside)(?:ly)?\s+{_MID}{_REVIEW}\b",
}
ABSOLUTE = {k: re.compile(v, re.I) for k, v in ABSOLUTE.items()}
ASSURANCE = {k: re.compile(v, re.I) for k, v in ASSURANCE.items()}

MAX_PER_SENTENCE = 200  # claim words looked at in one sentence
NEAR = 160  # characters of context looked at on each side of a match
CLAUSE_BREAK = re.compile(r"[,;:.()\u2013\u2014]|\s-\s")

_NOT = r"(?:\b(?:not|never|nor|neither|cannot)\b|n't\b)"
_FILL = (r"(?:yet|been|be|being|ever|currently|formally|fully|independently|externally|publicly|"
         r"professionally|by|an?|any|the|"
         r"(?:human|internally|audited|certified|reviewed|tested|approved)\s+(?:or|nor))")
_THING = r"(?:components?|crates?|parts?|releases?|versions?|code|modules?|builds?)"
# "never audited less than twice" is no negation.
_CANCELLED_AFTER = re.compile(r"(?i)^\s+(?:just|only|merely|solely|once|twice|less|fewer|more|alone|without)\b")
_NOT_BEFORE = re.compile(rf"(?i){_NOT}(?:\s+{_FILL}){{0,5}}\s+$")
_NONE_BEFORE = re.compile(
    rf"(?i)(?:^|[,;:.]\s*)(?:no|none\s+of\s+(?:the|these|its))\s+(?:\w+\s+)?{_THING}"
    rf"\s+(?:has|have|is|are|was|were)(?:\s+{_FILL}){{0,4}}\s+$")
_CALLED_BEFORE = re.compile(r"(?i)\b(?:before|until)\s+\w+\s+can\s+be\s+called\s+$")
_AI = r"ai(?:[- ]assisted)?"
_INTERNAL_AUDITED = re.compile(rf"(?i)\b(?:internally|{_AI})(?:[\s-]+(?:internally|{_AI}))?[\s-]+$")
_INTERNAL_AUDIT = re.compile(
    rf"(?i)\b(?:internal|{_AI})(?:,?[\s-]+(?:internal|{_AI}|security|source|code)){{0,3}}[\s-]+$")
_PASS_BEFORE = re.compile(r"(?i)\bpass(?:ed|es|ing)\b(?=[^.;:]{0,80}$)")
_PASS_AFTER = re.compile(r"(?i)^\s+(?:has\s+|have\s+|was\s+|is\s+)?(?:been\s+)?(?:successfully\s+)?passed\b")
_ARTICLE = r"(?:(?:an?|the|any|its|their|further|full|qualified|human|separate|fresh)\s+)*"
_ONLY_ARTICLES = re.compile(rf"(?i)\s+{_ARTICLE}")
_NEEDS_BEFORE = re.compile(
    rf"(?i)(?:\b(?:requires?|requiring|needs?|needing|pending|awaits?|awaiting|lacks?|lacking)|^\s*obtain)"
    rf"\s+{_ARTICLE}$")
_REPLACES_BEFORE = re.compile(rf"(?i)\b(?:substitutes?\s+for|replaces?|replacement\s+for)\s+{_ARTICLE}$")
_UNTIL_BEFORE = re.compile(rf"(?i)\buntil\s+{_ARTICLE}$")
_NO_BEFORE = re.compile(r"(?i)(?:\b(?:no|not|never)\b|n't\b)\s+(?:(?:been|by|an?|any|yet|human\s+or)\s+)*$")
_NEEDED_AFTER = re.compile(
    r"(?i)^(?:\s+and\s+(?:an?\s+)?[\w-]+\s+(?:audit|review)s?)?\s+(?:is|are|remains?)"
    r"\s+(?:still\s+)?(?:required|needed|pending|mandatory|missing|outstanding)\b")
# "No independent audit found a flaw" says there was one.
_ABSENT_AFTER = re.compile(
    r"(?i)^\s*(?:$|[,;.)]|(?:yet|exists?)\b|(?:has|have|is|are|was|were)\s+(?:yet\s+)?(?:been\s+)?"
    r"(?:done|performed|carried\s+out|completed|run|taken\s+place|happened|made)\b)")
_ACCEPTS_AFTER = re.compile(r"(?i)^\s+(?:accepts|approves|agrees)\b")
_NEGATIONS = re.compile(r"(?i)\b(?:not|never|no|none|nothing|nobody|cannot|without|neither)\b|n't\b")


class Sentence:
    """A sentence with its clause breaks found once."""

    def __init__(self, text):
        self.text = text
        self._ends = [m.end() for m in CLAUSE_BREAK.finditer(text)]

    def before(self, at):
        """At most NEAR characters before `at`, and the part of them in the same clause."""
        near = self.text[max(0, at - NEAR):at]
        i = bisect.bisect_right(self._ends, at)
        clause = self.text[max(self._ends[i - 1] if i else 0, at - NEAR):at]
        return near, clause

    def after(self, at):
        return self.text[at:at + NEAR]


def _negated(clause, pattern):
    """Bound negation, and no second one that would cancel it."""
    return bool(pattern.search(clause)) and len(_NEGATIONS.findall(clause)) == 1


def _pass_verb(near):
    """The last 'passed' of the context, and whether it is negated."""
    verb = None
    for verb in _PASS_BEFORE.finditer(near):
        pass
    return verb, bool(verb) and _negated(near[:verb.start()], _NOT_BEFORE)


def _qualified(rule, s, start, end):
    near, clause = s.before(start)
    after = s.after(end)
    if rule in ("audited", "certified"):
        negated = _negated(clause, _NOT_BEFORE) or _negated(clause, _NONE_BEFORE)
        return (negated and not _CANCELLED_AFTER.search(after)
                or bool(_CALLED_BEFORE.search(clause)) or bool(_INTERNAL_AUDITED.search(near)))
    if rule == "audit passed":
        return bool(_INTERNAL_AUDIT.search(near))
    verb, negated = _pass_verb(near)
    if negated and _ONLY_ARTICLES.fullmatch(near, verb.end()):
        return True  # "has not passed an external audit"
    negations = len(_NEGATIONS.findall(clause))
    if _NO_BEFORE.search(clause):
        return negations == 1 and bool(_ABSENT_AFTER.search(after))
    if _REPLACES_BEFORE.search(clause):
        return negations == 1  # "does not replace independent review"
    if _UNTIL_BEFORE.search(clause):
        return bool(_ABSENT_AFTER.search(after) or _ACCEPTS_AFTER.search(after))
    if _NEEDS_BEFORE.search(clause) and not negations:
        return True
    return bool(_NEEDED_AFTER.search(after))


def _passed(s, start, end):
    """Is the audit named at [start, end) said to be passed?"""
    verb, negated = _pass_verb(s.before(start)[0])
    if verb:
        return not negated
    return bool(_PASS_AFTER.search(s.after(end)))


def find(text):
    """Return [(offset, rule)] for every unqualified claim in one sentence."""
    out, s, seen = [], None, 0
    for rule, pat in (*ABSOLUTE.items(), *ASSURANCE.items()):
        for m in pat.finditer(text):
            seen += 1
            if seen > MAX_PER_SENTENCE:
                raise CannotCheck(f"more than {MAX_PER_SENTENCE} claim words in one sentence")
            if rule in ABSOLUTE:
                out.append((m.start(), rule))
                continue
            s = s or Sentence(text)
            if rule == "audit passed" and not _passed(s, m.start(), m.end()):
                continue
            if not _qualified(rule, s, m.start(), m.end()):
                out.append((m.start(), rule))
    return sorted(out)
