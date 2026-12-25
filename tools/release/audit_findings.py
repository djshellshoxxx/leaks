#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Parses audit reports (process/audits/AUDIT-*.md) into findings with their latest status.

Also read: inline `XXX-01: **Fixed` / `**Status: XXX-01 Fixed` statements.
A finding is defined by a `### AUD-...` heading, a `**AUD-...**` paragraph, or a row of a
table that has Title and Status columns. The status that comes last in the report wins:
`- Status:` lines, rows of any table with a status column, and lead-disposition bullets.
A finding with no status is reported as such, never guessed. A clause that denies a test
("Regression test: none", "`x` does not cover this") cites nothing.
"""
import dataclasses
import re

from evidence import affirmed

ID = r"AUD-(?:[A-Z0-9]+-)+\d{2}"
_HEADING = re.compile(rf"^(#{{1,6}})\s+(?:({ID})\b)?")
_BOLD = re.compile(rf"^\*\*({ID})\b")
_LEAD = re.compile(r"^- \*\*(?:AUD-(?:[A-Z0-9]+-)*?)??([A-Z]+-\d{2})\s*(?:—|-)\s*([A-Z]{4,})\b")
_INLINE = re.compile(r"(?:\b([A-Z]{3,4}-\d{2}):\s*\*\*|\*\*Status:\s*([A-Z]{3,4}-\d{2})\s+)(Fixed|Partially fixed|Open)\b")
_CELL_ID = re.compile(r"^(?:AUD-(?:[A-Z0-9]+-)*?)??([A-Z]+-\d{2})(?:\s*\([^)]*\))?$")
_FIELD = re.compile(r"^- (Severity|Status):\s*(.+)$")
_SPLIT = re.compile(r"(?<!\\)\|")
_TICK = re.compile(r"`([^`]+)`")
# "tests `a`, `b`" or "Test `c`": the report states that these tests exist.
_CLAIMED = re.compile(r"(?i)\btests?\b:?\s+((?:`[^`]+`(?:\s*(?:,|and|\+|/|&)\s*)?)+)")
_TEST_PATH = re.compile(r"(?:^|/)tests/[\w./-]+\.(?:rs|py|sh)$")
_BARE = re.compile(r"^`[^`]+`(?:\s*\([^)]*\))?$")
_NAME = re.compile(r"^[a-z][a-z0-9_]*(?:::[a-z][a-z0-9_]*)*(?:\(\))?$")


@dataclasses.dataclass
class Finding:
    report: str
    ident: str
    severity: str = ""
    status: str = ""
    cited: set = dataclasses.field(default_factory=set)  # names that count if they are tests
    claimed: set = dataclasses.field(default_factory=set)  # names the report calls tests

    @property
    def short(self):
        return "-".join(self.ident.split("-")[-2:])

    @property
    def state(self):
        return classify(self.status)


def classify(status):
    """closed / open / accepted / superseded / none / unclear."""
    s = " ".join(status.replace("*", "").split()).lower().removeprefix("ruling: ")
    if not s:
        return "none"
    if s.startswith(("open", "partially", "not fixed", "not ")) or "variant open" in s or "remains open" in s:
        return "open"
    if re.match(r"(?:\([a-z]\) )?(?:fixed|resolved|closed)\b", s):
        return "closed"
    if s.startswith(("accepted", "deferred", "residual", "acceptable")):
        return "accepted"
    if s.startswith("superseded"):
        return "superseded"
    return "unclear"


def test_names(text):
    """Test names and test files among the backticked words of `text`."""
    out = set()
    for token in _TICK.findall(text):
        token = token.strip()
        if _TEST_PATH.search(token):
            out.add(token)
        elif _NAME.match(token):
            name = token.removesuffix("()").split("::")[-1]
            if "_" in name and len(name) >= 8:
                out.add(name)
    return out


def _cite(finding, line):
    """Record the test names that `line` cites or claims for `finding`."""
    line = affirmed(line)
    finding.cited |= test_names(line)
    for m in _CLAIMED.finditer(line):
        finding.claimed |= test_names(m.group(1))


def _cells(line):
    return [c.strip() for c in _SPLIT.split(line.strip().strip("|"))]


def _tables(lines):
    """Yield (line index, {column name: cell}) for each body row of each markdown table."""
    header = None
    for i, line in enumerate(lines):
        if not line.startswith("|"):
            header = None
        elif header is None:
            if i + 1 < len(lines) and re.match(r"^\|[\s:|-]+\|\s*$", lines[i + 1]):
                header = [c.lower() for c in _cells(line)]
        elif not re.match(r"^\|[\s:|-]+\|\s*$", line):
            yield i, header, dict(zip(header, _cells(line)))


def _column(header, predicate):
    return next((h for h in header if predicate(h)), None)


def parse_report(report, text):
    """{ident: Finding} of one report, plus the short ids of rows that name no finding here."""
    lines = text.split("\n")
    findings, events = {}, []

    def define(ident):
        return findings.setdefault(ident, Finding(report, ident))

    current = None
    for i, line in enumerate(lines):
        heading, bold = _HEADING.match(line), _BOLD.match(line)
        if heading:
            current = define(heading.group(2)) if heading.group(2) else None
            continue
        if bold:
            current = define(bold.group(1))
            severity = re.search(r"\((Critical|High|Medium|Low|Info)\b", line)
            current.severity = severity.group(1) if severity else current.severity
            continue
        lead = _LEAD.match(line)
        if lead:
            events.append((i, lead.group(1).split("-"), lead.group(2).title(), line, False))
            continue
        for m in _INLINE.finditer(line):
            events.append((i, (m.group(1) or m.group(2)).split("-"), m.group(3), line, False))
        if current is None:
            continue
        field = _FIELD.match(line)
        if field and field.group(1) == "Severity":
            current.severity = current.severity or field.group(2).strip("* ")
        elif field:
            events.append((i, current.ident.split("-")[-2:], field.group(2), line, False))
        if "regression" in line.lower():
            _cite(current, line)

    prefixes = {ident.split("-")[-2]: ident.rsplit("-", 2)[0] for ident in findings}
    for i, header, row in _tables(lines):
        first = row.get(header[0], "").replace("*", "").strip()
        match = _CELL_ID.match(first)
        if not match or header[0] not in ("id", "finding"):
            continue
        short = match.group(1)
        status = _column(header, lambda h: "status" in h)
        if status and "title" in header and not any(f.short == short for f in findings.values()):
            area = short.split("-")[0]
            found = define(f"{prefixes.get(area, 'AUD-UNKNOWN')}-{short}")
            found.severity = row.get(_column(header, lambda h: h.startswith("sev")) or "", "")
        planned = _column(header, lambda h: h.startswith("test"))
        events.append((i, short.split("-"), row.get(status) if status else None,
                       lines[i], planned and row.get(planned)))

    by_short = {f.short: f for f in findings.values()}
    foreign = set()
    for _, parts, status, line, planned in sorted(events, key=lambda e: e[0]):
        finding = by_short.get("-".join(parts))
        if finding is None:
            foreign.add("-".join(parts))
            continue
        if status is not None:
            finding.status = status
        _cite(finding, line)
        if planned:  # "Test to add" columns: claimed only when the cell is just the name
            planned = affirmed(planned)
            finding.cited |= test_names(planned)
            if _BARE.match(planned):
                finding.claimed |= test_names(planned)
    return findings, sorted(foreign)
