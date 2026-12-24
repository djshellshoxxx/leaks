#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Mandatory-section lint for security advisories (37 §7; SAP-023, SAP-024; SECURITY.md).

Usage: python3 tools/release/advisory_lint.py ADVISORY.md ...   an advisory about to publish
       python3 tools/release/advisory_lint.py --template        the template in this directory
Exit codes: 0 pass, 1 violations, 2 could not check.

It checks presence and form. It does not check that the text is true, that the CVSS vector
matches the flaw, or compute a CVSS score: severity is only checked against the AIR floor.
"""
import argparse
import pathlib
import re
import sys

from toolpath import guarded, read
from claims_rules import find as find_claims

TEMPLATE = pathlib.Path(__file__).resolve().parent / "templates" / "advisory.md"
SECTIONS = (
    "Summary", "Affected versions, editions and profiles", "Fixed versions", "CVSS 4.0 vector",
    "Anonymity impact statement", "Root cause", "Detection and operator checks",
    "Mitigations and workarounds", "Credit", "Timeline",
)
NOTICE = "Source-facing notice"  # mandatory for AIR A2 and A3 (37 §7; SAP-024)
SEVERITY = ("Low", "Medium", "High", "Critical")
AIR_FLOOR = {"A0": "Low", "A1": "Medium", "A2": "High", "A3": "Critical"}  # 37 §8.2
# field -> (section it belongs to, or None for the header; accepted value)
FIELDS = {
    "Advisory ID": (None, r"CANDOR-\d{4}-\d{3,}"),
    "CVE": (None, r"CVE-\d{4}-\d{4,}"),
    "CWE": (None, r"CWE-\d{1,5}(?:, CWE-\d{1,5})*"),
    "Severity": (None, r"Critical|High|Medium|Low"),
    "CVSS": ("CVSS 4.0 vector", r"CVSS:4\.0/\S+"),
    "AIR": ("Anonymity impact statement", r"A[0-3]"),
    "Could identify sources or expose content": ("Anonymity impact statement", r"(?:yes|no|unknown)\b.*"),
    "What could have been learned": ("Anonymity impact statement", r".{4,}"),
    "Components": ("Anonymity impact statement", r".{2,}"),
    "Time window": ("Anonymity impact statement", r".{4,}"),
}
CVSS_BASE = {"AV": "NALP", "AC": "LH", "AT": "NP", "PR": "NLH", "UI": "NPA",
             "VC": "HLN", "VI": "HLN", "VA": "HLN", "SC": "HLN", "SI": "HLN", "SA": "HLN"}
NOTICE_MIN_CHARS = 30  # letters and digits; shorter cannot say what a source needs to know
# "None of your messages ..." is a notice; "None." and "N/A, ..." are not
_NO_NOTICE = re.compile(r"(?i)\W*(?:(?:none|nothing)\s*(?:$|[.,;:(\u2014])|n\s*/\s*a\b|n\.a\.|not applicable\b|"
                        r"no notice(?: is)?(?: needed| required)\b)")
_COMMENT = re.compile(r"<!--.*?-->", re.S)
_PLACEHOLDER = re.compile(r"\b(?:TODO|TBD|FIXME|XXX)\b|<(?!https?:|mailto:)[^>\n]*>")


def split(text):
    """(header text, [(section title, body)]). Headings inside code fences do not count."""
    header, sections, fence, current = [], [], None, None
    for line in text.split("\n"):
        mark = re.match(r"^\s*(```|~~~)", line)
        if mark:
            fence = None if fence == mark.group(1) else fence or mark.group(1)
        heading = None if fence else re.match(r"^## +(.+?) *#*$", line)
        if heading:
            current = []
            sections.append((heading.group(1), current))
        else:
            (header if current is None else current).append(line)
    return "\n".join(header), [(t, "\n".join(b).strip()) for t, b in sections]


def cvss_problems(vector):
    metrics = [m.partition(":") for m in vector.split("/")[1:]]
    seen = {k: v for k, _, v in metrics}
    if len(seen) != len(metrics):
        return ["CVSS vector repeats a metric"]
    bad = [k for k, allowed in CVSS_BASE.items() if seen.get(k, "") not in tuple(allowed)]
    return [f"CVSS vector: base metric missing or invalid: {', '.join(bad)}"] if bad else []


def check_structure(text):
    """Rules shared by the template and an advisory."""
    _, sections = split(_COMMENT.sub("", text))
    titles = [t for t, _ in sections]
    errors = [f"missing section: {t}" for t in SECTIONS + (NOTICE,) if t not in titles]
    errors += [f"section appears twice: {t}" for t in sorted({t for t in titles if titles.count(t) > 1})]
    order = [t for t in titles if t in SECTIONS]
    if not errors and order != list(SECTIONS):
        errors.append("sections are out of order")
    return errors


def check_template(text):
    errors = check_structure(text)
    errors += [f"template has no '{name}:' line" for name in FIELDS
               if not re.search(rf"^{re.escape(name)}:", text, re.M)]
    return errors


def check_advisory(text):
    clean = _COMMENT.sub("", text)
    if "<!--" in clean:
        return ["unterminated HTML comment"]
    header, sections = split(clean)
    titles = [t for t, _ in sections]
    bodies = dict(sections)
    values = {}
    errors = [f"missing section: {t}" for t in SECTIONS if t not in titles]
    errors += [f"section appears twice: {t}" for t in sorted({t for t in titles if titles.count(t) > 1})]
    errors += [f"empty section: {t}" for t in SECTIONS if t in bodies and not bodies[t]]
    errors += [f"placeholder left in the text: {m}" for m in sorted(set(_PLACEHOLDER.findall(clean)))]
    for name, (section, accepted) in FIELDS.items():
        where = header if section is None else bodies.get(section, "")
        found = re.findall(rf"^{re.escape(name)}:[ \t]*(.*?)[ \t]*$", where, re.M)
        if len(found) != 1 or not re.fullmatch(accepted, found[0]):
            errors.append(f"'{name}:' must appear once, with a valid value, in "
                          f"{'the header' if section is None else section}")
        else:
            values[name] = found[0]
    if "CVSS" in values:
        errors += cvss_problems(values["CVSS"])
    air, severity = values.get("AIR"), values.get("Severity")
    if air and severity and SEVERITY.index(severity) < SEVERITY.index(AIR_FLOOR[air]):
        errors.append(f"AIR {air} needs severity {AIR_FLOOR[air]} or higher, not {severity} (37 §8.2)")
    notice = bodies.get(NOTICE, "")
    if air in ("A2", "A3") and (_NO_NOTICE.match(notice) or sum(map(str.isalnum, notice)) < NOTICE_MIN_CHARS):
        errors.append(f"AIR {air} needs a non-empty '{NOTICE}' section in plain language, not "
                      f"'none' or 'n/a' (SAP-024)")
    for paragraph in re.split(r"\n\s*\n", clean):
        flat = " ".join(paragraph.split())
        errors += [f"claim not allowed ({rule}): {flat[max(0, at - 20):at + 40]!r}"
                   for at, rule in find_claims(flat)]
    return errors


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("files", nargs="*", type=pathlib.Path)
    ap.add_argument("--template", action="store_true")
    args = ap.parse_args(argv)
    if bool(args.files) == args.template:
        ap.error("give advisory files, or --template alone")

    def run():
        files, check = ([TEMPLATE], check_template) if args.template else (args.files, check_advisory)
        errors = [f"{p}: {e}" for p in files for e in check(read(p))]
        for e in errors:
            print(f"ERROR {e}")
        print(f"{len(files)} file(s), {len(errors)} errors")
        return 1 if errors else 0

    return guarded(run)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
