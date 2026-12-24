#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""security.txt lint (RFC 9116; 37 §6.1; SAP-019).

Template mode: every address-bearing value must be a TODO placeholder, so that no invented
address can enter a template. Publish mode (default): no TODO may remain.

Usage: python3 tools/release/securitytxt_lint.py security.txt [--operator]
       python3 tools/release/securitytxt_lint.py --templates
Exit codes: 0 pass, 1 violations, 2 could not check.

It does not check that an address works or belongs to the project, and it does not read an
OpenPGP-signed file: lint the text before signing it.
"""
import argparse
import datetime
import pathlib
import re
import sys
from urllib.parse import urlsplit

from toolpath import guarded, read

TEMPLATES = pathlib.Path(__file__).resolve().parent / "templates"
NAMES = ("security.txt.template", "security.txt.operator.template")
ADDRESS_FIELDS = ("Contact", "Encryption", "Policy", "Canonical", "Acknowledgments", "Hiring")
ONCE = ("Expires", "Preferred-Languages")
MAX_DAYS = 398  # RFC 9116 recommends less than a year
_DATE = re.compile(r"\d{4}-\d\d-\d\d[Tt]\d\d:\d\d:\d\d(?:\.\d+)?(?:[Zz]|[+-]\d\d:\d\d)")
_ONION = re.compile(r"[a-z2-7]{56}\.onion")


def parse(text):
    """([(field name, value)], errors)."""
    fields, errors = [], []
    for n, line in enumerate(text.replace("\r\n", "\n").split("\n"), 1):
        if not line.strip() or line.startswith("#"):
            continue
        match = re.fullmatch(r"([A-Za-z][A-Za-z-]*):[ \t]+(\S.*?)[ \t]*", line)
        if not match:
            errors.append(f"line {n}: not a comment or 'Name: value'")
            continue
        fields.append((match.group(1).title(), match.group(2)))
    return fields, errors


def uri_problems(name, value):
    """(error or None, warning or None)."""
    try:
        parts = urlsplit(value)
        host = parts.hostname or ""
    except ValueError:
        return f"{name}: cannot parse {value!r}", None
    if any(c.isspace() for c in value):
        return f"{name}: white space in URI", None
    if parts.scheme == "https" and host:
        return None, None
    if parts.scheme == "http" and _ONION.fullmatch(host):
        return None, f"{name}: http onion URI; RFC 9116 asks for https on web URIs"
    if name == "Contact" and parts.scheme == "mailto" and re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", parts.path):
        return None, None
    if name == "Contact" and parts.scheme == "tel" and parts.path:
        return None, None
    if name == "Encryption" and parts.scheme in ("dns", "openpgp4fpr") and parts.path:
        return None, None
    return f"{name}: {value!r} is not an accepted URI", None


def check(text, template=False, operator=False, now=None):
    """(errors, warnings)."""
    fields, errors = parse(text)
    warnings = []
    names = [n for n, _ in fields]
    errors += [f"missing field: {n}" for n in ("Contact", "Expires") if n not in names]
    errors += [f"{n} appears more than once" for n in ONCE if names.count(n) > 1]
    if operator and names.count("Contact") < 2:
        errors.append("an operator file needs the operator contact and the project VDP contact (37 §6.1)")
    if template:
        if "://" in text or "@" in text:
            errors.append("a template must not contain a URL or an e-mail address")
        errors += [f"{n}: template value must start with TODO" for n, v in fields
                   if n in ADDRESS_FIELDS + ("Expires",) and not v.startswith("TODO")]
        return errors, warnings
    if "TODO" in text.upper():
        errors.append("TODO left in the file")
    now = now or datetime.datetime.now(datetime.timezone.utc)
    for name, value in fields:
        if name in ADDRESS_FIELDS:
            error, warning = uri_problems(name, value)
            errors += [error] if error else []
            warnings += [warning] if warning else []
        elif name == "Expires":
            if not _DATE.fullmatch(value):
                errors.append("Expires: not an RFC 3339 date-time")
                continue
            left = datetime.datetime.fromisoformat(value.upper().replace("Z", "+00:00")) - now
            if left.total_seconds() <= 0:
                errors.append("Expires: in the past")
            elif left.days > MAX_DAYS:
                warnings.append("Expires: more than a year ahead")
    return errors, warnings


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("files", nargs="*", type=pathlib.Path)
    ap.add_argument("--templates", action="store_true")
    ap.add_argument("--operator", action="store_true", help="an operator's file (two contacts)")
    args = ap.parse_args(argv)
    if bool(args.files) == args.templates:
        ap.error("give security.txt files, or --templates alone")

    def run():
        files = [TEMPLATES / n for n in NAMES] if args.templates else args.files
        total = 0
        for path in files:
            operator = args.operator or (args.templates and "operator" in path.name)
            errors, warnings = check(read(path), template=args.templates, operator=operator)
            total += len(errors)
            for w in warnings:
                print(f"WARN {path}: {w}")
            for e in errors:
                print(f"ERROR {path}: {e}")
        print(f"{len(files)} file(s), {total} errors")
        return 1 if total else 0

    return guarded(run)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
