#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Per-locale passphrase wordlist admission checker (ADR-047(6); 26 §12.7; I18N-017).

List format: UTF-8, LF, one word per line, or `digits<TAB>word` (dice format). Lines that
start with `#` are comments. The list hash is SHA-256 of the file bytes.

A list is admitted only when the mechanical rules pass AND a review record matches it.
Homophones, offensive words and vocabulary level cannot be checked by a program: the record
is the native speakers' statement, and this tool does not verify who signed it.

Usage: python3 tools/release/wordlist_admission.py LIST --locale LL --record REVIEW.json
       python3 tools/release/wordlist_admission.py LIST --mechanical-only
Exit codes: 0 pass, 1 rejected, 2 could not check.
"""
import argparse
import datetime
import hashlib
import json
import pathlib
import sys

from toolpath import CannotCheck, guarded, read
import wordlist_rules as rules

ATTESTATIONS = ("no_homophones", "no_offensive_words", "common_vocabulary")
MIN_REVIEWERS = 2


def parse_list(text):
    """[(line number, word)]."""
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    out = []
    for n, line in enumerate(lines, 1):
        if line.startswith("#"):
            continue
        head, tab, rest = line.partition("\t")
        out.append((n, rest if tab and head.isascii() and head.isdigit() else line))
    return out


def record_problems(record, list_hash, words, locale, today):
    """Why this review record does not admit the list."""
    if not isinstance(record, dict):
        return ["review record is not a JSON object"]
    out = []
    if record.get("locale") != locale:
        out.append(f"record locale is {record.get('locale')!r}, expected {locale!r}")
    if record.get("list_sha256") != list_hash:
        out.append("record list_sha256 does not match the list file")
    if type(record.get("word_count")) is not int or record.get("word_count") != words:
        out.append(f"record word_count must be {words}")
    try:
        if datetime.date.fromisoformat(record.get("date")) > today:
            out.append("record date is in the future")
    except (TypeError, ValueError):
        out.append("record date is not YYYY-MM-DD")
    reviewers = record.get("reviewers")
    native = {r["name"].strip().casefold() for r in reviewers if isinstance(r, dict)
              and isinstance(r.get("name"), str) and r.get("native_speaker") is True
              and r["name"].strip() and "TODO" not in r["name"].upper()
              } if isinstance(reviewers, list) else set()
    if len(native) < MIN_REVIEWERS:
        out.append(f"record needs {MIN_REVIEWERS} different native-speaker reviewers, has {len(native)}")
    attested = record.get("attestations")
    out += [f"record does not attest {a}" for a in ATTESTATIONS
            if not isinstance(attested, dict) or attested.get(a) is not True]
    return out


def evaluate(list_path, locale=None, record_path=None, today=None):
    text = read(pathlib.Path(list_path))
    entries = parse_list(text)
    errors, warnings = rules.check(entries)
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
    words = rules.words_for_128_bits(len(entries)) if len(entries) >= 2 else None
    if record_path is not None:
        if not locale:
            raise CannotCheck("--record needs --locale")
        record = json.loads(read(pathlib.Path(record_path)))
        errors += record_problems(record, digest, words, locale, today or datetime.date.today())
    return {"size": len(entries), "words_per_passphrase": words, "sha256": digest,
            "errors": errors, "warnings": warnings}


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("list")
    ap.add_argument("--locale")
    ap.add_argument("--record")
    ap.add_argument("--mechanical-only", action="store_true", help="check the words only; admits nothing")
    args = ap.parse_args(argv)

    def run():
        r = evaluate(args.list, args.locale, args.record)
        print(f"entries {r['size']}  words per passphrase {r['words_per_passphrase']}  sha256 {r['sha256']}")
        for w in r["warnings"]:
            print(f"WARN {w}")
        errors = list(r["errors"])
        if args.record is None and not args.mechanical_only:
            errors.append("no review record: an unreviewed list cannot be enabled (26 §12.7)")
        for e in errors:
            print(f"ERROR {e}")
        if errors:
            print("NOT ADMITTED")
            return 1
        print("mechanical rules pass; NOT ADMITTED without a review record" if args.record is None
              else "ADMITTED (mechanical rules pass and the review record matches)")
        return 0

    return guarded(run)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
