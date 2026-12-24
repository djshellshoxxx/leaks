#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""QA test plan and matrix (IMPL-RM6 S6; research/R8 "SG-QA").

generate  writes qa/<ver>/test-plan.md from a list of merged pull requests (feature/*
          labels) and the matrix profiles x Desk OS x source-UI locales.
check     completeness check before release: every row filled, not-applicable cells match
          what qa/components.toml says is unbuilt, sign-off fields filled.

Exit codes: 0 pass, 1 incomplete or failing, 2 could not check.

Not checked: who filled a row, any signature, that the evidence is true, that the pull
request list covers the whole release, or that the RC commit is the one tested.
"""
import argparse
import datetime
import json
import pathlib
import re
import sys
import tomllib

sys.path.append(str(pathlib.Path(__file__).resolve().parent.parent / "tools"))
from lint_io import CannotCheck, read  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parent.parent
PROFILES = ("CE-SINGLE", "CE-HARDENED")
DESK_OS = ("Linux", "macOS", "Windows")
LOCALE_DIR = "crates/candor-source-ui/locales"
REQUIRED = ("desk-app", "intake-daemons", "core-services")
MIN_LOCALES = 10  # 26 §12.1; reported in the plan, not enforced here
NA = "not-applicable"
TODO = "TODO"
MATRIX_HEAD = ["Profile", "Desk OS", "Locale", "Status", "Tester", "Date", "Evidence", "Reason"]
FEATURE_HEAD = ["Feature", "PRs", "Status", "Tester", "Date", "Evidence"]
SIGNOFF = ("Release manager", "Date", "RC commit")
VERSION = re.compile(r"\d+\.\d+\.\d+(-rc\.?\d+)?")
FEATURE = re.compile(r"feature/[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
LOCALE = re.compile(r"[A-Za-z]{2,3}(-[A-Za-z0-9]{2,8})*")


def has_binary(crate):
    """Any binary target cargo would build: [[bin]], src/main.rs or src/bin/."""
    manifest = tomllib.loads(read(crate / "Cargo.toml"))
    return "bin" in manifest or any((crate / "src" / n).exists() for n in ("main.rs", "bin"))


def components(root):
    """Reasons of the unbuilt components, after checking the claims against the tree."""
    data = tomllib.loads(read(root / "qa" / "components.toml"))
    rows = data.get("component")
    if set(data) != {"component"} or not isinstance(rows, list):
        raise CannotCheck("components.toml: only [[component]] tables are allowed")
    seen, reasons = [], []
    for row in rows:
        cid, built = row.get("id"), row.get("built")
        if not isinstance(cid, str) or cid in seen or not isinstance(built, bool):
            raise CannotCheck("components.toml: each component needs a unique id and built = true|false")
        seen.append(cid)
        key = "present" if built else "absent"
        keys = {"id", "built", key} | (set() if built else {"reason"})
        optional = set() if built else {"no_binary"}
        paths, crates = row.get(key), row.get("no_binary", [])
        if set(row) - optional != keys or not isinstance(paths, list) or not paths \
                or not isinstance(crates, list):
            raise CannotCheck(f"components.toml: {cid}: needs exactly {sorted(keys)}")
        for rel in paths + crates:
            if not isinstance(rel, str) or rel.startswith("/") or ".." in rel.split("/"):
                raise CannotCheck(f"components.toml: {cid}: bad path")
        for rel in crates:
            if has_binary(root / rel):
                raise CannotCheck(f"components.toml is stale: {cid}: {rel} has a binary target")
        for rel in paths:
            if (root / rel).exists() != built:
                state = "is missing" if built else "now exists"
                raise CannotCheck(f"components.toml is stale: {cid}: {rel} {state}")
        if not built:
            reason = row["reason"]
            if not isinstance(reason, str) or not reason.strip() or set(reason) & set("|<>\n\r"):
                raise CannotCheck(f"components.toml: {cid}: bad reason")
            reasons.append(reason.strip())
    missing = sorted(set(REQUIRED) - set(seen))
    if missing:
        raise CannotCheck(f"components.toml: missing {', '.join(missing)}")
    return reasons


def locales(root):
    base = root / LOCALE_DIR
    if not base.is_dir():
        raise CannotCheck(f"{LOCALE_DIR} not found")
    found = sorted(p.name for p in base.iterdir() if p.is_dir())
    if not found or not all(LOCALE.fullmatch(n) for n in found):
        raise CannotCheck(f"{LOCALE_DIR}: no locale directories, or an unexpected name")
    return found


def cells(root):
    """{(profile, desk os, locale): not-applicable reason or ""}."""
    why = "; ".join(components(root))
    return {(p, o, loc): why for p in PROFILES for o in DESK_OS for loc in locales(root)}


def clean(title):
    """A pull request title is untrusted text: printable, no markdown structure, bounded."""
    text = "".join(c if c.isprintable() else " " for c in title)
    text = re.sub(r"[\\`*_\[\]<>|#!&]", " ", text).replace("://", " ")
    return " ".join(text.split())[:120]


def features(path):
    """{feature label: [(pr number, title)]} from `gh pr list --json number,title,labels`."""
    data = json.loads(read(path))
    if not isinstance(data, list):
        raise CannotCheck("pull request list: not a JSON array")
    out, seen = {}, set()
    for pr in data:
        try:
            number, title, names = pr["number"], pr["title"], [x["name"] for x in pr["labels"]]
        except (TypeError, KeyError) as e:
            raise CannotCheck("pull request list: each entry needs number, title, labels[].name") from e
        if type(number) is not int or number in seen or not isinstance(title, str):
            raise CannotCheck("pull request list: bad or repeated number, or bad title")
        if pr.get("state", "MERGED") != "MERGED":
            raise CannotCheck(f"pull request #{number} is not merged")
        seen.add(number)
        for name in names:
            if not isinstance(name, str):
                raise CannotCheck(f"pull request #{number}: bad label")
            if name.lower().startswith("feature/"):
                if not FEATURE.fullmatch(name):
                    raise CannotCheck(f"pull request #{number}: unusable feature label")
                out.setdefault(name, []).append((number, clean(title)))
    if not out:
        raise CannotCheck("pull request list has no feature/* label")
    return {k: sorted(out[k]) for k in sorted(out)}


def pr_list(prs):
    return ", ".join(f"#{n}" for n, _ in prs)


def table(head, rows):
    lines = [head, ["---"] * len(head), *rows]
    return "\n".join("| " + " | ".join(r) + " |" for r in lines)


def render(version, feats, matrix, locs):
    rows = [[*key, NA if why else TODO, "-", "-", "-", why or "-"] for key, why in matrix.items()]
    frows = [[name, pr_list(prs), TODO, "-", "-", "-"] for name, prs in feats.items()]
    listed = "\n".join(f"### {name}\n\n" + "\n".join(f"- #{n} {t}" for n, t in prs) + "\n"
                       for name, prs in feats.items())
    applicable = sum(not why for why in matrix.values())
    signoff = "\n".join(f"- {k}: {TODO}" for k in SIGNOFF)
    return f"""<!-- SPDX-License-Identifier: CC-BY-SA-4.0 -->
# QA test plan: Candor {version}

Generated by `qa/testplan.py`. Fill Status (`pass` or `fail`), Tester, Date (YYYY-MM-DD) and
Evidence. Do not edit not-applicable rows. Do not put source data or real report content here.

Applicable matrix cells: {applicable} of {len(matrix)}. Source UI locales in the tree: {len(locs)}
(26 §12.1 requires at least {MIN_LOCALES} including a right-to-left one; not checked here).

## Sign-off

The check only requires these fields to be filled. It is not a signature.

<!-- qa:signoff -->
{signoff}
<!-- qa:end -->

## Features

<!-- qa:features -->
{table(FEATURE_HEAD, frows)}
<!-- qa:end -->

## Matrix

<!-- qa:matrix -->
{table(MATRIX_HEAD, rows)}
<!-- qa:end -->

## Changes by feature label

{listed}"""


def block(text, name):
    mark = f"<!-- qa:{name} -->"
    if text.count(mark) != 1:
        raise CannotCheck(f"test plan: need exactly one {mark}")
    body, end, _ = text.split(mark)[1].partition("<!-- qa:end -->")
    if not end or "<!--" in body:
        raise CannotCheck(f"test plan: {name} block is not closed, or holds a comment")
    return [line.strip() for line in body.splitlines() if line.strip()]


def rows_of(text, name, head):
    out = []
    for line in block(text, name):
        if not (line.startswith("|") and line.endswith("|")):
            raise CannotCheck(f"test plan: {name}: not a table row")
        cols = [c.strip() for c in line[1:-1].split("|")]
        if len(cols) != len(head):
            raise CannotCheck(f"test plan: {name}: row has {len(cols)} columns, not {len(head)}")
        out.append(cols)
    if len(out) < 2 or out[0] != head or set("".join(out[1])) - set("-:"):
        raise CannotCheck(f"test plan: {name}: unexpected table header")
    return out[2:]


def empty(value):
    return value in ("", "-", TODO)


def is_date(value):
    try:
        return bool(re.fullmatch(r"\d{4}-\d\d-\d\d", value)) and bool(datetime.date.fromisoformat(value))
    except ValueError:
        return False


def filled(where, status, tester, date, evidence, errors):
    if status != "pass":
        errors.append(f"{where}: status is '{status}', not 'pass'")
        return
    if empty(tester):
        errors.append(f"{where}: no tester")
    if not is_date(date):
        errors.append(f"{where}: no valid date")
    if empty(evidence):
        errors.append(f"{where}: no evidence")


def check(text, version, feats, matrix):
    """List of violations."""
    errors = []
    if f"# QA test plan: Candor {version}" not in text.splitlines():
        errors.append(f"title does not name version {version}")

    fields = {}
    for line in block(text, "signoff"):
        key, sep, value = line.removeprefix("- ").partition(":")
        if not sep or key not in SIGNOFF or key in fields:
            raise CannotCheck("test plan: unexpected or repeated sign-off line")
        fields[key] = value.strip()
    if empty(fields.get("Release manager", "")):
        errors.append("sign-off: no release manager")
    if not is_date(fields.get("Date", "")):
        errors.append("sign-off: no valid date")
    if not re.fullmatch(r"[0-9a-f]{40}", fields.get("RC commit", "")):
        errors.append("sign-off: RC commit is not a full commit id")

    seen = set()
    for name, prs, status, tester, date, evidence in rows_of(text, "features", FEATURE_HEAD):
        if name in seen or name not in feats:
            errors.append(f"feature {name}: repeated, or not in the pull request list")
            continue
        seen.add(name)
        if prs != pr_list(feats[name]):
            errors.append(f"feature {name}: PRs differ from the pull request list")
        filled(f"feature {name}", status, tester, date, evidence, errors)
    errors += [f"feature {name}: row missing" for name in feats if name not in seen]

    seen = set()
    for *key, status, tester, date, evidence, reason in rows_of(text, "matrix", MATRIX_HEAD):
        key = tuple(key)
        where = "cell " + " / ".join(key)
        if key in seen or key not in matrix:
            errors.append(f"{where}: repeated or unexpected")
            continue
        seen.add(key)
        why = matrix[key]
        if why:
            if status != NA or reason != why:
                errors.append(f"{where}: must be {NA} with the reason '{why}'")
        else:
            filled(where, status, tester, date, evidence, errors)
    errors += [f"cell {' / '.join(key)}: row missing" for key in matrix if key not in seen]
    if all(matrix.values()):
        errors.append("no matrix cell is applicable, so nothing was tested; a release cannot pass")
    return errors


def run(args):
    root = pathlib.Path(args.root)
    if not VERSION.fullmatch(args.version):
        raise CannotCheck("version must look like 1.2.3 or 1.2.3-rc.1")
    plan = root / "qa" / args.version / "test-plan.md"
    feats = features(pathlib.Path(args.prs))
    matrix = cells(root)
    if args.command == "generate":
        plan.parent.mkdir(parents=True, exist_ok=True)
        with plan.open("x", encoding="utf-8") as out:  # never overwrites recorded results
            out.write(render(args.version, feats, matrix, locales(root)))
        print(f"wrote {plan}")
        return 0
    errors = check(read(plan), args.version, feats, matrix)
    for error in errors:
        print(f"ERROR {error}")
    print(f"{len(matrix)} cells, {sum(not w for w in matrix.values())} applicable, "
          f"{len(feats)} features; {len(errors)} errors")
    return 1 if errors else 0


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("command", choices=("generate", "check"))
    ap.add_argument("--version", required=True)
    ap.add_argument("--prs", required=True, help="JSON list of the merged pull requests")
    ap.add_argument("--root", default=ROOT)
    args = ap.parse_args(argv)
    try:
        return run(args)
    except (CannotCheck, OSError, ValueError, AttributeError, TypeError, RecursionError) as e:
        print(f"CANNOT CHECK {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
