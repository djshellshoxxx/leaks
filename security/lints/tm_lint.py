#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Feature threat model checks and the PR `tm-link` rule (27 §10; IMP-STD-001).

Without --pr-body: every model under security/threat-model/features/ (and
threat-model/features/, the path 27 §10.2 names) is checked for its status
header, mandatory sections, table content, identifiers and file references.

With --pr-body FILE and --changed FILE (one path per line): a change that
touches a T0 or T1 path needs "Threat-Model: <model path>" or
"Threat-Model: N/A (<reason>)". The tier comes from classification.toml but
never drops below floor.py, so a change cannot retier itself out of the rule. A
linked model must be valid, cover the changed code and be approved
(--allow-draft relaxes only the approval).

  TM001 header or approval state   TM005 inferential analysis (5a)
  TM002 missing or misordered section  TM006 unknown THR, ST or AT identifier
  TM003 section content            TM007 reference to a missing file or text
  TM004 compromise-drill rows      TM008 changed code path not in model scope
  TL001 no Threat-Model line       TL003 linked model missing or invalid
  TL002 N/A without a reason       TL004 linked model not approved

Exit status: 0 clean, 1 findings, 2 the lint could not run. The lint checks
form and references only. It cannot tell whether an analysis is right, or
whether a reviewer acknowledged an N/A reason, and it approves nothing.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from classification_lint import Rules  # noqa: E402
from common import LintError, read_text, read_toml, run_fixtures  # noqa: E402
from floor import min_tier  # noqa: E402

MODEL_DIRS = ("security/threat-model/features", "threat-model/features")
SECTIONS = ("0.", "1.", "2.", "3.", "4.", "5.", "5a.", "6.", "7.", "8.", "9.")
DRAFT = "DRAFT - NOT APPROVED"
DRILLS = [f"AT-{n:03d}" for n in range(20, 33)]
ID_SOURCES = {"THR": "specs/02-*.md", "ST": "specs/29-*.md", "AT": "specs/30-*.md"}
ID_RE = re.compile(r"\b(THR|ST|AT)-(\d{3})\b")
REF_PREFIXES = (
    "crates/", "deploy/", "specs/", "security/", "tools/", "scripts/",
    "docs/", "supply-chain/", "process/", ".github/",
)
_NOBODY = r"(?!(?i:pending|tbd|none|unassigned|unstaffed)\b)"
_SIGNED = _NOBODY + r"\S+ \d{4}-\d{2}-\d{2}"
LEAD_RE = re.compile(r"Security Lead: " + _SIGNED)
# 27 §10.3: the Anonymity Reviewer also signs unless no §11.4 trigger applies.
ANON_RE = re.compile(r"Anonymity Reviewer: (" + _SIGNED + r"|not required \([^)]+\))")
ANON_SIGNED_RE = re.compile(r"Anonymity Reviewer: " + _SIGNED)
# An unclosed comment hides everything after it from a reader.
COMMENT_RE = re.compile(r"<!--.*?(-->|\Z)", re.S)
NOTHING_RE = re.compile(r"(?i)(nothing|none|no|n/a)\b")
EMPHASIS = "*_`~ "
CATCH_ALL_SCOPES = ("", ".", "crates")
# Changes under these need to be inside a linked model's Scope-Paths; other
# trust paths (lock file, root manifests, vet store) travel with them.
SCOPED_DIRS = ("crates/", "deploy/", ".github/", ".cargo/", "scripts/", "tools/", "security/")
LINK_RE = re.compile(r"^[ \t]*Threat-Model:[ \t]*(.*?)[ \t]*$", re.M)
NA_RE = re.compile(r"^N/A\s*\((.*)\)$")


def known_ids(root: Path) -> dict[str, set[str]]:
    known = {}
    for prefix, pattern in ID_SOURCES.items():
        matches = sorted(root.glob(pattern))
        if not matches:
            raise LintError(f"spec not found: {pattern}")
        text = "".join(read_text(p) for p in matches)
        known[prefix] = {f"{p}-{n}" for p, n in ID_RE.findall(text) if p == prefix}
    return known


def split_sections(text: str) -> tuple[list[str], dict[str, str]]:
    order: list[str] = []
    bodies: dict[str, list[str]] = {}
    current = None
    fenced = False
    for line in text.splitlines():
        if line.startswith("```"):
            fenced = not fenced
        m = None if fenced else re.match(r"## (\d+a?\.) ", line)
        if m:
            current = m.group(1)
            order.append(current)
            bodies[current] = []
        elif current:
            bodies[current].append(line)
    return order, {k: "\n".join(v).strip() for k, v in bodies.items()}


def table(body: str) -> tuple[list[str], list[list[str]]]:
    """First Markdown table in a section: header cells and data rows."""
    rows = []
    for line in body.splitlines():
        if line.startswith("|"):
            rows.append([c.strip() for c in line.strip().strip("|").split("|")])
        elif rows:
            break
    if len(rows) < 2:
        return [], []
    return rows[0], rows[2:]


def check_table(body: str, columns: list[str], code: str, label: str, out: list) -> list[list[str]]:
    header, rows = table(body)
    if header[1 : 1 + len(columns)] != columns:
        out.append((code, f"{label}: table columns must be {columns}"))
        return []
    if not rows or any(len(r) != len(header) or not all(r) for r in rows):
        out.append((code, f"{label}: table needs rows with every cell filled"))
    return rows


def check_references(root: Path, text: str, name: str, out: list) -> None:
    for token in re.findall(r"`([^`\n]+)`", text):
        path, _, needle = token.partition("#")
        if not path.startswith(REF_PREFIXES) or "<" in path or " " in path:
            continue
        target = root / path
        if ".." in Path(path).parts or not target.exists():
            out.append(("TM007", f"{name}: missing file {path}"))
        elif needle and (not target.is_file() or needle not in read_text(target)):
            out.append(("TM007", f"{name}: {path} does not contain {needle!r}"))


def header_value(text: str, key: str) -> str:
    m = re.search(rf"^{key}: (.*)$", text.split("\n## ", 1)[0], re.M)
    return m.group(1).strip() if m else ""


def check_model(root: Path, path: Path, known: dict[str, set[str]]) -> list[tuple[str, str]]:
    name = path.relative_to(root).as_posix()
    raw = read_text(path)
    template = path.name == "TEMPLATE.md"
    text = COMMENT_RE.sub("", raw)
    out: list[tuple[str, str]] = []
    order, body = split_sections(text)
    if tuple(order) != SECTIONS:
        out.append(("TM002", f"{name}: sections are {order}, need {list(SECTIONS)}"))
    if template:
        if header_value(text, "Status") != DRAFT:
            out.append(("TM001", f"{name}: template must start as {DRAFT!r}"))
        return out

    status = header_value(text, "Status")
    approvals = header_value(text, "Approvals")
    title = text.lstrip().split("\n", 1)[0]
    if header_value(text, "Feature-Id") != path.stem:
        out.append(("TM001", f"{name}: Feature-Id must equal the file name"))
    if status == DRAFT:
        if "(DRAFT, NOT APPROVED)" not in title:
            out.append(("TM001", f"{name}: a draft must say (DRAFT, NOT APPROVED) in its title"))
        if not approvals.startswith("none") or LEAD_RE.search(approvals) or ANON_SIGNED_RE.search(approvals):
            out.append(("TM001", f"{name}: a draft must list Approvals: none"))
    elif status == "APPROVED":
        if not LEAD_RE.search(approvals) or "DRAFT" in title:
            out.append(("TM001", f"{name}: APPROVED needs 'Security Lead: <handle> <date>' and no DRAFT title"))
        if not ANON_RE.search(approvals):
            out.append(("TM001", f"{name}: APPROVED needs 'Anonymity Reviewer: <handle> <date>' or 'not required (why)'"))
    else:
        out.append(("TM001", f"{name}: Status must be {DRAFT!r} or 'APPROVED'"))
    scope = header_value(text, "Scope-Paths").split()
    if not scope or any(".." in Path(s).parts or not (root / s).exists() for s in scope):
        out.append(("TM001", f"{name}: Scope-Paths must list existing paths"))
    if any(s.startswith(("/", "./")) or s.rstrip("/") in CATCH_ALL_SCOPES for s in scope):
        out.append(("TM001", f"{name}: Scope-Paths must not cover everything"))

    for section in ("0.", "6.", "9."):
        if not body.get(section):
            out.append(("TM003", f"{name}: section {section} is empty"))
    if "```mermaid" not in body.get("1.", "") or "subgraph" not in body.get("1.", ""):
        out.append(("TM003", f"{name}: section 1 needs a Mermaid diagram with zones"))
    check_table(body.get("2.", ""), list("STRIDE"), "TM003", f"{name} STRIDE", out)
    linddun = [
        "Linkability", "Identifiability", "Non-repudiation", "Detectability",
        "Disclosure", "Unawareness", "Non-compliance",
    ]
    check_table(body.get("3.", ""), linddun, "TM003", f"{name} LINDDUN", out)
    if "THR-" not in body.get("4.", ""):
        out.append(("TM003", f"{name}: section 4 maps no threat"))
    abuse = body.get("7.", "")
    if not re.search(r"THR-0(18|19|20)", abuse) or "ADR-027" not in abuse:
        out.append(("TM003", f"{name}: section 7 needs a malicious insider and a malicious server case"))
    if not re.search(r"\b(ST|AT)-\d{3}", body.get("8.", "")):
        out.append(("TM003", f"{name}: section 8 names no ST or AT test"))

    _, rows = table(body.get("5.", ""))
    drills = {r[0]: r[1] for r in rows if len(r) == 2}
    for drill in DRILLS:
        answer = drills.get(drill, "")
        if not answer:
            out.append(("TM004", f"{name}: no answer for {drill}"))
        elif NOTHING_RE.match(answer.lstrip(EMPHASIS)) and " because " not in answer:
            out.append(("TM004", f"{name}: {drill} answers 'nothing' without 'because'"))

    header, rows = table(body.get("5a.", ""))
    if [h.split()[0] for h in header[1:5] if h] != ["(i)", "(ii)", "(iii)", "(iv)"] or len(header) != 6:
        out.append(("TM005", f"{name}: 5a needs columns value, (i) to (iv), Test"))
    elif not rows or any(len(r) != 6 or not all(r) for r in rows):
        out.append(("TM005", f"{name}: 5a needs rows with every cell filled"))
    else:
        for row in rows:
            if any(c.lstrip(EMPHASIS).lower().startswith("yes") for c in row[1:5]) and not re.search(r"\b(ST|AT)-\d{3}", row[5]):
                out.append(("TM005", f"{name}: 5a {row[0]!r} has a 'yes' without a test"))

    for prefix, number in sorted(set(ID_RE.findall(text))):
        if f"{prefix}-{number}" not in known[prefix]:
            out.append(("TM006", f"{name}: unknown identifier {prefix}-{number}"))
    check_references(root, text, name, out)
    return out


def model_paths(root: Path) -> list[Path]:
    return [p for d in MODEL_DIRS for p in sorted((root / d).glob("*.md"))]


def check_models(root: Path) -> list[tuple[str, str]]:
    paths = model_paths(root)
    if not [p for p in paths if p.name != "TEMPLATE.md"]:
        raise LintError("no feature threat models found")
    known = known_ids(root)
    return [f for p in paths for f in check_model(root, p, known)]


def check_link(root: Path, pr_body: str, changed: list[str], allow_draft: bool) -> list[tuple[str, str]]:
    findings: list[tuple[str, str]] = []
    rules = Rules(read_toml(root / "security/classification.toml"), findings)
    changed = [c.strip() for c in changed if c.strip()]
    if not changed:
        raise LintError("the changed-path list is empty")
    # An unclassified path is treated as trust path (fail closed), and so is any
    # path with a floor tier, whatever this tree's classification says.
    trust = [
        c for c in changed
        if min_tier(c) in ("T0", "T1") or rules.rules.get(rules.match(c) or "", "T1") != "T2"
    ]
    if not trust:
        return findings
    links = LINK_RE.findall(COMMENT_RE.sub("", pr_body))
    if not links:
        return findings + [("TL001", f"T0/T1 change without a Threat-Model line, e.g. {trust[0]}")]
    scope: list[str] = []
    linked = waived = 0
    for value in links:
        value = value.strip("`")
        if value.startswith("N/A"):
            m = NA_RE.match(value)
            if not m or len(m.group(1).split()) < 3 or "<" in m.group(1):
                findings.append(("TL002", "Threat-Model: N/A needs a reason of at least three words"))
            waived += 1
            continue
        linked += 1
        path = root / value
        if path.name == "TEMPLATE.md" or path not in model_paths(root):
            findings.append(("TL003", f"not a feature threat model: {value!r}"))
            continue
        errors = check_model(root, path, known_ids(root))
        if errors:
            findings.append(("TL003", f"linked model fails its own checks: {value} ({errors[0][0]})"))
        text = read_text(path)
        if header_value(text, "Status") != "APPROVED" and not allow_draft:
            findings.append(("TL004", f"linked model is not approved: {value}"))
        scope += header_value(text, "Scope-Paths").split()
    if linked and waived:
        findings.append(("TL002", "do not combine a model link with N/A"))
    if scope and not waived:
        findings += check_scope(trust, scope)
    return findings


def check_scope(trust: list[str], scope: list[str]) -> list[tuple[str, str]]:
    """The linked models must cover the change. Model files need no coverage."""
    code = [c for c in trust if not c.startswith(MODEL_DIRS)]

    def covered(c: str) -> bool:
        return any(c == s or (s.endswith("/") and c.startswith(s)) for s in scope)

    outside = [c for c in code if c.startswith(SCOPED_DIRS) and not covered(c)]
    if code and not outside and not any(covered(c) for c in code):
        outside = code[:1]
    return [("TM008", f"{c} is outside the Scope-Paths of the linked model(s)") for c in outside]


def check_fixture(root: Path, fixture: dict) -> list[tuple[str, str]]:
    if "pr_body" in fixture:
        return check_link(root, fixture["pr_body"], fixture["changed"], fixture.get("allow_draft", False))
    return check_models(root)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="feature threat model and tm-link lint")
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2])
    parser.add_argument("--pr-body", type=Path, help="file holding the pull request description")
    parser.add_argument("--changed", type=Path, help="file listing changed paths, one per line")
    parser.add_argument("--allow-draft", action="store_true", help="accept links to unapproved drafts")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args(argv)
    if (args.pr_body is None) != (args.changed is None):
        parser.error("--pr-body and --changed go together")
    try:
        if args.self_test:
            here = Path(__file__).resolve().parent / "fixtures" / "tm"
            return run_fixtures(here, check_fixture)
        root = args.root.resolve()
        if args.pr_body:
            findings = check_link(
                root, read_text(args.pr_body), read_text(args.changed).splitlines(), args.allow_draft
            )
        else:
            findings = check_models(root)
    except (LintError, KeyError, TypeError, AttributeError) as exc:
        print(f"tm-lint: cannot run: {exc}", file=sys.stderr)
        return 2
    for code, message in findings:
        print(f"{code} {message}")
    if findings:
        print(f"tm-lint: {len(findings)} finding(s)")
        return 1
    print("tm-lint: OK")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
