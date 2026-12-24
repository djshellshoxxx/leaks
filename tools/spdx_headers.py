#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""SPDX header scan for tools/license_boundary_lint.py.

Every file of the tree is either checked or matches one EXEMPT pattern with a reason; there
is no third case. A checked file needs a header in its first lines, and no line of the file
may be a header with another licence.
"""
import re

from lint_io import read

# path -> date recorded. A fixed entry is a WARN (remove it).
HEADER_DEBT = {
    "crates/candor-safe-read/Cargo.toml": "2026-12-24",
    "crates/candor-safefs/Cargo.toml": "2026-12-24",
    "crates/candor-source-ui/Cargo.toml": "2026-12-24",
    ".github/workflows/fuzz-nightly.yml": "2026-12-24",
    "Cargo.toml": "2026-12-24",
    "rust-toolchain.toml": "2026-12-24",
    ".dco-epoch": "2026-12-24",
    "deploy/tools/config-check.manifest": "2026-12-24",
}
EXEMPT = [(re.compile(p), reason) for p, reason in (
    (r"(?:.*/)?[^/]+\.md", "prose, CC-BY-SA-4.0 (LICENSE)"),
    (r"(?:docs|specs|process|research|branding)/.+", "documentation and artwork (LICENSE)"),
    (r"LICENSE|LICENSES/.+", "licence texts"),
    (r"skills/.+", "third-party agent instructions, not part of a build"),
    (r"supply-chain/.+", "cargo-vet rewrites these files"),
    (r"(?:.*/)?(?:Cargo\.lock|\.gitignore)", "generated or a plain list"),
    (r"tools/tests/fixtures/.+", "test data of the lints"),
    (r"tools/constants\.json", "JSON has no comments"),
    (r"crates/candor-core/data/eff_large_wordlist\.txt", "third-party data, kept byte-identical"),
    (r"crates/[^/]+/tests/(?:.+\.(?:json|stderr)|[^/]+\.proptest-regressions)", "test vectors and expected output"),
    (r"crates/[^/]+/fuzz/seeds/(?!.*\.(?:rs|sh|py|toml)$).+", "fuzz seeds, raw bytes"),
    (r"(?:.*/)?(?:[^/]+\.(?:pyc|swp|rs\.bk|cdx\.json|cdx\.xml)|\.DS_Store)|\.env|\.(?:idea|vscode)/.+",
     "local files listed in .gitignore"),
)]
HEADER_LINES = 5
LINE_CHARS = 400
MARK = "SPDX-License-Identifier:"
SPDX_RE = re.compile(MARK + r"[ \t]*(.*?)[ \t]*(?:\*/|-->|-?#\}|$)")
HEADER_LINE = re.compile(r"[^\w\"'`]{0,8}" + MARK)  # a comment line, not a mention in code


def exempt(rel):
    """The reason a file needs no header, or None."""
    return next((reason for pat, reason in EXEMPT if pat.fullmatch(rel)), None)


def identifiers(text):
    """(licence in the first lines or None, set of licences in all header lines)."""
    if MARK not in text:
        return None, set()
    lines = [line[:LINE_CHARS] for line in text.splitlines()]
    first = next((m.group(1) for m in map(SPDX_RE.search, lines[:HEADER_LINES]) if m), None)
    return first, {SPDX_RE.search(line).group(1) for line in lines if HEADER_LINE.match(line)}


def check_headers(root, files, wanted, res):
    """`wanted(rel)` is the licence a file must carry; `res` collects errors, warnings, deviations."""
    for rel in files:
        want = wanted(rel)
        found, every = identifiers(read(root / rel))
        res.files += 1
        if rel in HEADER_DEBT:
            if found is None:
                res.deviations.append(f"{rel}: missing SPDX header (recorded {HEADER_DEBT[rel]})")
                continue
            res.warnings.append(f"{rel}: has a header now; remove it from HEADER_DEBT")
        if found is None:
            res.errors.append((rel, "missing SPDX-License-Identifier header"))
        elif found != want:
            res.errors.append((rel, f"SPDX '{found}' differs from required '{want}'"))
        for other in sorted(every - {found, want}):
            res.errors.append((rel, f"second SPDX header '{other}' conflicts with '{want}'"))
