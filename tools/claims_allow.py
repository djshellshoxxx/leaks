#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Reviewed exceptions for tools/claims_lint.py: (file, exact normalised sentence, reason).

ALLOW: honest wording that no bound qualifier covers. An entry that matches nothing is an error.
DEBT: wording that is not honest yet and whose file has another owner. It is printed on every
run; once the text is fixed the lint asks for the entry to be removed.
"""
from claims_allow_logs import LOG_SENTENCES

_NEG = "negates the claim"
_LOG = "work log or runbook: records, quotes or asks for assurance work; no claim about Candor"

ALLOW = [
    ("README.md", 'Candor is not "unhackable", "perfectly anonymous" or "untraceable".',
     _NEG),
    ("crates/candor-ekv/README.md", "The source and its tests are distinct from an independently audited and integrated key-destruction workflow.",
     _NEG),
    ("crates/candor-log/README.md", "The earlier internal AI-assisted safefs/log audit is source- and date-scoped; do not treat older statements of passed checks as proof that subsequent changes were re-audited.",
     _NEG),
    ("crates/candor-log/README.md", "SOURCE-SENSITIVE counters (in-memory, monthly), k = 10 primary + complementary suppression audited by exact rational LP against an attacker who knows the suppression pattern, per-channel folding, release history persisted through a caller ReleaseHistory (differencing defence survives restarts), integer (branch-and-bound) disclosure audit, counts only (no magnitude statistics, AUD-RM1-LOG-18), M3 rounding",
     "technical: a computation checks the suppression, not a review of Candor"),
    ("crates/candor-notify/README.md", "Its existence does not establish a complete authenticated, deployed or audited sender/scheduler integration.",
     _NEG),
    ("crates/candor-notify/README.md", "Any production sender, scheduler or privacy/retention claim requires source-pinned integration evidence and the independent review gates recorded in process/STATUS.md.",
     "names it as a requirement"),
    ("crates/candor-source-ui/README.md", "This does not merge PR #13, substitute for independent review, or qualify the full workspace.",
     _NEG),
    ("docs/index.html", "No system is unhackable or perfectly anonymous; every protection in the design states what it protects, from whom, and what risk remains.",
     _NEG),
    ("docs/index.html", "External cryptography review",
     "table row label; the next cell says it is required before any release"),
    ("docs/wiki/Home.md", 'Candor is not "unhackable", "perfectly anonymous" or "untraceable".',
     _NEG),
] + [(path, sentence, _LOG) for path, sentences in LOG_SENTENCES.items() for sentence in sentences]

DEBT = [
    ("crates/candor-safefs/Cargo.toml", "Candor single audited safe-path, content-addressed store and archive-extraction API (ADR-027)",
     "2026-12-24: 'audited' without 'internal AI-assisted'; owner of candor-safefs asked to change it"),
]
