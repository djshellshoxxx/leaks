#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Statements in security/ that must agree with the code they describe.

Each test reads the code fact first, then the statement that depends on it, so a
change on either side shows up. It covers only statements a review once found
wrong; it does not show that the rest of the models is right.
"""

from __future__ import annotations

import re
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MODELS = "security/threat-model/features/"


def read(path: str) -> str:
    return (ROOT / path).read_text(encoding="utf-8")


def model(name: str) -> str:
    return read(f"{MODELS}{name}.md")


def row(text: str, start: str) -> str:
    return next(line for line in text.splitlines() if line.startswith(start))


def components() -> dict[str, dict]:
    data = tomllib.loads(read("security/rule-of-2.toml"))
    return {c["id"]: c for c in data["component"]}


def reaches(crate: str, dependency: str, seen: set[str] | None = None) -> bool:
    """Whether a workspace crate links `dependency` through normal dependencies."""
    seen = set() if seen is None else seen
    manifest = ROOT / "crates" / crate / "Cargo.toml"
    if crate in seen or not manifest.is_file():
        return False
    seen.add(crate)
    names = tomllib.loads(manifest.read_text(encoding="utf-8")).get("dependencies", {})
    return dependency in names or any(reaches(n, dependency, seen) for n in names)


class Store(unittest.TestCase):
    def test_app_role_delete_is_stated(self):
        sql = read("crates/candor-intake-store/migrations/0001_intake_schema.sql")
        grant = re.search(r"GRANT SELECT, INSERT, UPDATE, DELETE ON ([^;]+?) TO candor_istore;", sql)
        self.assertIsNotNone(grant, "grant changed: re-check RM2-store")
        self.assertIn("candor.envelope,", grant.group(1))
        self.assertNotRegex(sql, r"DELETE[^;]* ON candor\.(envelope|reply)\b[^;]*EXECUTE FUNCTION")
        text = model("RM2-store")
        self.assertNotIn("block the app roles", text)
        self.assertIn("`candor_istore` can delete", text)
        self.assertIn("Gap: report suppression", text)
        self.assertIn("`intake_meta` and `deletion_list` only", row(text, "| PostgreSQL |"))


class Authz(unittest.TestCase):
    def test_legacy_engine_is_named(self):
        service = read("crates/candor-case/src/service.rs")
        self.assertRegex(service, r"use candor_authz::\{[^}]*\bauthorize\b")
        lib = read("crates/candor-authz/src/lib.rs")
        self.assertIn("pub const fn authorize(", lib)
        self.assertIn("thin adapter", lib)
        text = model("RM3-authz-coi")
        self.assertIn("Legacy engine still exported: `crates/candor-authz/src/lib.rs#pub const fn authorize(`", text)
        self.assertNotRegex(text, r"Older engines[^\n]*authorize_case")


class Sealer(unittest.TestCase):
    def test_source_keys_are_stated(self):
        self.assertIn("fn open_reply(", read("crates/candor-sealer/src/server/seal.rs"))
        sealer = components()["C-07"]
        self.assertTrue(sealer["high_privilege"])
        for text in (sealer["evidence"], model("RM2-sealer")):
            self.assertNotIn("no decryption keys", text)
            self.assertNotIn("holds none for stored data", text)
        self.assertIn("stored replies", row(model("RM2-sealer"), "| AT-024 |"))


class RuleOfTwo(unittest.TestCase):
    def test_linked_blake3_is_declared(self):
        for cid, comp in components().items():
            if any(reaches(c, "blake3") for c in comp["crates"]):
                self.assertTrue(
                    any("blake3" in x for x in comp.get("c_or_asm_linked", [])), f"{cid} links blake3"
                )


class Relay(unittest.TestCase):
    def test_built_dedupe_and_counter_are_stated(self):
        self.assertIn("UNIQUE (tenant_id, header_digest)", read("crates/candor-case-db/migrations/0001_case_schema.sql"))
        self.assertIn("fn accept_relay_counter", read("crates/candor-intake-store/src/pg.rs"))
        text = model("RM3-relay")
        self.assertNotIn("`crates/candor-case/src/service.rs` only", text)
        self.assertIn("core-side counter persistence", " ".join(text.split()))
        self.assertIn("header_digest", row(text, "| THR-101 |"))


class Gateway(unittest.TestCase):
    def test_drop_counters_are_stated(self):
        self.assertIn("counter input_dropped {}", read("deploy/intake/nftables.conf"))
        line = row(model("RM2-gateway"), "| nftables")
        self.assertIn("drop counters", line)
        self.assertNotIn("if enabled", line)
        self.assertNotIn("per interface", line)


class Session(unittest.TestCase):
    def test_rate_limit_row_cites_no_timing_test(self):
        # AT-042 is response-equivalence timing, not intersection over visits.
        self.assertNotIn("AT-042", row(model("RM2-tierw-session"), "| rate-limit buckets"))


class Audit(unittest.TestCase):
    def test_table_is_not_called_witnessed(self):
        line = row(model("RM3-audit"), "| THR-018 |")
        self.assertNotIn("only witnesses reveal it", line)
        self.assertIn("nothing here would reveal it", line)


class Readme(unittest.TestCase):
    def test_partial_rm0_12_is_disclosed(self):
        text = read("security/README.md")
        lints = tomllib.loads(read("Cargo.toml"))["workspace"]["lints"]["clippy"]
        if not (ROOT / "tools/lint-fixtures").exists():
            self.assertIn("tools/lint-fixtures/", text)
        if lints.get("indexing_slicing") != "deny" or "todo" not in lints:
            self.assertIn("below IMPL-00 §4.2", text)


if __name__ == "__main__":
    unittest.main()
