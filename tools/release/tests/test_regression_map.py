#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Finding-to-regression-test report tests."""
import json
import unittest

from context import ROOT, fixture, quietly, tree
import audit_findings
import regression_map

A = "AUD-RM9-ZZZ-"
FILES = {
    "process/audits/AUDIT-SEED.md": fixture("AUDIT-SEED.md"),
    "crates/x/tests/a.rs": "#[test]\nfn something() { /* AUD-RM9-ZZZ-01 */ }\n",
    "crates/x/src/lib.rs": "// AUD-RM9-ZZZ-02 in product code is not a test\n"
                           "pub fn serve_connection() {}\n#[cfg(test)]\nmod checks;\n",
    "crates/x/src/checks.rs": "#[test]\nfn refused_write_is_dropped() {}\n",
    "scripts/check-thing.sh": "# guards ZZZ-04\n",
}


def states(files):
    with tree(files) as root:
        return {f["id"].removeprefix(A): f for f in regression_map.report(root)["findings"]}


class Parsing(unittest.TestCase):
    def test_states(self):
        findings, foreign = audit_findings.parse_report("AUDIT-SEED.md", fixture("AUDIT-SEED.md"))
        self.assertEqual({i.removeprefix(A): f.state for i, f in findings.items()},
                         {"01": "closed", "02": "closed", "03": "closed", "04": "closed", "05": "none",
                          "06": "accepted", "07": "accepted"})
        self.assertEqual(foreign, [])

    def test_classify(self):
        for status, state in (("", "none"), ("**Fixed** (x)", "closed"), ("(a) Fixed", "closed"),
                              ("Fixed for one; variant open", "open"), ("Partially fixed", "open"),
                              ("Not fixed", "open"), ("Open (Info)", "open"), ("Accepted-pending", "accepted"),
                              ("Ruling: residual acceptable", "accepted"), ("Info", "unclear")):
            self.assertEqual(audit_findings.classify(status), state, status)

    def test_inline_statement_closes(self):
        text = "**AUD-RM9-ZZZ-01 — a (Low).**\n\nZZZ-01: **Fixed.**\n"
        self.assertEqual(audit_findings.parse_report("r", text)[0][A + "01"].state, "closed")


class Mapping(unittest.TestCase):
    def test_each_kind(self):
        f = states(FILES)
        self.assertEqual({k: v["mapping"] for k, v in f.items() if v["state"] == "closed"},
                         {"01": "test", "02": "none", "03": "test", "04": "rule"})
        self.assertEqual(f["03"]["cited_but_missing"], ["gone_test_name"])

    def test_function_name_carries_the_id(self):
        f = states({**FILES, "crates/x/tests/b.rs": "#[test]\nfn zzz02_is_refused() {}\n"})
        self.assertEqual(f["02"]["mapping"], "test")

    def test_short_id_used_by_two_areas_proves_nothing(self):
        other = "### AUD-RM8-ZZZ-04 — other area\n- Status: Fixed\n"
        f = states({**FILES, "process/audits/AUDIT-OTHER.md": other})
        self.assertEqual(f["04"]["mapping"], "none")

    def test_the_seeded_gap_fails_the_gate(self):
        with tree(FILES) as root:
            code, out = quietly(regression_map.main, ["--root", str(root)])
            self.assertEqual(code, 1)
            self.assertIn(f"UNMAPPED {A}02", out)
            self.assertIn(f"NO READABLE STATUS {A}05", out)
            code, out = quietly(regression_map.main, ["--root", str(root), "--json", "--report-only"])
            self.assertEqual((code, json.loads(out)["duplicate_ids"]), (0, {}))

    def test_nothing_to_read_is_cannot_check(self):
        for files in ({}, {"process/audits/AUDIT-X.md": "# empty\n"}):
            with tree(files) as root:
                self.assertEqual(quietly(regression_map.main, ["--root", str(root)])[0], 2)


class Repository(unittest.TestCase):
    def test_reads_the_audit_reports(self):
        r = regression_map.report(ROOT)
        self.assertGreater(len(r["findings"]), 200)
        self.assertEqual([f["id"] for f in r["findings"] if f["id"].startswith("AUD-UNKNOWN")], [])


if __name__ == "__main__":
    unittest.main()
