#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Release gate map tests.

Test ids are built from parts so that tools/test_map.py does not count this file as a
mention of a real catalogue id.
"""
import unittest

from context import ROOT, fixture, quietly, tree
import gate_map
from toolpath import CannotCheck

S, A = "S" + "T-", "A" + "T-"
FILES = {
    "specs/27-SECURE-DEVELOPMENT.md": fixture("gates.md"),
    "specs/29-SECURITY-TESTING.md": fixture("catalog_st.md"),
    "specs/30-ANONYMITY-TESTING.md": fixture("catalog_at.md"),
}


class Expand(unittest.TestCase):
    def test_ranges_and_lists(self):
        self.assertEqual(gate_map.expand(f"{S}008..{S}010, {A}081/082"),
                         {S + "008", S + "009", S + "010", A + "081", A + "082"})
        self.assertEqual(gate_map.expand(f"{S}008..010"), {S + "008", S + "009", S + "010"})
        self.assertEqual(gate_map.expand(f"X{S}001 and SHA-256"), set())

    def test_bad_range_is_cannot_check(self):
        for text in (f"{S}009..{S}001", f"{S}001..{A}004"):
            with self.assertRaises(CannotCheck):
                gate_map.expand(text)


class Report(unittest.TestCase):
    def test_seeded_unmapped_ids_fail(self):
        with tree(FILES) as root:
            r = gate_map.report(root)
            self.assertEqual(r["unmapped"], [A + "002", S + "004"])
            self.assertEqual(r["unmapped_but_in_matrix"], [S + "004"])
            self.assertEqual(r["unknown"], [A + "003"])
            self.assertEqual(sorted(r["gates"]), ["SG-01", "SG-02"])
            code, out = quietly(gate_map.main, ["--root", str(root)])
            self.assertEqual(code, 1)
            self.assertIn(f"UNMAPPED {A}002 {S}004", out)
            self.assertEqual(quietly(gate_map.main, ["--root", str(root), "--report-only", "--json"])[0], 0)

    def test_fully_mapped_passes(self):
        gates = fixture("gates.md").replace(f"{A}001 and", f"{A}002, {S}004, {A}001 and")
        with tree({**FILES, "specs/27-SECURE-DEVELOPMENT.md": gates}) as root:
            self.assertEqual(quietly(gate_map.main, ["--root", str(root)])[0], 0)

    def test_missing_inputs_are_cannot_check(self):
        twice = fixture("gates.md").replace("| SG-02 |", "| SG-01 |")
        for files in ({}, {**FILES, "specs/27-SECURE-DEVELOPMENT.md": "# none\n"},
                      {**FILES, "specs/27-SECURE-DEVELOPMENT.md": twice}):
            with tree(files) as root:
                self.assertEqual(quietly(gate_map.main, ["--root", str(root)])[0], 2)

    def test_repository(self):
        r = gate_map.report(ROOT)
        self.assertEqual(len(r["gates"]), 29)
        self.assertGreater(r["catalog_size"], 200)


if __name__ == "__main__":
    unittest.main()
