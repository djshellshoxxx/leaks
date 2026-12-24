#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Regression tests for gen_constants.py and lint_literals.py.

Usage: python3 crates/candor-limits/scripts/test_scripts.py
"""
import pathlib
import sys
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import gen_constants  # noqa: E402
import lint_literals  # noqa: E402


def entry(**changes):
    base = {"name": "a_b", "value": "5", "unit": "d", "owner_doc": "x.md", "adr": "ADR-001"}
    return {**base, **changes}


def found(source):
    return [(line, value) for line, _, value in lint_literals.literals(source)]


class Generator(unittest.TestCase):
    def test_unknown_field_stops(self):
        with self.assertRaisesRegex(SystemExit, "profile_overrides"):
            gen_constants.generate([entry(profile_overrides={"HIGH": 5})])

    def test_unknown_unit_stops(self):
        with self.assertRaisesRegex(SystemExit, "unknown unit"):
            gen_constants.generate([entry(unit="ms")])

    def test_unit_is_part_of_the_name(self):
        self.assertIn("pub const A_B_DAYS: u64 = 5;", gen_constants.generate([entry()]))

    def test_text_shapes_get_numbers(self):
        text = gen_constants.generate([entry(value="1–3")])
        self.assertIn('pub const A_B: &str = "1–3";', text)
        self.assertIn("pub const A_B_LOW_DAYS: u64 = 1;", text)
        self.assertIn("pub const A_B_HIGH_DAYS: u64 = 3;", text)

    def test_free_text_gets_no_numbers(self):
        self.assertNotIn(": u64", gen_constants.generate([entry(value="mean 1 per 2 h")]))


class Lint(unittest.TestCase):
    def test_scan_continues_after_test_items(self):
        source = "#[cfg(test)]\nmod tests;\nconst A: u32 = 210_000;\n"
        source += "#[cfg(test)]\nfn f() {\n    g(16);\n}\nconst B: u32 = 131072;\n"
        self.assertEqual(found(source), [(3, 210000), (8, 131072)])

    def test_hex_and_shift_forms(self):
        self.assertEqual(found("x(0x10000u32, 1 << 17, 0..64);"), [(1, 65536), (1, 131072), (1, 0), (1, 64)])

    def test_comments_strings_and_floats_are_skipped(self):
        self.assertEqual(found('f("64", 1.25); // 64\n/* 64 */'), [])

    def test_byte_sizes_are_candidates(self):
        values = lint_literals.integer_values([entry(name="chunk", value="64", unit="KiB")])
        self.assertEqual(values[65536], ["chunk (in bytes)"])


if __name__ == "__main__":
    unittest.main()
