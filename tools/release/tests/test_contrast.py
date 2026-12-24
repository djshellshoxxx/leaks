#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Token contrast check tests."""
import unittest

from context import FIXTURES, ROOT, fixture, quietly
import contrast_check as contrast
from css_tokens import parse, themes
from toolpath import CannotCheck

PAIRS = (("--fg", "--bg", 4.5, "text"), ("--muted", "--bg", 4.5, "text"))


class Math(unittest.TestCase):
    def test_known_ratios(self):
        self.assertAlmostEqual(contrast.ratio("#000", "#ffffff"), 21.0)
        self.assertAlmostEqual(contrast.ratio("#777777", "#fff"), 4.478, places=3)

    def test_no_rounding_up(self):
        results, errors, _ = contrast.check(":root{--fg:#777;--bg:#fff;--muted:#000}", PAIRS)
        self.assertEqual(len(results), 4)
        self.assertTrue(any("4.478" in e for e in errors), errors)


class Seeded(unittest.TestCase):
    def test_bad_fixture_fails_for_each_seeded_reason(self):
        _, errors, _ = contrast.check(fixture("bad_contrast.css"), PAIRS)
        text = "\n".join(errors)
        for part in ("light: --muted #999 on --bg #fff", "dark: --muted #777", "--brand is used but is in no",
                     "literal colour in border"):
            self.assertIn(part, text)
        self.assertEqual(quietly(contrast.main, ["--css", str(FIXTURES / "bad_contrast.css")])[0], 1)

    def test_escapes_are_reported(self):
        for css, part in (
                (".a{color:#123456}", "literal colour"), (".a{background:rgb(0 0 0)}", "literal colour"),
                (".a{color:var(--nope)}", "not defined"), (".a{--fg:#000}", "outside the light or dark"),
                ("@media print{:root{--fg:#000}}", "outside the light or dark"),
                (":root{--x:red}", "not a #rgb")):
            problems = themes(":root{--fg:#000}" + css)[2]
            self.assertTrue(any(part in p for p in problems), (css, problems))

    def test_unreadable_css_is_cannot_check(self):
        for css in (":root{--fg:#000", "}", "/* open", ".a{nonsense}"):
            with self.assertRaises(CannotCheck):
                parse(css)


class Repository(unittest.TestCase):
    def test_source_ui_stylesheet(self):
        results, errors, _ = contrast.check((ROOT / contrast.CSS).read_text(encoding="utf-8"))
        self.assertEqual(len(results), 2 * len(contrast.PAIRS))
        # Known open item (26 §8): the dark focus colour against the primary button. No other
        # pair may fail; this stays green when that one is fixed.
        known = "dark: --focus #ffb547 on --fg #f2f2f2"
        self.assertEqual([e for e in errors if not e.startswith(known)], [])


if __name__ == "__main__":
    unittest.main()
