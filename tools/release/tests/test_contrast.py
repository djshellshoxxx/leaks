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

    def test_a_later_root_wins_in_dark_mode_too(self):
        css = (":root{--fg:#000;--bg:#fff;--muted:#000}"
               "@media (prefers-color-scheme:dark){:root{--fg:#fff;--bg:#000;--muted:#fff}}:root{--fg:#000}")
        self.assertEqual(themes(css)[0]["dark"]["--fg"], "#000")
        self.assertTrue(any("dark: --fg #000 on --bg #000" in e for e in contrast.check(css, PAIRS)[1]))

    def test_nesting_escapes_and_statements_are_refused(self):
        for css in ("a{color:#fefefe;&:hover{x:y}}", "a{&:hover{x:y}}", "@media print{a{b{x:y}}}",
                    '@import "x.css";a{x:y}', "a{c\\6F lor:red}"):
            with self.assertRaises(CannotCheck, msg=css):
                parse(css)

    def test_comment_marks_in_strings_hide_nothing(self):
        css = ':root{--fg:#000}a{content:"/*"}b{color:red}c{content:"*/"}'
        self.assertTrue(any("literal colour" in p for p in themes(css)[2]))

    def test_other_ways_around_the_tokens(self):
        for declaration in ("text-decoration:underline yellow", "filter:drop-shadow(0 0 1px red)",
                            "color:transparent", "color:Canvas", "background:Canvas", "opacity:0.05",
                            "filter:opacity(0.05)", "mix-blend-mode:difference",
                            "border-color:var(--fg,red)"):
            problems = themes(":root{--fg:#000}a{%s}" % declaration)[2]
            self.assertTrue(any("literal colour" in p for p in problems), (declaration, problems))
        allowed = (":root{--fg:#000}a{opacity:1;filter:none;font-family:\"Red Hat\";"
                   "background:repeating-linear-gradient(45deg,var(--fg) 0 2px,transparent 2px 8px)}"
                   "a{transition:background .2s;grid-area:menu}"
                   "@media (forced-colors:active){a{color:CanvasText;outline-color:Highlight}}")
        self.assertEqual(themes(allowed)[2], [])

    def test_function_names_ignore_case(self):
        for value in ("RGB(0 0 0)", "Rgba(0,0,0,.5)", "HSL(0 0% 0%)", "OKLCH(0% 0 0)", "Color-Mix(in srgb,x,y)"):
            problems = themes(":root{--fg:#000}a{color:%s}" % value)[2]
            self.assertTrue(any("literal colour" in p for p in problems), (value, problems))
        self.assertIn("var(--nope) is used but not defined", themes(":root{--fg:#000}a{color:VAR(--nope)}")[2])

    def test_removed_or_thin_focus_outline_is_a_warning(self):
        for declaration in ("outline:none", "outline:0", "outline:2px solid var(--fg)", "outline-style:none"):
            warnings = contrast.check(":root{--fg:#000}:focus{%s}" % declaration, ())[2]
            self.assertTrue(any("A11Y-009" in w for w in warnings), declaration)
        self.assertEqual(contrast.check(":root{--fg:#000}:focus{outline:3px solid var(--fg)}", ())[2], [])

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
