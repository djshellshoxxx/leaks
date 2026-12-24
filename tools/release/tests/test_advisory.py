#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Advisory lint tests."""
import unittest

from context import FIXTURES, fixture, quietly
import advisory_lint as lint


class Advisory(unittest.TestCase):
    good = fixture("good_advisory.md")

    def test_good_fixture_passes(self):
        self.assertEqual(lint.check_advisory(self.good), [])
        self.assertEqual(quietly(lint.main, [str(FIXTURES / "good_advisory.md")])[0], 0)

    def test_bad_fixture_fails_for_each_seeded_reason(self):
        text = "\n".join(lint.check_advisory(fixture("bad_advisory.md")))
        for part in ("missing section: Fixed versions", "missing section: Credit", "empty section: Root cause",
                     "placeholder left in the text: TODO", "<fill in>", "'CVE:'", "'Time window:'",
                     "invalid: SA", "AIR A3 needs severity Critical", "Source-facing notice", "claim not allowed"):
            self.assertIn(part, text)
        self.assertEqual(quietly(lint.main, [str(FIXTURES / "bad_advisory.md")])[0], 1)

    def test_every_mandatory_section_is_needed(self):
        for section in lint.SECTIONS:
            errors = lint.check_advisory(self.good.replace(f"## {section}\n", "## Other\n"))
            self.assertIn(f"missing section: {section}", errors, section)

    def test_every_field_is_needed_once(self):
        for name in lint.FIELDS:
            line = next(x for x in self.good.split("\n") if x.startswith(f"{name}:"))
            for changed in ("", f"{line}\n{line}", f"{name}: "):
                errors = lint.check_advisory(self.good.replace(line, changed, 1))
                self.assertTrue(any(f"'{name}:'" in e for e in errors), (name, changed, errors))

    def test_notice_needed_only_from_a2(self):
        without = self.good.split("## Source-facing notice")[0]
        self.assertTrue(any("A2 needs a non-empty" in e for e in lint.check_advisory(without)))
        self.assertEqual(lint.check_advisory(without.replace("AIR: A2", "AIR: A0")), [])

    def test_a_notice_that_says_nothing_is_not_a_notice(self):
        head = self.good.split("## Source-facing notice")[0] + "## Source-facing notice\n\n"
        for body in ("none", "N/A", "Not applicable, this needs no notice to any source at all.",
                     "See above.", "----------------------------------------"):
            errors = lint.check_advisory(head + body + "\n")
            self.assertTrue(any("A2 needs a non-empty" in e for e in errors), body)

    def test_a_notice_may_start_with_nothing_or_none(self):
        head = self.good.split("## Source-facing notice")[0] + "## Source-facing notice\n\n"
        for body in ("Nothing you wrote was read, but the day you sent it may be known to staff.",
                     "None of your files were opened; the day you sent them may be known to staff."):
            self.assertEqual(lint.check_advisory(head + body + "\n"), [], body)

    def test_unterminated_comment_hides_nothing(self):
        self.assertEqual(lint.check_advisory(self.good + "<!-- TODO"), ["unterminated HTML comment"])


class Template(unittest.TestCase):
    def test_shipped_template(self):
        self.assertEqual(quietly(lint.main, ["--template"])[0], 0)

    def test_template_must_keep_sections_order_and_fields(self):
        text = lint.TEMPLATE.read_text(encoding="utf-8")
        self.assertIn("missing section: Credit", lint.check_template(text.replace("## Credit", "## Thanks")))
        self.assertIn("template has no 'AIR:' line", lint.check_template(text.replace("AIR: TODO", "")))
        swapped = text.replace("## Credit", "## X").replace("## Timeline", "## Credit").replace("## X", "## Timeline")
        self.assertEqual(lint.check_template(swapped), ["sections are out of order"])

    def test_the_unfilled_template_is_not_publishable(self):
        self.assertTrue(lint.check_advisory(lint.TEMPLATE.read_text(encoding="utf-8")))


if __name__ == "__main__":
    unittest.main()
