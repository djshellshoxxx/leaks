#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""security.txt lint tests. Addresses use the reserved example domain only."""
import datetime
import unittest

from context import quietly, tree
import securitytxt_lint as lint

NOW = datetime.datetime(2026, 6, 1, tzinfo=datetime.timezone.utc)
GOOD = ("# comment\nContact: mailto:security@example.org\nContact: https://example.org/report\n"
        "Expires: 2027-01-01T00:00:00Z\nEncryption: https://example.org/key\nPreferred-Languages: en\n")


def errors(text, **kw):
    return "\n".join(lint.check(text, now=NOW, **kw)[0])


class Publish(unittest.TestCase):
    def test_good_file(self):
        self.assertEqual(errors(GOOD), "")
        self.assertEqual(errors(GOOD, operator=True), "")

    def test_seeded_failures(self):
        for text, part in (
                (GOOD.replace("Contact:", "X-Contact:"), "missing field: Contact"),
                (GOOD.replace("Expires: 2027-01-01T00:00:00Z\n", ""), "missing field: Expires"),
                (GOOD + "Expires: 2027-01-01T00:00:00Z\n", "more than once"),
                (GOOD.replace("2027-01-01T00:00:00Z", "2026-01-01T00:00:00Z"), "in the past"),
                (GOOD.replace("2027-01-01T00:00:00Z", "2027-01-01"), "RFC 3339"),
                (GOOD.replace("2027-01-01", "2027-13-01"), ""),
                (GOOD.replace("mailto:security@example.org", "security@example.org"), "not an accepted URI"),
                (GOOD.replace("https://example.org/key", "http://example.org/key"), "not an accepted URI"),
                (GOOD + "Contact: TODO-X\n", "TODO left"), (GOOD + "# todo later\n", "TODO left"),
                (GOOD + "just text\n", "line 7")):
            if part:
                self.assertIn(part, errors(text), text)
        single = GOOD.replace("Contact: https://example.org/report\n", "")
        self.assertIn("project VDP contact", errors(single, operator=True))

    def test_invalid_date_is_cannot_check(self):
        with tree({"s.txt": GOOD.replace("2027-01-01", "2027-13-01")}) as root:
            self.assertEqual(quietly(lint.main, [str(root / "s.txt")])[0], 2)

    def test_onion_http_and_far_expiry_warn(self):
        text = GOOD.replace("https://example.org/report", f"http://{'a' * 56}.onion/").replace("2027", "2030")
        errs, warnings = lint.check(text, now=NOW)
        self.assertEqual(errs, [])
        self.assertEqual(len(warnings), 2)


class Templates(unittest.TestCase):
    def test_shipped_templates_pass_and_are_not_publishable(self):
        self.assertEqual(quietly(lint.main, ["--templates"])[0], 0)
        for name in lint.NAMES:
            text = (lint.TEMPLATES / name).read_text(encoding="utf-8")
            self.assertIn("TODO left", errors(text))

    def test_a_filled_template_passes(self):
        values = {"Contact": "mailto:security@example.org", "Expires": "2027-01-01T00:00:00Z"}
        for name in lint.NAMES:
            filled = "".join(
                f"{field}: {values.get(field, 'https://example.org/x')}\n" if value.startswith("TODO")
                else line + "\n"
                for line in (lint.TEMPLATES / name).read_text(encoding="utf-8").split("\n")
                for field, _, value in [line.partition(": ")])
            comments_deleted = "".join(x + "\n" for x in filled.split("\n") if not x.startswith("#"))
            for text in (filled, comments_deleted):
                self.assertEqual(errors(text, operator="operator" in name), "", name)

    def test_an_address_in_a_template_is_rejected(self):
        text = (lint.TEMPLATES / lint.NAMES[0]).read_text(encoding="utf-8")
        for seeded in (text + "Contact: mailto:security@example.org\n", text + "# see https://example.org\n"):
            self.assertIn("must not contain", errors(seeded, template=True))
        self.assertIn("start with TODO", errors(text + "Hiring: example.org/jobs\n", template=True))


if __name__ == "__main__":
    unittest.main()
