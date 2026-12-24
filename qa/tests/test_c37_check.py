#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
import contextlib
import io
import pathlib
import shutil
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import c37_check  # noqa: E402

TEMPLATE = HERE.parent.parent / "docs" / "operator" / "c37"
ONION = "b" * 56 + ".onion"  # test value only


class Site(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.site = pathlib.Path(tmp.name) / "site"
        shutil.copytree(TEMPLATE, self.site)

    def edit(self, rel, old, new):
        path = self.site / rel
        text = path.read_text()
        self.assertIn(old, text)
        path.write_text(text.replace(old, new, 1))

    def publishable(self):
        for path in self.site.glob("*.html"):
            text = path.read_text().replace("TODO-OPERATOR-ONION-ADDRESS", ONION)
            path.write_text(text.replace("TODO", "filled").replace(
                "TEMPLATE, NOT PUBLISHABLE", "filled"))
        (self.site / ".well-known" / "candor").mkdir(parents=True)
        for name in c37_check.PUBLISH_FILES:
            (self.site / name).write_text("test")

    def test_template_passes_as_template_only(self):
        self.assertEqual(c37_check.check(self.site, template=True), [])
        errors = "\n".join(c37_check.check(self.site))
        for expected in ("placeholder left", "not an http v3 onion URL", "security.txt: missing",
                         "onion-address.json.sig: missing"):
            self.assertIn(expected, errors)

    def test_filled_site_passes(self):
        self.publishable()
        self.assertEqual(c37_check.check(self.site), [])

    def test_seeded_bad_site(self):
        errors = "\n".join(c37_check.check(HERE / "fixtures" / "c37-bad", template=True))
        for expected in ("<script> is not allowed", "<form> is not allowed", "<input> is not allowed",
                         "'onclick'", "meta http-equiv 'refresh'", "fonts.example.invalid",
                         "cdn.example.invalid", "app.apk", "first element of <body>",
                         "first warning lacks", "Content-Security-Policy", "no onion-location",
                         "onion or e-mail address"):
            self.assertIn(expected, errors)

    def test_single_mutations(self):
        self.publishable()
        cases = [
            ("index.html", "If you are on a work device or work network, stop here.", "Hi."),
            ("outage.html", '<div id="first-warning">', '<div id="first-warning" hidden>'),
            ("outage.html", "<body>", "<body>news"),
            ("index.html", "<body>", '<body>\n<div></div>'),
            ("index.html", "</p>\n</div>\n<nav>", "</p>\n\n<nav>"),
            ("index.html", "</main>", "</main></main>"),
            ("index.html", "<nav>", "<div/><nav>"),
            ("index.html", "form-action 'none'", "form-action *"),
            ("index.html", 'href="style.css"', 'href="//x.invalid/a.css"'),
            ("index.html", "https://tails.net/", "https://tails.net.x.invalid/"),
            ("index.html", "https://tails.net/", "javascript:void(0)"),
            ("style.css", "padding: 0 1em; }", "padding: 0 1em; display: none; }"),
            ("style.css", "padding: 0 1em; }", "padding: 0 -99em; }"),
            ("style.css", "body {", "@import 'x'; body {"),
        ]
        for rel, old, new in cases:
            with self.subTest(new=new):
                original = (self.site / rel).read_text()
                self.edit(rel, old, new)
                self.assertNotEqual(c37_check.check(self.site), [])
                (self.site / rel).write_text(original)

    def test_no_downloads(self):
        self.publishable()
        (self.site / "candor.apk").write_bytes(b"x")
        self.assertEqual(c37_check.check(self.site), ["candor.apk: file type not allowed (C-37 hosts no downloads)"])

    def test_cannot_check_is_exit_2(self):
        def code(path):
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                return c37_check.main([str(path)])
        self.assertEqual(code(self.site / "nowhere"), 2)
        (self.site / "link.html").symlink_to(self.site / "index.html")
        self.assertEqual(code(self.site), 2)


if __name__ == "__main__":
    unittest.main()
