#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
import contextlib
import io
import json
import pathlib
import shutil
import sys
import tempfile
import time
import unittest

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import c37_check  # noqa: E402

TEMPLATE = HERE.parent.parent / "docs" / "operator" / "c37"
ONION = "b" * 56 + ".onion"  # test value only
STANDBY = "c" * 56 + ".onion"  # test value only
OTHER = "d" * 56 + ".onion"  # test value only
RUNBOOK = TEMPLATE.parent / "c37-site.md"


def png(*extra):
    """Smallest chunk stream the check accepts (CRCs are not verified by it)."""
    chunks = [(b"IHDR", bytes(13)), *extra, (b"IEND", b"")]
    return b"\x89PNG\r\n\x1a\n" + b"".join(
        len(d).to_bytes(4, "big") + k + d + bytes(4) for k, d in chunks)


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
        self.statement()

    def statement(self, **changes):
        body = {"format": "candor-onion-address/v1", "active": [ONION], "standby": [STANDBY]}
        (self.site / c37_check.PUBLISH_FILES[1]).write_text(json.dumps(body | changes))

    def assert_rejected(self, rel, old, new, expected=""):
        """One mutation of a publishable site must be an error; the file is then restored."""
        original = (self.site / rel).read_bytes()
        self.edit(rel, old, new)
        errors = "\n".join(c37_check.check(self.site))
        self.assertNotEqual(errors, "", new)
        self.assertIn(expected, errors)
        (self.site / rel).write_bytes(original)

    def test_scheme_relative_links(self):
        self.publishable()
        for value in ("///evil.example/x", "////evil.example/x", "/&#47;/evil.example/x",
                      "&#1;//evil.example/x", "/\t/evil.example/x", "/\n/evil.example/x",
                      "\\\\evil.example/x", "/\\evil.example/x", "&#32;//evil.example/x"):
            for old in ('href="style.css"', 'href="outage.html"', 'href="https://tails.net/"'):
                with self.subTest(value=value, old=old):
                    self.assert_rejected("index.html", old, f'href="{value}"')
        self.assert_rejected("index.html", "</main>", '<img src="///evil.example/x.png"></main>')

    def test_no_markup_outside_the_strict_form(self):
        self.publishable()
        refresh = '<meta http-equiv="refresh" content="0;url=https://evil.example/">'
        for bad in (f"<![CDATA[>{refresh}]]>", f"<!x>{refresh}", f"<?x >{refresh}", f"<!-->{refresh}-->",
                    f"<!--->{refresh}-->", f"<!-- a --!>{refresh}<!-- b -->", "</ x>", "<![if x]>",
                    "<!DOCTYPE html>", "<P>x</P>", "<p a='1'>x</p>", "a < b"):
            with self.subTest(bad=bad):
                self.assert_rejected("index.html", "</main>", bad + "</main>")
        for old, new in (("<title>", "<title><!--"), ("<title>How to report safely</title>",
                         '<title><meta http-equiv="onion-location" content="x"></title>')):
            with self.subTest(new=new):
                self.assert_rejected("outage.html" if "How" not in old else "index.html", old, new)
        self.assert_rejected("index.html", "<!DOCTYPE html>\n", "", "DOCTYPE")

    def test_css_strings_and_comments(self):
        self.publishable()
        for added in ('p { font-family: "/*"; } #first-warning { display: none; } p { font-family: "*/"; }',
                      "p { font-family: '/*'; } #first-warning { display: none; } p { font-family: '*/'; }",
                      "p { font-family: url(/*); } #first-warning { display: none; } p { font-family: x*/; }",
                      "/* unterminated"):
            with self.subTest(added=added):
                self.assert_rejected("style.css", "body {", added + "\nbody {", "stylesheet")

    def test_css_values_are_bounded(self):
        self.publishable()
        for old, new in (("padding: 0 1em; }", "padding: 200em 1em 0; }"),
                         ("padding: 0 1em; }", "padding: 0 1em 0 99em; }"),
                         ("line-height: 1.5", "line-height: 0"),
                         ("line-height: 1.5", "line-height: 90"),
                         ("max-width: 40em", "max-width: 1em"),
                         ("max-width: 40em", "max-width: 0"),
                         ("border: 0.25em solid", "border: 300em solid")):
            with self.subTest(new=new):
                self.assert_rejected("style.css", old, new, "stylesheet")
        self.assert_rejected("index.html", "width=device-width, initial-scale=1", "width=9999", "viewport")

    def test_nothing_renders_above_the_warning(self):
        self.publishable()
        text = "Using a work computer is fine."
        for old, new in (("<head>\n", f"<head>\n<p>{text}</p>\n"),
                         ("</head>\n", f"</head>\n{text}\n"),
                         ("<head>\n", f"<head>\n{text}\n"),
                         ("</head>\n", f"</head>\n<p>{text}</p>\n"),
                         ('<html lang="en">\n', f'<html lang="en">\n{text}\n'),
                         ("</title>\n", f"</title>\n&#160;\n"),
                         ("</body>\n</html>", f"</body>\n</html>\n<p>{text}</p>")):
            with self.subTest(new=new):
                self.assert_rejected("index.html", old, new)

    def test_warning_cannot_be_collapsed(self):
        self.publishable()
        path = self.site / "index.html"
        original = path.read_text()
        head, _, rest = original.partition('<div id="first-warning">')
        inner, _, tail = rest.partition("</div>")
        path.write_text(f'{head}<div id="first-warning"><details><summary>More</summary>{inner}'
                        f"</details></div>{tail}")
        self.assertIn("inside the first warning", "\n".join(c37_check.check(self.site)))

    def test_csp_only_counts_in_head(self):
        self.publishable()
        csp = f'<meta http-equiv="Content-Security-Policy" content="{c37_check.CSP}">\n'
        self.edit("index.html", csp, "")
        self.edit("index.html", "</main>", csp + "</main>")
        self.assertIn("<meta> is not allowed here", "\n".join(c37_check.check(self.site)))

    def test_addresses_match_each_other_and_the_statement(self):
        self.publishable()
        self.edit("outage.html", "filled-OPERATOR-STANDBY-ADDRESS-OR-NONE", STANDBY)
        self.assertEqual(c37_check.check(self.site), [])
        for new in (f"<code>{OTHER}</code>", f"<code>{ONION[1:]}</code>", f"<code>{OTHER.upper()}</code>",
                    f"<code>{OTHER[:20]}<em>{OTHER[20:]}</em></code>"):
            with self.subTest(new=new):
                self.assert_rejected("index.html", f"<code>{ONION}</code>", new, "not in the address statement")
        self.statement(active=[ONION, OTHER])
        self.assert_rejected("outage.html", f"http://{ONION}/", f"http://{OTHER}/", "differs between pages")
        for changes in ({"active": [OTHER]}, {"active": []}, {"format": "x"}, {"standby": "x"}):
            with self.subTest(changes=changes):
                self.statement(**changes)
                self.assertNotEqual(c37_check.check(self.site), [])

    def test_publish_files_are_not_empty(self):
        self.publishable()
        for name in c37_check.PUBLISH_FILES:
            with self.subTest(name=name):
                original = (self.site / name).read_bytes()
                (self.site / name).write_bytes(b"")
                self.assertIn(f"{name}: empty", c37_check.check(self.site))
                (self.site / name).write_bytes(original)

    def test_binaries_cannot_hide_behind_a_suffix(self):
        self.publishable()
        good = self.site / "qr.png"
        good.write_bytes(png())
        self.assertEqual(c37_check.check(self.site), [])
        zipped = b"PK\x03\x04data" + b"PK\x05\x06" + bytes(18)
        for name, data in (("qr.png", b"PK\x03\x04apk"), ("qr.png", b"MZ\x90\x00"), ("qr.png", png() + b"x"),
                           ("qr.png", png((b"tEXt", zipped))), ("app.sig", b"sig"),
                           (c37_check.PUBLISH_FILES[2], b"PK\x03\x04apk"),
                           (c37_check.PUBLISH_FILES[2], b"MZ\x90\x00"),
                           (c37_check.PUBLISH_FILES[2], b"x" * 70000), ("notes.txt", b"MZ\x00\x00")):
            with self.subTest(name=name, data=data[:12]):
                path = self.site / name
                original = path.read_bytes() if path.exists() else None
                path.write_bytes(data)
                self.assertNotEqual(c37_check.check(self.site), [])
                path.write_bytes(original) if original is not None else path.unlink()

    def test_long_token_and_base64_signature(self):
        self.publishable()
        (self.site / c37_check.PUBLISH_FILES[2]).write_text("MZPKtextsignature")
        (self.site / "long.txt").write_text("a" * 500_000)
        self.edit("index.html", "</main>", "<p>" + "a." * 200_000 + " ends in .onion</p></main>")
        self.assertEqual(c37_check.check(self.site), [])

    def test_stylesheet_link_must_be_css(self):
        self.publishable()
        (self.site / "a.txt").write_text("#first-warning { display: none; }")
        self.assert_rejected("index.html", 'href="style.css"', 'href="a.txt"', ".css")

    def test_nothing_can_be_added_to_the_first_warning(self):
        self.publishable()
        for old, new in (('<div id="first-warning">', '<div id="first-warning"><p>A work device is fine.</p>'),
                         ("stop here.</strong>", "stop here.</strong> Or carry on."),
                         ("report arrives.</p>", "report arrives.</p><p>Ignore the above.</p>")):
            with self.subTest(new=new):
                self.assert_rejected("index.html", old, new, "differs from the required text")

    def test_invisible_characters_split_markers_and_other_stylesheets(self):
        self.publishable()
        self.assert_rejected("index.html", "<h1>", "<h1>\u202e", "direction-changing")
        self.assert_rejected("index.html", "<h1>", "<h1>T<em>ODO</em> ", "placeholder")
        for href in ("index.html/.css", "a.txt#.css", "other.css"):
            with self.subTest(href=href):
                self.assert_rejected("index.html", 'href="style.css"', f'href="{href}"', "stylesheet")
        (self.site / c37_check.SIGNATURE).write_text("  \n")
        self.assertIn("empty", "\n".join(c37_check.check(self.site)))

    def test_one_charset_only(self):
        """A browser uses the first charset; "hz-gb-2312" there blanks the whole page."""
        self.publishable()
        utf8 = '<meta charset="utf-8">'
        for first in ('<meta charset="hz-gb-2312">', '<meta charset="">', utf8):
            with self.subTest(first=first):
                self.assert_rejected("index.html", utf8, first + utf8, "charset")

    def test_wide_spaces_cannot_push_the_warning_away(self):
        self.publishable()
        for space in ("\u00a0", "\u3000", "\u2003", "\u2028"):
            with self.subTest(space=ascii(space)):
                self.assert_rejected("index.html", "stop here.", f"stop{space * 500}here.",
                                     "differs from the required text")

    def test_extra_elements_cannot_push_the_warning_away(self):
        """A stylesheet can give each element padding and a border."""
        self.publishable()
        start = '<div id="first-warning">'
        for new, expected in ((start + "<p></p>", "empty"), (start + "<p>\n</p>", "empty"),
                              (start + "<p><em></em></p>", "empty")):
            with self.subTest(new=new):
                self.assert_rejected("index.html", start, new, expected)
        self.assert_rejected("index.html", "stop here.", "<em><em><em>stop</em></em></em> here.",
                             "too many elements")

    def test_address_next_to_a_line_break_or_block_is_read_alone(self):
        self.publishable()
        old = f"<p>Type it into Tor Browser: <code>{ONION}</code></p>"
        for new in (f"<p>Address<br>{ONION}</p>", f"<p>Address<br>{ONION}<br>Words</p>",
                    f"<ul><li>Address</li><li>{ONION}</li></ul>", f"<p>Address</p><p>{ONION}</p>"):
            with self.subTest(new=new):
                original = (self.site / "index.html").read_text()
                self.edit("index.html", old, new)
                self.assertEqual(c37_check.check(self.site), [])
                (self.site / "index.html").write_text(original)

    def test_address_split_by_an_element_is_still_checked(self):
        """An <img> with alt="" takes no room, and a <br> only moves ".onion" down a line."""
        self.publishable()
        a, half = "z" * 56, "z" * 28
        for new in (f'<p><code>{a}<img src="x.png" alt="">.onion</code></p>',
                    f'<p><code>{a}.on<img alt="">ion</code></p>',
                    f"<p>{a}<br>.onion</p>", f"<p>{a}.on<br>ion</p>", f"<p>{a}<br>\n.onion</p>",
                    f"<p>{a.upper()}<br>.onion</p><p>Words</p>",
                    f"<p>{half}<br>{half}.on<br>ion</p>"):
            with self.subTest(new=new):
                self.assert_rejected("index.html", "</main>", new + "</main>",
                                     "not in the address statement")

    def test_address_carried_by_alt_text_is_checked(self):
        """A browser shows the alt text of an image that does not load, next to the page text."""
        self.publishable()
        a = "z" * 56
        for new in (f'<p><img src="nope.png" alt="{a}">.onion</p>',
                    f'<p><img src="nope.png" alt="{a}.on">ion</p>',
                    f'<p>{a[:28]}<img src="nope.png" alt="{a[28:]}">.onion</p>'):
            with self.subTest(new=new):
                self.assert_rejected("index.html", "</main>", new + "</main>",
                                     "not in the address statement")

    def test_addresses_in_every_text_file_are_checked(self):
        """Not only pages: a linked text file or security.txt shows its address just as well."""
        self.publishable()
        a = "z" * 56
        for rel, text in (("address.txt", f"http://{a}.onion/"),
                          ("address.txt", f"{a.upper()}.ONION"),
                          ("address.txt", f"{a}\n.onion"),
                          ("other.json", json.dumps({"address": f"{a}.onion"})),
                          ("extra.css", f"/* {a}.onion */"),
                          ("style.css", f"/* {a}.onion */"),
                          (".well-known/security.txt", f"Contact: http://{a}.onion/report\n")):
            with self.subTest(rel=rel, text=text):
                path = self.site / rel
                original = path.read_text() if path.exists() else None
                path.write_text((original or "") + "\n" + text)
                self.assertIn(f"{rel}: ", "\n".join(e for e in c37_check.check(self.site)
                                                   if "not in the address statement" in e))
                path.write_text(original) if original is not None else path.unlink()
        (self.site / ".well-known" / "security.txt").write_text(
            f"Contact: http://{ONION}/report\nContact: http://{STANDBY}/report\n")
        self.assertEqual(c37_check.check(self.site), [])

    def test_template_refuses_an_address_however_it_is_written(self):
        a = "z" * 56
        cases = [f"{a}<br>.onion", f"{a}<!---->.onion", f"{a}<em>.</em>onion",
                 f'{a}<img src="x.png" alt="">.onion', f'<img src="x.png" alt="{a}">.onion',
                 f"{a.upper()}.ONION", "a@evil<br>.com", "tips@<!---->evil.com",
                 'tips@<img src="x.png" alt="evil">.com']
        original = (self.site / "index.html").read_text()
        for new in cases:
            with self.subTest(new=new):
                self.edit("index.html", "</main>", f"<p>{new}</p></main>")
                self.assertIn("onion or e-mail address",
                              "\n".join(c37_check.check(self.site, template=True)))
                (self.site / "index.html").write_text(original)
        (self.site / "address.txt").write_text(f"{a.upper()}.ONION")
        self.assertIn("onion or e-mail address", "\n".join(c37_check.check(self.site, template=True)))

    def test_listed_address_split_by_an_element_passes(self):
        self.publishable()
        for new in (f'<p>Address<img src="x.png" alt="QR code">{ONION}</p>',
                    f"<p>{ONION[:56]}<br>.onion</p><p>Words</p>"):
            with self.subTest(new=new):
                original = (self.site / "index.html").read_text()
                self.edit("index.html", "</main>", new + "</main>")
                self.assertEqual(c37_check.check(self.site), [])
                (self.site / "index.html").write_text(original)

    def test_paragraph_break_inside_the_first_warning(self):
        """A <p> starts a new line: it can split a word, and needs no space around it."""
        self.publishable()
        for old, new in (("Don't use a work computer", "Do<p>n't use a work computer</p>"),
                         ("stop here.", "st<p>op</p> here.")):
            with self.subTest(new=new):
                self.assert_rejected("index.html", old, new, "differs from the required text")
        self.edit("index.html", "report.</p>\n<p>", "report.</p><p>")
        self.assertEqual(c37_check.check(self.site), [])

    def test_stylesheet_check_is_linear(self):
        started = time.monotonic()
        self.assertFalse(c37_check.css_ok("a" * 2_000_000))
        self.assertLess(time.monotonic() - started, 5)

    def test_placeholder_in_any_form(self):
        self.publishable()
        for new in ("todo-operator-status-text", "todo", "T&#79;DO", "&#84;ODO", "T<br>ODO"):
            with self.subTest(new=new):
                self.assert_rejected("outage.html", "Status: filled", f"Status: {new}")

    def test_runbook_takes_the_stricter_hosting_rules(self):
        text = " ".join(RUNBOOK.read_text().split())
        self.assertIn("Access logs off.", text)
        self.assertNotIn("Access logs off, or", text)
        self.assertIn("HTTPS with HSTS preload", text)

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
