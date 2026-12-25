# SPDX-License-Identifier: AGPL-3.0-or-later
import hashlib
import unittest

import support
import markup

STYLE = hashlib.sha256(support.CSS.encode()).hexdigest()


def findings(body):
    return markup.check_page(body, STYLE, "en")


class Markup(unittest.TestCase):
    def test_a_clean_page_has_no_findings(self):
        self.assertEqual(findings(support.page()), [])

    def test_changed_stylesheet(self):
        self.assertTrue(findings(support.page(css="body{margin:1px}")))

    def test_unexpected_assets_and_active_content(self):
        head = {
            "script": "<script>x()</script>",
            "script src": '<script src="/a.js"></script>',
            "upper case": "<SCRIPT>x()</SCRIPT>",
            "stylesheet link": '<link rel="stylesheet" href="/a.css">',
            "remote icon": '<link rel="icon" href="http://evil.example/i">',
            "refresh": '<meta http-equiv="refresh" content="0;url=http://evil.example/">',
            "referrer": '<meta name="referrer" content="unsafe-url">',
            "base": '<base href="http://evil.example/">',
            "second style": f"<style>{support.CSS}</style>",
            "styled style": '<style media="print">a{}</style>',
        }
        main = {
            "img": '<img src="/pixel.png">',
            "iframe": '<iframe src="/x"></iframe>',
            "handler": '<p onclick="x()">a</p>',
            "style attr": '<p style="background:url(/x)">a</p>',
            "external link": '<a href="http://evil.example/">a</a>',
            "scheme-relative": '<a href="//evil.example/">a</a>',
            "backslash": '<a href="/\\evil.example/">a</a>',
            "tab trick": '<a href="/\t/evil.example/">a</a>',
            "javascript": '<a href="javascript:x()">a</a>',
            "entity href": '<a href="&#47;&#47;evil.example">a</a>',
            "unquoted": "<a href=//evil.example>a</a>",
            "duplicate attr": '<a href="/en/" href="//evil.example">a</a>',
            "second form": '<form method="post" action="/en/login"></form>',
            "external form": '<form method="post" action="http://evil.example/"></form>',
            "get form": '<form method="get" action="/en/leave"></form>',
            "passphrase input": '<input type="password" name="passphrase">',
            "extra hidden": '<input type="hidden" name="track" value="1">',
            "formaction": '<button type="submit" formaction="//evil.example">a</button>',
            "svg use": '<svg><use href="/x.svg#a"></use></svg>',
            "comment": "<!-- <script> -->",
            "comment trick": "<!--><img src=//evil.example><!-- -->",
            "cdata": "<![CDATA[x]]>",
            "pi": "<?xml x?>",
            "stray lt": "a < b",
            "unterminated": "<img src=//evil.example",
            "nul": "a\x00b",
        }
        for name, extra in head.items():
            with self.subTest(name):
                self.assertTrue(findings(support.page(head_extra=extra)))
        for name, extra in main.items():
            with self.subTest(name):
                self.assertTrue(findings(support.page(main=extra)))

    def test_content_after_the_document(self):
        self.assertTrue(findings(support.page(tail="<p>x</p>")))

    def test_style_end_tag_variants(self):
        self.assertTrue(findings(support.page(css=support.CSS + "</style ><p>")))
        self.assertTrue(findings(support.page().replace(b"</style>", b"")))

    def test_not_utf8(self):
        self.assertTrue(findings(b"\xff" + support.page()))

    def test_findings_are_bounded_and_printable(self):
        out = findings(support.page(main='<a href="//\x1b]0;x">a</a>' * 500))
        self.assertLessEqual(len(out), markup.MAX_FINDINGS)
        self.assertTrue(all(f.isascii() and f.isprintable() and len(f) <= 200 for f in out), out[:3])


if __name__ == "__main__":
    unittest.main()
