# SPDX-License-Identifier: AGPL-3.0-or-later
import hashlib
import re
import unittest

import support
import forms
import markup

STYLE = hashlib.sha256(support.CSS.encode()).hexdigest()


def findings(body, screen="/"):
    return markup.check_page(body, STYLE, "en", screen)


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

    def test_the_released_forms_pass_on_their_own_screen_only(self):
        for screen, form in (("/new", support.NEW_FORM), ("/login", support.LOGIN_FORM)):
            body = support.page(main=form)
            with self.subTest(screen):
                self.assertEqual(findings(body, screen), [])
                for other in {"/", "/new", "/login"} - {screen}:
                    self.assertTrue(findings(body, other), other)
        self.assertEqual(findings(support.page(), "/new"), [], "a stale snapshot shows no form")

    def test_a_control_is_released_only_where_its_screen_shows_it(self):
        own = '<form method="post" action="/en/safety"></form>'
        self.assertIn("<form>", "; ".join(findings(support.page(main=own), "/safety")))
        self.assertIn("<input>", "; ".join(findings(support.page(main=support.PASSPHRASE_INPUT))))
        extra = {"for": "f-passphrase", "form": "x"}
        self.assertIsNone(forms.control("label", extra, "en", "/login"))

    def test_a_changed_form_on_new_or_login(self):
        new, login = support.NEW_FORM, support.LOGIN_FORM
        cases = {
            "new, other target": ("/new", new.replace('"/en/new"', '"//evil.example/"')),
            "new, get": ("/new", new.replace('method="post"', 'method="get"')),
            "new, free text": ("/new", new + '<input type="text" name="name">'),
            "new, other field": ("/new", new.replace('name="mode"', 'name="track"', 1)),
            "new, other mode": ("/new", new.replace('value="identified"', 'value="x"')),
            "new, channel value": ("/new", new.replace('value="c1c1"', 'value="a b"')),
            "new, formaction": ("/new", new.replace("<button ", '<button formaction="/x" ')),
            "login, other target": ("/login", login.replace('"/en/login"', '"/en/x"')),
            "login, hidden extra": ("/login", login.replace(
                "</form>", '<input type="hidden" name="track" value="1"></form>')),
            "login, autocomplete on": ("/login", login.replace('autocomplete="off"',
                                                               'autocomplete="on"')),
            "login, second field": ("/login", login + support.PASSPHRASE_INPUT),
            "login, second form": ("/login", login + login),
            "login, button value": ("/login", login.replace('value="login"', 'value="x"')),
            "login, no form": ("/login", ""),
            "login, no field": ("/login", login.replace(support.PASSPHRASE_INPUT, "")),
            "login, no button": ("/login", login.replace(support.OPEN_BUTTON, "<p>x</p>")),
        }
        for name, (screen, main) in cases.items():
            with self.subTest(name):
                self.assertTrue(findings(support.page(main=main), screen))

    def test_the_safety_page_has_a_second_leave_form(self):
        self.assertEqual(findings(support.page(main=support.SAFETY_LEAVE), "/safety"), [])
        self.assertIn("expected 2 leave form, found 1", findings(support.page(), "/safety"))

    def test_removed_landmarks(self):
        page = support.page().decode()
        for name, pattern in (("header", r"<header>.*?</header>"),
                              ("footer", r"<footer>.*?</footer>"),
                              ("main", r"</?main[^>]*>"),
                              ("leave form", r"<form .*?</form>")):
            with self.subTest(name):
                cut, n = re.subn(pattern, "", page, flags=re.S)
                self.assertTrue(n)
                self.assertIn(f"expected one {name}, found 0", findings(cut.encode()))

    def test_each_rule_reports_its_own_finding(self):
        page = support.page()
        token = b"c" * 64
        cases = {
            "doctype": (page.replace(b"<!DOCTYPE html>", b""), "doctype"),
            "no padding": (re.sub(rb"<!-- *-->", b"", page), "padding comment, found 0"),
            "two paddings": (support.page(main="<!-- --></body>"), "padding comment, found 2"),
            "button": (page.replace(b'<button type="submit">', b'<button type="reset">'),
                       "<button>"),
            "short token": (page.replace(token, b"c" * 63), "<input>"),
            "token text": (page.replace(token, b"z" * 64), "<input>"),
        }
        for name, (body, finding) in cases.items():
            with self.subTest(name):
                self.assertIn(finding, "; ".join(findings(body)))

    def assert_login_finding(self, page, finding):
        self.assertIn(finding, "; ".join(findings(page.encode(), "/login")))

    def test_a_required_element_a_browser_would_not_render(self):
        page = support.page(main=support.LOGIN_FORM).decode()
        self.assertEqual(findings(page.encode(), "/login"), [])
        field, button = support.PASSPHRASE_INPUT, support.OPEN_BUTTON

        def wrap(part, start, end):
            self.assertIn(part, page)
            return page.replace(part, start + part + end, 1)

        cases = {
            "unclosed title": (page.replace("<header>", "<title><header>"), "inside <title>"),
            "title around the style": (page.replace("<style>", "<title><style>").replace(
                "</style>", "</style></title>"), "<style> inside <title>"),
            "svg around the field": (wrap(field, "<svg>", "</svg>"), "<input> inside <svg>"),
            "svg around the button": (wrap(button, "<svg>", "</svg>"), "<button> inside <svg>"),
            "closed details": (wrap(field, "<details>", "</details>"), "passphrase field is not"),
            "hidden class": (wrap(field, '<div class="vh">', "</div>"), "passphrase field is not"),
            "script-only class": (wrap(button, '<span class="js-warning">', "</span>"),
                                  "open button is not"),
            "header in a hidden div": (wrap("<header><p>b</p></header>", '<div class="tw">',
                                            "</div>"), "header is not"),
            "main in a hidden div": (page.replace("<main ", '<div class="vh"><main ').replace(
                "</main>", "</main></div>"), "main is not"),
            "footer in details": (page.replace("<footer>", "<details><footer>").replace(
                "</footer>", "</footer></details>"), "footer is not"),
            "hidden list item": (page.replace("<li><form", '<li class="vh"><form'),
                                 "leave form is not"),
            "hidden navigation": (page.replace("<nav ", '<nav class="vh" '), "leave form is not"),
            "field outside its form": (page.replace(field, "").replace(
                "</main>", f'<div class="field">{field}</div></main>'), "passphrase field is not"),
            "class left open by the parser": (wrap(field, '<p><code class="vh"><ul></ul>',
                                                   "</code></p>"), "passphrase field is not"),
        }
        for name, (changed, finding) in cases.items():
            with self.subTest(name):
                self.assertNotEqual(changed, page)
                self.assert_login_finding(changed, finding)

    def test_the_off_screen_class_cannot_cover_the_page(self):
        # `.skip` is positioned off screen but not clipped: wide content spills back over the page.
        wall = '<p class="box">w</p>'
        link = '<a class="skip" href="#main">s</a>'
        cases = {
            "block in a skip div": (f'<div class="skip">{wall}</div>', "<div> differs"),
            "skip span": ('<span class="skip">w</span>', "<span> differs"),
            "skip svg": ('<svg class="skip" viewBox="0 0 1 1"><path d="M0"/></svg>',
                         "<svg> differs"),
            "one class of two": ('<p class="box skip">w</p>', "<p> differs"),
            "character reference": ('<div class="&#115;kip">w</div>', "<div> differs"),
            "other target": ('<a class="skip" href="/en/">s</a>', "<a> differs"),
            "second skip link": (link, "expected one skip link, found 2"),
        }
        for name, (main, finding) in cases.items():
            with self.subTest(name):
                self.assertIn(finding, "; ".join(findings(support.page(main=main))))
        page = support.page().decode()
        self.assertIn(link, page)
        held = page.replace(link, f'<a class="skip" href="#main">{wall}</a>')
        self.assertIn("<p> inside <a>", findings(held.encode()))
        moved = page.replace(link, "").replace("<h1>", link + "<h1>")
        self.assertIn("skip link is not where the release has it", findings(moved.encode()))

    def test_every_element_is_closed_in_order(self):
        cases = {
            "unclosed": ("<div>", "does not close the open element"),
            "stray end tag": ("</div>", "does not close the open element"),
            "crossed": ("<p><span></p></span>", "does not close the open element"),
            "end of a void element": ("</br>", "does not close the open element"),
            "self-closed span": ("<span/>", "self-closing <span>"),
            "self-closed title": ("<title/>", "self-closing <title>"),
            "self-closed svg": ("<svg/>", "self-closing <svg>"),
            "path outside svg": ("<path/>", "<path> outside <svg>"),
            "element in svg": ("<svg><p>x</p></svg>", "<p> inside <svg>"),
            "element in title": ("<title><p></p></title>", "<p> inside <title>"),
            "form in a form": ('<form method="post" action="/en/leave">'
                               '<form method="post" action="/en/leave"></form></form>',
                               "<form> inside a form"),
        }
        for name, (main, finding) in cases.items():
            with self.subTest(name):
                self.assertIn(finding, "; ".join(findings(support.page(main=main))))
        self.assertIn("unclosed <div>", findings(support.page(tail="<div>")))

    def test_the_released_icon_and_void_elements_pass(self):
        main = ('<p><svg class="glyph" aria-hidden="true" focusable="false" viewBox="0 0 16 16">'
                '<path d="M8 0z"/></svg>a<br>b</p><svg><path d="M0"></path></svg>')
        self.assertEqual(findings(support.page(main=main)), [])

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
