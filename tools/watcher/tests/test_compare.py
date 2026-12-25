# SPDX-License-Identifier: AGPL-3.0-or-later
import unittest

import support
import compare
import markup
import onionhttp
import releaselist

RELEASE = releaselist.parse(__import__("json").dumps(support.release()).encode())
PAGE, ROBOTS = RELEASE["routes"]


def check(route, raw):
    return compare.compare(RELEASE, route, onionhttp.parse_response(raw))


def changed(name, value, base=support.PAGE_HEADERS):
    return [[n, value if n == name else v] for n, v in base]


class Compare(unittest.TestCase):
    def test_clean(self):
        self.assertEqual(check(PAGE, support.page_response()), [])
        self.assertEqual(check(ROBOTS, support.robots_response()), [])

    def test_header_differences(self):
        weak = support.CSP + "; script-src 'unsafe-inline'"
        cases = {
            "weakened CSP": changed("Content-Security-Policy", weak),
            "no CSP": [h for h in support.PAGE_HEADERS if h[0] != "Content-Security-Policy"],
            "second CSP": support.PAGE_HEADERS + [["Content-Security-Policy", "default-src *"]],
            "extra": support.PAGE_HEADERS + [["Server", "nginx"]],
            "extra link": support.PAGE_HEADERS + [["Link", "</x>; rel=preload"]],
            "name case": [["content-type", "text/html; charset=utf-8"]] + support.PAGE_HEADERS[1:],
            "order": list(reversed(support.PAGE_HEADERS)),
        }
        for name, headers in cases.items():
            with self.subTest(name):
                self.assertTrue(check(PAGE, support.page_response(headers=headers)))

    def test_header_findings_do_not_push_out_the_others(self):
        many = [[f"A{i}", "1"] for i in range(2 * markup.MAX_FINDINGS)]
        weak = changed("Content-Security-Policy", "default-src *")
        body = support.page(main="<script></script>")
        out = "; ".join(check(PAGE, support.page_response(body=body, headers=weak + many)))
        self.assertIn("unexpected element <script>", out)
        self.assertIn("header 'Content-Security-Policy' differs", out)

    def test_the_route_path_selects_the_screen(self):
        login = dict(PAGE, path="/en/login")
        response = support.page_response(body=support.page(main=support.LOGIN_FORM))
        self.assertEqual(check(login, response), [])
        self.assertTrue(check(PAGE, response))

    def test_status_redirect_is_reported_with_a_bounded_location(self):
        raw = (b"HTTP/1.1 302 Found\r\nLocation: http://evil.example/" + b"a" * 4000
               + b"\r\nContent-Length: 0\r\n\r\n")
        out = check(PAGE, raw)
        self.assertIn("not followed", " ".join(out))
        self.assertTrue(all(len(f) <= 200 for f in out))

    def test_cookie_rules(self):
        self.assertTrue(check(PAGE, support.page_response(cookie=False)))
        for value in ("id=watcher7; Path=/", f"__Host-cpre={'a' * 64}; Path=/",
                      f"__Host-cpre={'a' * 64}{support.COOKIE_ATTRS}; Domain=x"):
            headers = support.PAGE_HEADERS + [["Set-Cookie", value]]
            out = check(PAGE, support.page_response(headers=headers, cookie=False))
            self.assertTrue(out, value)
            self.assertNotIn("watcher7", " ".join(out))
        headers = support.ROBOTS_HEADERS + [["Set-Cookie", "a=b"]]
        self.assertTrue(check(ROBOTS, support.robots_response(headers=headers)))
        out = check(PAGE, support.page_response(
            headers=support.PAGE_HEADERS + [["Set-Cookie", "a=b"]]))
        self.assertTrue(out)
        self.assertNotIn(support.COOKIE_VALUE, " ".join(out))

    def test_padding_header(self):
        raw = support.page_response()
        self.assertTrue(check(PAGE, raw.replace(b"X-Pad: 000", b"X-Pad: 001")))
        self.assertTrue(check(PAGE, raw.replace(b"X-Pad: 000", b"X-Pad: 00")))
        self.assertTrue(check(PAGE, raw.replace(b"X-Pad: ", b"X-Track: ")))

    def test_body_differences(self):
        self.assertTrue(check(ROBOTS, support.robots_response(
            body=support.ROBOTS.replace(b"Disallow: /", b"Disallow: x"))))
        self.assertTrue(check(PAGE, support.page_response(body=support.page(css="a{}"))))
        longer = [[n, "65537" if n == "Content-Length" else v] for n, v in support.PAGE_HEADERS]
        out = check(PAGE, support.page_response(body=support.page() + b" ", headers=longer))
        self.assertIn("body is 65537 bytes, not 65536", out)


if __name__ == "__main__":
    unittest.main()
