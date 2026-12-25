# SPDX-License-Identifier: AGPL-3.0-or-later
import time
import unittest

import support
import onionhttp
import socks5


def get(tor, path="/en/", timeout=2.0):
    return onionhttp.fetch(socks5.parse_proxy(tor.proxy), support.ONION, path, timeout)


def serving(raw, **kw):
    return support.FakeTor(site=lambda path: raw, **kw)


OK = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi"


class Fetch(unittest.TestCase):
    def test_reads_status_headers_and_body(self):
        with serving(OK) as tor:
            r = get(tor)
        self.assertEqual((r.status_line, r.status, r.body), ("HTTP/1.1 200 OK", 200, b"hi"))
        self.assertEqual(r.headers, [("Content-Length", "2")])
        self.assertEqual(r.head_bytes, len(OK) - 2)

    def test_request_is_a_plain_anonymous_get(self):
        with serving(OK) as tor:
            get(tor, "/en/safety")
        self.assertEqual(tor.requests, [
            f"GET /en/safety HTTP/1.1\r\nHost: {support.ONION}\r\nConnection: close\r\n\r\n".encode()])

    def test_redirect_is_returned_not_followed(self):
        raw = b"HTTP/1.1 302 Found\r\nLocation: http://evil.example/\r\nContent-Length: 0\r\n\r\n"
        with serving(raw) as tor:
            self.assertEqual(get(tor).status, 302)
        self.assertEqual(tor.connections, 1)

    def test_path_cannot_inject_into_the_request(self):
        with serving(OK) as tor:
            for bad in ("en", "//evil", "/a b", "/a\r\nX: y", "/a?x=1", "http://x/", ""):
                with self.subTest(bad), self.assertRaises(ValueError):
                    get(tor, bad)
        self.assertEqual(tor.connections, 0)

    def test_malformed_or_oversized_responses_are_violations(self):
        big = b"x" * (onionhttp.MAX_BODY + 1)
        cases = {
            "no length": b"HTTP/1.1 200 OK\r\n\r\nhi",
            "chunked": b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
            "chunked and length": b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n",
            "two lengths": b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\nhi",
            "signed length": b"HTTP/1.1 200 OK\r\nContent-Length: +2\r\n\r\nhi",
            "huge length": b"HTTP/1.1 200 OK\r\nContent-Length: 999999999999\r\n\r\nhi",
            "trailing bytes": OK + b"x",
            "obs-fold": b"HTTP/1.1 200 OK\r\nX: a\r\n b\r\nContent-Length: 0\r\n\r\n",
            "bare LF": b"HTTP/1.1 200 OK\r\nX: a\nContent-Length: 0\r\n\r\n",
            "space before colon": b"HTTP/1.1 200 OK\r\nContent-Length : 0\r\n\r\n",
            "control byte": b"HTTP/1.1 200 OK\r\nX: \x1b[2J\r\nContent-Length: 0\r\n\r\n",
            "non-ascii": b"HTTP/1.1 200 OK\r\nX: \xff\r\nContent-Length: 0\r\n\r\n",
            "old version": b"HTTP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n",
            "not http": b"SSH-2.0-x\r\n\r\n",
            "endless head": b"HTTP/1.1 200 OK\r\n" + b"X: y\r\n" * 4000,
            "endless body": b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n" + big,
        }
        for name, raw in cases.items():
            with self.subTest(name), serving(raw) as tor:
                with self.assertRaises(onionhttp.Violation):
                    get(tor)

    def test_cut_off_responses_could_not_be_checked(self):
        for raw in (b"", b"HTTP/1.1 200 OK\r\n", OK[:-1]):
            with self.subTest(raw), serving(raw) as tor:
                with self.assertRaises(onionhttp.FetchError):
                    get(tor)

    def test_deadline_covers_the_whole_fetch(self):
        for mode in ("drip", "no-close"):
            with self.subTest(mode), serving(OK, mode=mode) as tor:
                start = time.monotonic()
                with self.assertRaises(onionhttp.FetchError):
                    get(tor, timeout=0.3)
                self.assertLess(time.monotonic() - start, 2)

    def test_proxy_failure_is_a_fetch_error(self):
        with support.FakeTor(mode="refused") as tor:
            with self.assertRaises(onionhttp.FetchError):
                get(tor)


if __name__ == "__main__":
    unittest.main()
