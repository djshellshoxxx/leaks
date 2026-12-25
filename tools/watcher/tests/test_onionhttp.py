# SPDX-License-Identifier: AGPL-3.0-or-later
import contextlib
import time
import unittest
from unittest import mock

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

    def test_a_head_that_cannot_be_parsed_is_a_violation(self):
        long_head = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nX: " + b"y" * onionhttp.MAX_HEAD
        cases = {
            "obs-fold": b"HTTP/1.1 200 OK\r\nX: a\r\n b\r\nContent-Length: 0\r\n\r\n",
            "bare LF": b"HTTP/1.1 200 OK\r\nX: a\nContent-Length: 0\r\n\r\n",
            "space before colon": b"HTTP/1.1 200 OK\r\nContent-Length : 0\r\n\r\n",
            "control byte": b"HTTP/1.1 200 OK\r\nX: \x1b[2J\r\nContent-Length: 0\r\n\r\n",
            "non-ascii": b"HTTP/1.1 200 OK\r\nX: \xff\r\nContent-Length: 0\r\n\r\n",
            "old version": b"HTTP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n",
            "not http": b"SSH-2.0-x\r\n\r\n",
            "endless head": b"HTTP/1.1 200 OK\r\n" + b"X: y\r\n" * 4000,
            "long head": long_head + b"\r\n\r\n",
            "LF only": b"HTTP/1.1 200 OK\nContent-Type: text/html\n\n<script>x()</script>",
            "ended inside the head": b"HTTP/1.1 200 OK\r\n",
            "one byte": b"H",
        }
        for name, raw in cases.items():
            with self.subTest(name), serving(raw) as tor:
                with self.assertRaises(onionhttp.Violation):
                    get(tor)

    def test_a_broken_reply_is_returned_with_its_faults(self):
        start = b"HTTP/1.1 200 OK\r\n"
        length = b"Content-Length: %d\r\n\r\n"
        cases = {  # name: (raw, fault, body a client would act on)
            "no length": (start + b"\r\nhi", "Content-Length is", b"hi"),
            "two lengths": (start + b"Content-Length: 2\r\n" + length % 2 + b"hi", "Content-Length is",
                            b"hi"),
            "signed length": (start + b"Content-Length: +2\r\n\r\nhi", "Content-Length is", b"hi"),
            "huge length": (start + b"Content-Length: 999999999999\r\n\r\nhi", "Content-Length is",
                            b"hi"),
            "over the limit": (start + length % (onionhttp.MAX_BODY + 1) + b"hi", "too large", b"hi"),
            "chunked": (start + b"Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n", "Transfer-Encoding",
                        b"0\r\n\r\n"),
            "chunked and length": (start + b"Transfer-Encoding: chunked\r\n" + length % 0,
                                   "Transfer-Encoding", b""),
            "trailing bytes": (OK + b"x", "bytes after", b"hi"),
            "short body": (OK[:-1], "ended inside its body", b"h"),
        }
        for name, (raw, fault, body) in cases.items():
            with self.subTest(name), serving(raw) as tor:
                r = get(tor)
                self.assertIn(fault, "; ".join(r.faults))
                self.assertEqual(r.body, body)
        with serving(OK) as tor:
            self.assertEqual(get(tor).faults, ())

    def test_reading_stops_at_the_size_limit(self):
        raw = (b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n"
               + b"x" * (onionhttp.MAX_HEAD + onionhttp.MAX_BODY))
        with serving(raw, mode="no-close") as tor:
            start = time.monotonic()
            r = get(tor, timeout=4)
            self.assertLess(time.monotonic() - start, 3)
        self.assertIn("response is too large", r.faults)

    def test_nothing_received_could_not_be_checked(self):
        for mode in (None, "no-close"):
            with self.subTest(mode), serving(b"", mode=mode) as tor:
                with self.assertRaises(onionhttp.FetchError):
                    get(tor, timeout=0.3)

    def test_an_unclosed_complete_reply_is_returned_with_a_fault(self):
        with serving(OK, mode="no-close") as tor:
            start = time.monotonic()
            r = get(tor, timeout=0.3)
            self.assertLess(time.monotonic() - start, 2)
        self.assertEqual((r.status, r.body), (200, b"hi"))
        self.assertIn("timed out", "; ".join(r.faults))

    def test_deadline_covers_the_whole_fetch(self):
        with serving(OK, mode="drip") as tor:
            start = time.monotonic()
            with self.assertRaises(onionhttp.Violation):
                get(tor, timeout=0.3)
            self.assertLess(time.monotonic() - start, 2)

    def test_a_connection_broken_after_bytes_is_judged(self):
        def broken(*chunks):
            feed = iter(chunks)

            def recv(*args):
                chunk = next(feed)
                if isinstance(chunk, BaseException):
                    raise chunk
                return chunk

            with mock.patch.object(socks5, "connect", return_value=contextlib.nullcontext()), \
                    mock.patch.object(socks5, "send"), mock.patch.object(socks5, "recv", recv):
                return onionhttp.fetch(("127.0.0.1", 9050), support.ONION, "/en/", 1)

        r = broken(OK, ConnectionResetError())
        self.assertIn("ConnectionResetError", "; ".join(r.faults))
        with self.assertRaises(onionhttp.FetchError):
            broken(ConnectionResetError())

    def test_proxy_failure_is_a_fetch_error(self):
        with support.FakeTor(mode="refused") as tor:
            with self.assertRaises(onionhttp.FetchError):
                get(tor)


if __name__ == "__main__":
    unittest.main()
