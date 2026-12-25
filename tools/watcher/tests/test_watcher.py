# SPDX-License-Identifier: AGPL-3.0-or-later
import contextlib
import io
import json
import pathlib
import tempfile
import unittest

import support
import releaselist
import watcher


class Cli(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.list = pathlib.Path(self.tmp.name, "release.json")
        self.list.write_bytes(releaselist.dump(support.release()))

    def run_cli(self, *argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            try:
                code = watcher.main(list(argv))
            except SystemExit as e:
                code = e.code
        return code, out.getvalue()

    def check(self, tor, onion=support.ONION, proxy=None, release=None, timeout="2"):
        return self.run_cli("check", "--release", str(release or self.list), "--onion", onion,
                            "--proxy", proxy or tor.proxy, "--timeout", timeout)

    def test_clean_site_passes(self):
        with support.FakeTor() as tor:
            code, out = self.check(tor, onion=f"http://{support.ONION}/")
        report = json.loads(out)
        self.assertEqual((code, report["result"]), (0, "match"))
        self.assertEqual([r["path"] for r in report["routes"]], ["/en/", "/robots.txt"])
        self.assertEqual(len(set(tor.auths)), 2, "one circuit per fetch")
        for secret in (support.COOKIE_VALUE, support.ONION, tor.auths[0][0].decode()):
            self.assertNotIn(secret, out)

    def test_divergence_is_a_mismatch(self):
        def injected(path):
            if path == "/robots.txt":
                return support.robots_response()
            return support.page_response(body=support.page(head_extra="<script>x()</script>"))

        with support.FakeTor(site=injected) as tor:
            code, out = self.check(tor)
        report = json.loads(out)
        self.assertEqual((code, report["result"]), (1, "mismatch"))
        self.assertEqual([r["result"] for r in report["routes"]], ["mismatch", "match"])

    def test_protocol_violation_is_a_mismatch(self):
        with support.FakeTor(site=lambda p: b"HTTP/1.1 200 OK\r\n\r\n") as tor:
            self.assertEqual(self.check(tor)[0], 1)

    def test_redirect_is_not_followed(self):
        raw = b"HTTP/1.1 301 Moved\r\nLocation: http://evil.example/\r\nContent-Length: 0\r\n\r\n"
        with support.FakeTor(site=lambda p: raw) as tor:
            self.assertEqual(self.check(tor)[0], 1)
        self.assertEqual(tor.connections, 2)
        self.assertEqual({c[2] for c in tor.connects}, {support.ONION})

    def test_unreachable_is_not_a_pass(self):
        with support.FakeTor(mode="refused") as tor:
            code, out = self.check(tor)
        self.assertEqual((code, json.loads(out)["result"]), (2, "not-checked"))
        with support.FakeTor() as tor:
            dead = tor.proxy
        self.assertEqual(self.check(None, proxy=dead)[0], 2)

    def test_mismatch_outranks_unchecked(self):
        def half(path):
            return b"" if path == "/robots.txt" else support.page_response(cookie=False)

        with support.FakeTor(site=half) as tor:
            code, out = self.check(tor)
        self.assertEqual(code, 1)
        self.assertEqual([r["result"] for r in json.loads(out)["routes"]],
                         ["mismatch", "not-checked"])

    def test_bad_arguments_never_connect(self):
        bad_list = pathlib.Path(self.tmp.name, "bad.json")
        bad_list.write_text("{}")
        with support.FakeTor() as tor:
            for kwargs in ({"onion": "example.org"}, {"onion": f"https://{support.ONION}"},
                           {"onion": f"http://{support.ONION}:81/"},
                           {"onion": f"http://u@{support.ONION}/"},
                           {"onion": f"http://{support.ONION}/en/"},
                           {"proxy": "localhost:9050"}, {"proxy": "192.0.2.1:9050"},
                           {"release": bad_list}, {"release": bad_list.with_name("absent")},
                           {"release": pathlib.Path(self.tmp.name)},
                           {"timeout": "0"}, {"timeout": "nan"}, {"timeout": "100000"}):
                with self.subTest(kwargs):
                    self.assertEqual(self.check(tor, **kwargs)[0], 2)
            self.assertEqual(tor.connections, 0)

    def test_generate_then_parse(self):
        out = pathlib.Path(self.tmp.name, "tree.json")
        self.assertEqual(self.run_cli("generate", "--out", str(out))[0], 0)
        releaselist.parse(out.read_bytes())
        self.assertEqual(self.run_cli("generate", "--root", self.tmp.name, "--out", str(out))[0], 2)


if __name__ == "__main__":
    unittest.main()
