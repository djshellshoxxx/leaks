# SPDX-License-Identifier: AGPL-3.0-or-later
"""Command line: exit codes 0 pass, 1 a case failed, 2 could not check."""
import contextlib
import io
import os
import unittest

import context  # noqa: F401
import fakes
import harness
from test_cases import QUICK


def cli(*argv):
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
        try:
            code = harness.main(list(argv), limits=QUICK)
        except SystemExit as e:
            code = e.code
    return code, out.getvalue()


ONLY = ("--only", "te-chunked-get", "--only", "slow-head")


class Cli(unittest.TestCase):
    def test_pass(self):
        with fakes.Strict(QUICK) as s:
            code, out = cli("--unix", s.path, "--host", fakes.HOST, *ONLY)
        self.assertEqual(code, 0, out)
        for case_id in ("control-get", "control-post", "te-chunked-get", "slow-head", "control-after"):
            self.assertRegex(out, rf"PASS +{case_id}\b")
        self.assertNotIn(fakes.HOST, out)

    def test_skip_slow(self):
        with fakes.Strict(QUICK) as s:
            code, out = cli("--unix", s.path, "--host", fakes.HOST, "--skip-slow")
        self.assertEqual(code, 0, out)
        self.assertNotIn("slow-", out.replace("pipeline-after-body-slow", ""))
        self.assertRegex(out, r"NOT RUN: \d+ slow cases")

    def test_skip_slow_cannot_silently_drop_a_chosen_case(self):
        with fakes.Strict(QUICK) as s:
            code, out = cli("--unix", s.path, "--host", fakes.HOST, "--only", "slow-head", "--skip-slow")
            self.assertEqual(s.accepted, 0)
        self.assertEqual(code, 2, out)

    def test_failure(self):
        class Half(fakes.Strict):
            def _check(self, head):
                if b"chunked" in head:
                    return (200, b"GET", b"/en/", 0)
                return super()._check(head)

        with Half(QUICK) as s:
            code, out = cli("--unix", s.path, "--host", fakes.HOST, "--only", "te-tab")
        self.assertEqual(code, 1, out)
        self.assertRegex(out, r"FAIL +te-tab\b")

    def test_socket_gone_mid_run_keeps_the_failures(self):
        class Dies(fakes.Strict):
            """Tolerates chunked, then removes its socket, as a server that died would."""

            def _check(self, head):
                if b"chunked" in head:
                    return (200, b"GET", b"/en/", 0)
                if b"X-A : b" in head:
                    os.unlink(self.path)
                return super()._check(head)

        ids = ("te-tab", "name-space-colon", "value-nul")
        with Dies(QUICK) as s:
            code, out = cli("--unix", s.path, "--host", fakes.HOST, *(a for i in ids for a in ("--only", i)))
        self.assertEqual(code, 1, out)
        self.assertRegex(out, r"FAIL +te-tab\b")
        self.assertRegex(out, r"ERROR +value-nul\b")
        self.assertRegex(out, r"FAIL +control-after\b")
        self.assertIn("3 cases and control-after", out)

    def test_control_failure_means_nothing_was_tested(self):
        with fakes.Strict(QUICK) as s:
            code, out = cli("--unix", s.path, "--host", "b" * 56 + ".onion", *ONLY)
            self.assertEqual(s.accepted, 1)
        self.assertEqual(code, 2, out)
        self.assertNotIn("te-chunked-get", out)

    def test_busy_is_inconclusive(self):
        with fakes.Deny(429) as s:
            self.assertEqual(cli("--unix", s.path, "--host", fakes.HOST, *ONLY)[0], 2)

    def test_budget_exhaustion_is_could_not_check(self):
        with fakes.Strict(QUICK) as s:
            code, out = cli("--unix", s.path, "--host", fakes.HOST, "--max-connections", "3", *ONLY)
        self.assertEqual(code, 2, out)
        self.assertIn("connection bound", out)

    def test_refused_targets(self):
        for argv in (
            ("--tcp", "192.0.2.1:80"), ("--tcp", "localhost:80"), ("--unix", "/etc/hostname"),
            ("--unix", "/nonexistent"), (), ("--tcp", "127.0.0.1:1", "--unix", "/x"),
        ):
            with self.subTest(argv=argv):
                self.assertEqual(cli(*argv, "--host", fakes.HOST)[0], 2)

    def test_unreachable(self):
        with fakes.Deny() as s:
            path = s.path
            s.sock.close()
            code, out = cli("--unix", path, "--host", fakes.HOST)
        self.assertEqual(code, 2, out)

    def test_bad_arguments(self):
        with fakes.Deny() as s:
            for extra in (("--only", "no-such-case"), ("--hold", "0"), ("--hold", "5000"), ("--max-seconds", "99999")):
                with self.subTest(extra=extra):
                    self.assertEqual(cli("--unix", s.path, "--host", fakes.HOST, *extra)[0], 2)
            self.assertEqual(s.accepted, 0)

    def test_list_needs_no_target(self):
        code, out = cli("--list")
        self.assertEqual(code, 0)
        self.assertIn("slow-body-trickle", out)


if __name__ == "__main__":
    unittest.main()
