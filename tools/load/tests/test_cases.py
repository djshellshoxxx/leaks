# SPDX-License-Identifier: AGPL-3.0-or-later
"""Every case is shown to pass against the strict fake and to fail against a bad one."""
import dataclasses
import re
import socket
import time
import unittest

import context
import cases
import fakes
import judge
from budget import Budget
from limits import Limits
from target import Target

QUICK = Limits(header_timeout=0.5, body_idle=0.5, form_total=1.5, write_timeout=0.5, response=0.8, margin=0.4)
CONTROLS = ("control-get", "control-post")


def run(case, server, **kw):
    env = cases.Env(Target.unix(server.path), Budget(), fakes.HOST, kw.pop("limits", QUICK), **kw)
    return case.run(env)


class AllCases(unittest.TestCase):
    def test_ids_are_unique_and_referenced(self):
        ids = [c.id for c in cases.ALL]
        self.assertEqual(len(ids), len(set(ids)))
        for c in cases.ALL:
            self.assertRegex(c.id, r"^[a-z0-9-]+$")
            self.assertIn(c.ref, ("control", "ST-075", "ST-101"))
            self.assertTrue(c.basis, c.id)

    def test_every_case_passes_against_the_strict_fake(self):
        with fakes.Strict(QUICK) as server:
            for case in cases.ALL:
                with self.subTest(case=case.id):
                    verdict, reason = run(case, server)
                    self.assertEqual(verdict, judge.PASS, reason)

    def test_every_hostile_case_fails_against_the_lax_fake(self):
        with fakes.Lax() as server:
            for case in cases.ALL:
                if case.id in CONTROLS:
                    continue
                with self.subTest(case=case.id):
                    verdict, reason = run(case, server)
                    self.assertEqual(verdict, judge.FAIL, reason)

    def test_a_server_that_ignores_content_encoding_is_seen(self):
        with fakes.IgnoresEncoding(QUICK) as server:
            self.assertEqual(run(cases.by_id("control-post"), server)[0], judge.PASS)
            verdict, reason = run(cases.by_id("body-encoding-plain"), server)
        self.assertEqual(verdict, judge.FAIL, reason)

    def test_a_server_that_decompresses_request_bodies_is_seen(self):
        with fakes.Inflates(QUICK) as server:
            self.assertEqual(run(cases.by_id("control-post"), server)[0], judge.PASS)
            verdict, reason = run(cases.by_id("body-encoding-gzip"), server)
        self.assertEqual(verdict, judge.FAIL, reason)

    def test_status_and_response_count_are_checked_against_a_server_that_closes(self):
        with fakes.LaxClosing() as server:
            for case in cases.ALL:
                if case.id in CONTROLS or case.slow:
                    continue
                with self.subTest(case=case.id):
                    verdict, reason = run(case, server)
                    self.assertEqual(verdict, judge.FAIL, reason)

    def test_a_close_before_the_deadline_is_not_a_pass(self):
        with fakes.Drops(QUICK) as server:
            for case_id in ("slow-silent", "slow-after-proxy", "slow-proxy-line", "slow-head", "slow-hold"):
                with self.subTest(case=case_id):
                    verdict, reason = run(cases.by_id(case_id), server)
                    self.assertEqual(verdict, judge.INCONCLUSIVE, reason)
        with fakes.LaxClosing() as server:
            for case_id in ("slow-body-stall", "slow-body-trickle"):
                with self.subTest(case=case_id):
                    verdict, reason = run(cases.by_id(case_id), server)
                    self.assertNotEqual(verdict, judge.PASS, reason)

    def test_hold_needs_the_connections_held_while_others_are_served(self):
        class ShortHeadTimeout(fakes.Strict):
            def serve(self, conn):
                if b"\r\n\r\n" not in conn.recv(65536, socket.MSG_PEEK):
                    time.sleep(0.05)
                    return
                time.sleep(0.15)  # the control is answered only after the held ones are gone
                super().serve(conn)

        with ShortHeadTimeout(QUICK) as server:
            verdict, reason = run(cases.by_id("slow-hold"), server, hold=4)
        self.assertEqual(verdict, judge.INCONCLUSIVE, reason)
        self.assertIn("0 of 4", reason)

    def test_every_case_fails_against_a_server_that_only_shuts_its_write_side(self):
        with fakes.HalfClose(QUICK) as server:
            for case in cases.ALL:
                with self.subTest(case=case.id):
                    verdict, reason = run(case, server, hold=4)
                    self.assertEqual(verdict, judge.FAIL, reason)

    def test_hold_needs_the_held_connections_released(self):
        class KeepsUnanswered(fakes.HalfClose):
            def keeps(self, answered):
                return not answered

        with KeepsUnanswered(QUICK) as server:
            self.assertEqual(run(cases.by_id("control-get"), server)[0], judge.PASS)
            verdict, reason = run(cases.by_id("slow-hold"), server, hold=4)
        self.assertEqual(verdict, judge.FAIL, reason)
        self.assertIn("4 of 4 held", reason)

    def test_each_duplicate_refusal_has_a_case_that_sees_it_missing(self):
        repeats_fetch_site = {"unique_fields": fakes.UNIQUE - {b"sec-fetch-site"}}
        repeats_pre_cookie = {"unique_cookies": (b"__Host-cs=",)}
        for case_id, fault in (("fetch-site-twice", repeats_fetch_site), ("pre-cookie-twice", repeats_pre_cookie)):
            with self.subTest(case=case_id), type("Tolerant", (fakes.Strict,), fault)(QUICK) as server:
                verdict, reason = run(cases.by_id(case_id), server)
                self.assertEqual(verdict, judge.FAIL, reason)
                self.assertIn("status 200", reason)

    def test_controls_fail_against_a_server_that_refuses_everything(self):
        with fakes.Deny() as server:
            for case in cases.ALL:
                if case.id in CONTROLS:
                    with self.subTest(case=case.id):
                        self.assertEqual(run(case, server)[0], judge.FAIL)

    def test_hold_fails_when_held_connections_starve_the_service(self):
        with fakes.Strict(QUICK, capacity=4) as server:
            verdict, reason = run(cases.by_id("slow-hold"), server, hold=8)
        self.assertEqual(verdict, judge.FAIL, reason)

    def test_hold_is_bounded(self):
        with fakes.Deny() as server:
            for hold in (0, -1, 1025):
                with self.subTest(hold=hold), self.assertRaises(ValueError):
                    run(cases.by_id("slow-hold"), server, hold=hold)

    def test_loopback_tcp_target(self):
        with fakes.Strict(QUICK, family="tcp4") as server:
            env = cases.Env(Target.tcp(server.address), Budget(), fakes.HOST, QUICK)
            for case_id in ("control-get", "slow-read", "pipeline-get-get"):
                self.assertEqual(cases.by_id(case_id).run(env)[0], judge.PASS, case_id)

    def test_host_header_cannot_inject(self):
        with fakes.Deny() as server:
            for host in ("a\r\nX: 1", "a b", "", "é.onion", "a" * 300):
                with self.subTest(host=host[:20]), self.assertRaises(ValueError):
                    cases.Env(Target.unix(server.path), Budget(), host, QUICK)


class Documented(unittest.TestCase):
    def test_limits_match_the_server_source(self):
        src = (context.REPO / "crates/candor-intake-web/src/limits.rs").read_text()

        def rust(name):
            expr = re.search(rf"pub const {name}: \w+ = (?:Duration::from_secs\()?([0-9_* ]+)\)?;", src).group(1)
            value = 1
            for factor in expr.split("*"):
                value *= int(factor)
            return value

        want = Limits()
        for field, name in (
            ("header_timeout", "HEADER_TIMEOUT"), ("body_idle", "BODY_IDLE_TIMEOUT"),
            ("form_total", "FORM_TOTAL_TIMEOUT"), ("write_timeout", "WRITE_TIMEOUT"),
            ("head_max", "MAX_HEAD_BYTES"), ("max_headers", "MAX_HEADERS"),
            ("request_line_max", "MAX_REQUEST_LINE"), ("form_body_max", "MAX_FORM_BODY"),
        ):
            with self.subTest(name=name):
                self.assertEqual(getattr(want, field), rust(name))

    def test_timing_limits_must_be_positive(self):
        for field in ("header_timeout", "body_idle", "form_total", "write_timeout", "response", "margin"):
            with self.subTest(field=field), self.assertRaises(ValueError):
                dataclasses.replace(Limits(), **{field: 0})


if __name__ == "__main__":
    unittest.main()
