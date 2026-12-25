# SPDX-License-Identifier: AGPL-3.0-or-later
"""The exchange engine, response splitting and judging, including hostile responses."""
import time
import unittest

import context  # noqa: F401
import fakes
import judge
import wire
from budget import MAX_RESPONSE, Budget, BudgetExceeded
from target import Target
from test_cases import QUICK

GET = b"GET /en/ HTTP/1.1\r\n\r\n"
WHOLE = wire.proxy_line(1) + f"GET /en/ HTTP/1.1\r\nHost: {fakes.HOST}\r\n\r\n".encode()
FAMILIES = ("unix", "tcp4")


def target(server):
    return Target.unix(server.path) if server.dir else Target.tcp(server.address)


def result(data=b"", closed=True, overflow=False):
    return wire.Result(data=data, closed=closed, elapsed=0.1, overflow=overflow)


class Split(unittest.TestCase):
    def test_one_response(self):
        got, rest = wire.parse_responses(fakes.response(500, b"abc"))
        self.assertEqual([(r.status, r.complete) for r in got], [(500, True)])
        self.assertEqual(rest, b"")

    def test_hostile_shapes(self):
        one = fakes.response(200)
        for data, count, rest_empty, complete in (
            (one + one, 2, True, True),
            (one + b"garbage", 1, False, True),
            (one[:-1], 1, True, False),
            (b"HTTP/1.1 200 X\r\n\r\nbody", 1, False, True),
            (b"HTTP/1.1 200 X\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nx", 0, False, True),
            (b"HTTP/1.1 200 X\r\nContent-Length: -1\r\n\r\n", 0, False, True),
            (b"HTTP/1.1 200 X\r\nContent-Length: " + b"9" * 5000 + b"\r\n\r\n", 0, False, True),
            (b"nonsense", 0, False, True),
            (b"HTTP/1.1 100 Continue\r\n\r\n" + one, 2, True, True),
        ):
            with self.subTest(data=data[:60]):
                got, rest = wire.parse_responses(data)
                self.assertEqual(len(got), count)
                self.assertEqual(rest == b"", rest_empty)
                self.assertEqual(all(r.complete for r in got), complete)


    def test_hostile_length_line_is_parsed_in_linear_time(self):
        data = b"HTTP/1.1 200 X\r\nContent-Length:" + b" " * 1500 + b"\rx\r\n\r\n"
        start = time.monotonic()
        got, rest = wire.parse_responses(data)
        self.assertLess(time.monotonic() - start, 1)
        self.assertEqual((got, rest), ([], data))

    def test_length_value_may_be_padded(self):
        got, rest = wire.parse_responses(b"HTTP/1.1 200 X\r\ncOnTeNt-LeNgTh: \t1 \t\r\n\r\nx")
        self.assertEqual(([r.complete for r in got], rest), ([True], b""))


class Judging(unittest.TestCase):
    def check(self, expect, res, want):
        verdict, reason = judge.judge(expect, res)
        self.assertEqual(verdict, want, reason)

    def test_verdicts(self):
        ref = judge.refused(500)
        ok = fakes.response(500)
        self.check(ref, result(ok), judge.PASS)
        self.check(ref, result(ok, closed=False), judge.FAIL)
        self.check(ref, result(ok + ok), judge.FAIL)
        self.check(ref, result(ok + b"x"), judge.FAIL)
        self.check(ref, result(ok[:-1]), judge.FAIL)
        self.check(ref, result(b""), judge.FAIL)
        self.check(ref, result(fakes.response(200)), judge.FAIL)
        self.check(ref, result(ok, overflow=True), judge.FAIL)
        self.check(ref, result(fakes.response(429)), judge.INCONCLUSIVE)
        self.check(ref, result(fakes.response(503)), judge.INCONCLUSIVE)
        self.check(ref, result(fakes.response(429) + ok), judge.FAIL)
        self.check(judge.closed_or_refused(500), result(b""), judge.PASS)
        self.check(judge.closed_or_refused(500), result(b"", closed=False), judge.FAIL)
        self.check(judge.accepted(), result(fakes.response(200)), judge.PASS)
        self.check(judge.accepted(), result(ok), judge.FAIL)

    def test_the_reason_tells_a_half_close_from_no_end_at_all(self):
        half = wire.Result(data=fakes.response(500), closed=False, elapsed=0.1, overflow=False, eof=True)
        verdict, reason = judge.judge(judge.refused(500), half)
        self.assertEqual(verdict, judge.FAIL)
        self.assertIn("not closed", reason)
        self.assertNotIn("still open after", reason)


class Exchange(unittest.TestCase):
    def test_reads_until_close(self):
        with fakes.Deny(404) as s:
            r = wire.exchange(Target.unix(s.path), Budget(), [wire.Step(GET)], 2, 0.4)
        self.assertTrue(r.closed)
        self.assertEqual(wire.parse_responses(r.data)[0][0].status, 404)

    def test_a_write_side_shutdown_is_not_a_close(self):
        for family in FAMILIES:
            with self.subTest(family=family), fakes.HalfClose(QUICK, family=family) as s:
                r = wire.exchange(target(s), Budget(), [wire.Step(WHOLE)], 2, 0.4)
                self.assertEqual((r.eof, r.closed), (True, False))
                self.assertEqual(wire.parse_responses(r.data)[0][0].status, 200)
                self.assertLess(r.elapsed, 0.4)  # up to the end of stream, not the wait for the close

    def test_a_full_close_soon_after_the_shutdown_is_a_close(self):
        # Strict releases 0.2 s after its shutdown; over TCP only a byte sent after that shows it.
        for family in FAMILIES:
            with self.subTest(family=family), fakes.Strict(QUICK, family=family) as s:
                r = wire.exchange(target(s), Budget(), [wire.Step(WHOLE)], 2, 0.6)
                self.assertEqual((r.eof, r.closed), (True, True))

    def test_run_time_bound_while_waiting_for_the_close_is_not_a_server_failure(self):
        with fakes.HalfClose(QUICK) as s, self.assertRaises(BudgetExceeded):
            wire.exchange(Target.unix(s.path), Budget(seconds=1), [wire.Step(WHOLE)], 2, 5)

    def test_oversized_response_is_cut_off(self):
        with fakes.Deny(200, b"x" * (MAX_RESPONSE + 1)) as s:
            r = wire.exchange(Target.unix(s.path), Budget(), [wire.Step(GET)], 5, 0.4)
        self.assertTrue(r.overflow)
        self.assertLessEqual(len(r.data), MAX_RESPONSE + 65536)

    def test_deadline_leaves_connection_open(self):
        with fakes.Lax() as s:
            r = wire.exchange(Target.unix(s.path), Budget(), [wire.Step(b"GET ")], 0.3, 0.4)
        self.assertFalse(r.closed)
        self.assertGreaterEqual(r.elapsed, 0.3)
        self.assertLess(r.elapsed, 2)

    def test_run_time_bound_is_not_a_server_failure(self):
        with fakes.Lax() as s, self.assertRaises(BudgetExceeded):
            wire.exchange(Target.unix(s.path), Budget(seconds=0.3), [wire.Step(b"GET ")], 10, 0.4)

    def test_byte_bound(self):
        with fakes.Lax() as s, self.assertRaises(BudgetExceeded):
            wire.exchange(Target.unix(s.path), Budget(bytes_sent=4), [wire.Step(GET)], 1, 0.4)

    def test_second_request_waits_for_the_first_response(self):
        with fakes.Lax() as s:
            r = wire.exchange(Target.unix(s.path), Budget(), [wire.Step(GET), wire.Step(GET, after_response=True)], 0.5, 0.4)
        self.assertEqual(len(wire.parse_responses(r.data)[0]), 2)

    def test_proxy_line_is_what_the_server_accepts(self):
        for circuit in (0, 1, 0x10000, 0xFFFFFFFF):
            line = wire.proxy_line(circuit)
            self.assertRegex(line, fakes.PROXY_RE)
            self.assertLessEqual(len(line), 107)
        self.assertEqual(wire.proxy_line(0x29A), b"PROXY TCP6 fc00:dead:beef:4dad::0:29a ::1 666 80\r\n")


if __name__ == "__main__":
    unittest.main()
