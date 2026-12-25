# SPDX-License-Identifier: AGPL-3.0-or-later
"""Bounds on connections, bytes and run time."""
import unittest

import context  # noqa: F401
import budget as b


class Bounds(unittest.TestCase):
    def test_connections(self):
        bud = b.Budget(connections=2)
        bud.take_connection()
        bud.take_connection()
        with self.assertRaises(b.BudgetExceeded):
            bud.take_connection()

    def test_bytes(self):
        bud = b.Budget(bytes_sent=10, bytes_received=10)
        bud.add_sent(10)
        with self.assertRaises(b.BudgetExceeded):
            bud.add_sent(1)
        bud.add_received(10)
        with self.assertRaises(b.BudgetExceeded):
            bud.add_received(1)

    def test_run_time(self):
        now = [100.0]
        bud = b.Budget(seconds=5, clock=lambda: now[0])
        self.assertEqual(bud.remaining(), 5)
        now[0] = 105.0
        self.assertEqual(bud.remaining(), 0)
        with self.assertRaises(b.BudgetExceeded):
            bud.take_connection()

    def test_hard_caps_cannot_be_raised(self):
        for kw in (
            {"connections": b.HARD_CONNECTIONS + 1}, {"bytes_sent": b.HARD_BYTES_SENT + 1},
            {"bytes_received": b.HARD_BYTES_RECEIVED + 1}, {"seconds": b.HARD_SECONDS + 1},
            {"connections": 0}, {"seconds": 0}, {"seconds": float("nan")}, {"seconds": float("inf")},
        ):
            with self.subTest(kw=kw), self.assertRaises(ValueError):
                b.Budget(**kw)


if __name__ == "__main__":
    unittest.main()
