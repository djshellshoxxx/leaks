# SPDX-License-Identifier: AGPL-3.0-or-later
"""Bounds for one run: connections, bytes and time. Defaults can be lowered or raised
up to the hard caps, never beyond."""
import math
import time

HARD_CONNECTIONS = 4096
HARD_CONCURRENT = 1024  # connections held open at once
HARD_BYTES_SENT = 16 << 20
HARD_BYTES_RECEIVED = 256 << 20
HARD_SECONDS = 900
MAX_RESPONSE = 256 << 10  # per connection; the largest page is 2 KiB head + 128 KiB (11 §5.4)


class BudgetExceeded(Exception):
    """A bound of this run was reached: what follows was not checked."""


class Budget:
    def __init__(self, connections=512, bytes_sent=4 << 20, bytes_received=64 << 20, seconds=600,
                 clock=time.monotonic):
        for name, value, cap in (
            ("connections", connections, HARD_CONNECTIONS), ("bytes sent", bytes_sent, HARD_BYTES_SENT),
            ("bytes received", bytes_received, HARD_BYTES_RECEIVED), ("seconds", seconds, HARD_SECONDS),
        ):
            if not math.isfinite(value) or not 0 < value <= cap:
                raise ValueError(f"bound on {name} must be in (0, {cap}]")
        self._left = {"connection": connections, "sent-byte": bytes_sent, "received-byte": bytes_received}
        self._clock = clock
        self._end = clock() + seconds

    def remaining(self):
        return max(0, self._end - self._clock())

    def _take(self, name, count):
        if not self.remaining():
            raise BudgetExceeded("run time bound reached")
        if count > self._left[name]:
            raise BudgetExceeded(f"{name} bound reached")
        self._left[name] -= count

    def take_connection(self):
        self._take("connection", 1)

    def add_sent(self, count):
        self._take("sent-byte", count)

    def add_received(self, count):
        self._take("received-byte", count)
