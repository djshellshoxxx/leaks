# SPDX-License-Identifier: AGPL-3.0-or-later
"""What a case is, what it runs with, and the request shapes cases share."""
import itertools
import re
import secrets
from collections.abc import Callable
from dataclasses import dataclass

import judge
import wire
from budget import HARD_CONCURRENT

HOST_RE = re.compile(r"[A-Za-z0-9.-]{1,255}")
# The POST carrier: Leave with a session cookie that names no session answers 200,
# changes no state and needs no token (SPEC-NOTES decision 5, AUD-RM2-WEB-03).
CARRIER_COOKIE = "__Host-cs=" + "a" * 64
CARRIER_BODY = b"csrf=" + b"0" * 64


class Env:
    def __init__(self, target, budget, host, limits, hold=32):
        if not HOST_RE.fullmatch(host):
            raise ValueError("--host must be the onion host name the server is configured with")
        if not 0 < hold <= HARD_CONCURRENT:
            raise ValueError(f"hold must be in [1, {HARD_CONCURRENT}]")
        self.target, self.budget, self.host, self.limits, self.hold = target, budget, host, limits, hold
        # A new circuit id per connection, so per-circuit rate limits do not answer for the parser.
        self._circuits = itertools.count(secrets.randbits(30))

    def proxy(self):
        return wire.proxy_line(next(self._circuits))

    def connect(self):
        self.budget.take_connection()
        return self.target.connect(max(0.1, min(self.limits.response, self.budget.remaining())))

    def exchange(self, steps, deadline):
        return wire.exchange(self.target, self.budget, steps, deadline, self.limits.margin)

    def drive(self, sock, steps, deadline):
        """`wire.drive` on a socket the case opened itself."""
        return wire.drive(sock, self.budget, steps, deadline, self.limits.margin)


@dataclass(frozen=True)
class Case:
    id: str
    ref: str  # "ST-075", "ST-101" or "control"
    basis: str  # where the expected outcome comes from
    run: Callable  # Env -> (verdict, reason)
    slow: bool = False  # waits for a server deadline


def head(*lines):
    """Lines (str or bytes) joined with CRLF and closed with the blank line."""
    return b"".join(line.encode("latin-1") if isinstance(line, str) else line for line in
                    itertools.chain.from_iterable((line, b"\r\n") for line in lines)) + b"\r\n"


def get(env, *extra, target="/en/", host=True):
    return head(f"GET {target} HTTP/1.1", *([f"Host: {env.host}"] if host else []), *extra)


def post_head(env, *extra, length=len(CARRIER_BODY)):
    """Head of the POST carrier; `length=None` leaves Content-Length out."""
    return head(
        "POST /en/leave HTTP/1.1", f"Host: {env.host}", f"Cookie: {CARRIER_COOKIE}",
        "Content-Type: application/x-www-form-urlencoded",
        *([] if length is None else [f"Content-Length: {length}"]), *extra)


def scripted(case_id, ref, basis, expect, build, deadline=lambda lim: lim.response, slow=False):
    """A case that is one connection: `build(env)` gives the bytes or the steps; the
    PROXY line goes in the same write as the first of them."""
    def run(env):
        steps = build(env)
        steps = [wire.Step(steps)] if isinstance(steps, bytes) else steps
        first = wire.Step(env.proxy() + steps[0].data, steps[0].delay, steps[0].after_response)
        return judge.judge(expect, env.exchange([first, *steps[1:]], deadline(env.limits)))

    return Case(case_id, ref, basis, run, slow)
