# SPDX-License-Identifier: AGPL-3.0-or-later
"""ST-101 slow-request driver. Each case waits for a documented server deadline
(07 §11) and fails if the connection outlives it by more than the margin."""
import select
import time

import judge
import wire
from budget import BudgetExceeded
from case import CARRIER_BODY, Case, get, post_head

CUT_OFF = judge.closed_or_refused(500)
PARTIAL_HEAD = b"GET /en/ HTTP/1.1\r\nX-Slow: "


def _drip(data, interval, deadline):
    """`data` one byte at a time, for longer than `deadline` if `data` lasts."""
    count = min(len(data), int(deadline / interval) + 2)
    return [wire.Step(data[i:i + 1], interval) for i in range(count)]


def _slow(case_id, basis, build, limit):
    def run(env):
        deadline = limit(env.limits) + env.limits.margin
        return judge.judge(CUT_OFF, env.exchange(build(env, deadline), deadline))

    return Case(case_id, "ST-101", basis, run, slow=True)


def _head_drip(env, deadline):
    return [wire.Step(env.proxy() + PARTIAL_HEAD),
            *_drip(b"a" * 1000, env.limits.header_timeout / 5, deadline)]


def _body_stall(env, deadline):
    return [wire.Step(env.proxy() + post_head(env) + CARRIER_BODY[:5])]


def _body_trickle(env, deadline):
    return [wire.Step(env.proxy() + post_head(env, length=1000)),
            *_drip(b"a" * 999, env.limits.body_idle / 3, deadline)]


def _wait_hangups(env, socks, seconds):
    """Wait, reading nothing, for the server to close each socket; the number still open."""
    if env.budget.remaining() < seconds:
        clipped, seconds = True, env.budget.remaining()
    else:
        clipped = False
    with select.epoll() as poller:
        for sock in socks:
            poller.register(sock.fileno(), select.EPOLLRDHUP | select.EPOLLHUP)
        open_count, end = len(socks), time.monotonic() + seconds
        while open_count and (left := end - time.monotonic()) > 0:
            for fd, _ in poller.poll(left):
                poller.unregister(fd)
                open_count -= 1
    if open_count and clipped:
        raise BudgetExceeded("run time bound reached")
    return open_count


def _send(env, sock, data):
    env.budget.add_sent(len(data))
    sock.settimeout(env.limits.response)
    try:
        sock.sendall(data)
    except OSError:
        pass  # closed already: the wait below sees it


def _slow_read(env):
    """Send a whole request and read nothing: the server must still finish and close."""
    deadline = env.limits.write_timeout + env.limits.margin
    with env.connect() as sock:
        _send(env, sock, env.proxy() + get(env))
        if _wait_hangups(env, [sock], deadline):
            return judge.FAIL, f"not closed after {deadline:.0f} s with nothing read"
        return judge.judge(judge.accepted(), wire.drive(sock, env.budget, [], env.limits.response))


def _hold(env):
    """`env.hold` unfinished heads at once: others are still served, and all are cut off."""
    deadline = env.limits.header_timeout + env.limits.margin
    socks = []
    try:
        for _ in range(env.hold):
            socks.append(env.connect())
            _send(env, socks[-1], env.proxy() + PARTIAL_HEAD)
        start = time.monotonic()
        control = env.exchange([wire.Step(env.proxy() + get(env))], env.limits.response)
        verdict, reason = judge.judge(judge.accepted(), control)
        still_open = _wait_hangups(env, socks, max(0, start + deadline - time.monotonic()))
    finally:
        for sock in socks:
            sock.close()
    if still_open:
        return judge.FAIL, f"{still_open} of {env.hold} held connections not closed after {deadline:.0f} s"
    if verdict != judge.PASS:
        return verdict, f"while {env.hold} connections were held: {reason}"
    return judge.PASS, f"served while {env.hold} connections were held; all closed"


CASES = [
    _slow("slow-silent", "07 §11: header read 10 s", lambda env, d: [], lambda lim: lim.header_timeout),
    _slow("slow-after-proxy", "07 §11: header read 10 s", lambda env, d: [wire.Step(env.proxy())],
          lambda lim: lim.header_timeout),
    _slow("slow-proxy-line", "server.rs: PROXY line inside the header timeout",
          lambda env, d: _drip(env.proxy(), env.limits.header_timeout / 5, d), lambda lim: lim.header_timeout),
    _slow("slow-head", "07 §11: header read 10 s", _head_drip, lambda lim: lim.header_timeout),
    _slow("slow-body-stall", "07 §11: body idle 60 s", _body_stall, lambda lim: lim.body_idle),
    _slow("slow-body-trickle", "limits.rs: urlencoded body 120 s in total", _body_trickle,
          lambda lim: lim.form_total),
    Case("slow-read", "ST-101", "07 §11 write deadline; server.rs closes after one response", _slow_read,
         slow=True),
    Case("slow-hold", "ST-101", "07 §11: 512 connections, header read 10 s", _hold, slow=True),
]
