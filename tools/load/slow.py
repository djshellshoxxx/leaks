# SPDX-License-Identifier: AGPL-3.0-or-later
"""ST-101 slow-request driver. Each case waits for a documented server deadline
(07 §11) and fails if the connection outlives it by more than the margin. A close
well before the deadline is INCONCLUSIVE: the deadline was not seen at work.
`slow-read` is the exception, as the server closes after its one response."""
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


def _earliest(limit, margin):
    """The earliest close, in seconds, still taken as the deadline `limit` at work."""
    return max(limit - margin, limit / 2)


def _slow(case_id, basis, build, limit):
    def run(env):
        seconds = limit(env.limits)
        deadline = seconds + env.limits.margin
        result = env.exchange(build(env, deadline), deadline)
        verdict, reason = judge.judge(CUT_OFF, result)
        if verdict == judge.PASS and result.elapsed < _earliest(seconds, env.limits.margin):
            return judge.INCONCLUSIVE, f"{reason}: before the {seconds:g} s deadline, which was not exercised"
        return verdict, reason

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
    """Wait up to `seconds`, reading nothing, for the server to end each stream. Gives
    the time each end was seen; a socket that is not in the result has none. An end may
    be a write-side shutdown only: `wire.still_open` tells whether it was a close."""
    if env.budget.remaining() < seconds:
        clipped, seconds = True, env.budget.remaining()
    else:
        clipped = False
    seen = {}
    with select.epoll() as poller:
        waiting = {sock.fileno(): sock for sock in socks}
        for fd in waiting:
            poller.register(fd, select.EPOLLRDHUP | select.EPOLLHUP)
        end = time.monotonic() + seconds
        while waiting:  # polls at least once, also with no time left
            left = max(0, end - time.monotonic())
            for fd, _ in poller.poll(left, len(socks)):
                poller.unregister(fd)
                seen[waiting.pop(fd)] = time.monotonic()
            if not left:
                break
    if waiting and clipped:
        raise BudgetExceeded("run time bound reached")
    return seen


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
        if sock not in _wait_hangups(env, [sock], deadline):
            return judge.FAIL, f"not closed after {deadline:.0f} s with nothing read"
        return judge.judge(judge.accepted(), env.drive(sock, [], env.limits.response))


def _hold(env):
    """`env.hold` unfinished heads at once: others are still served, and all are cut off."""
    deadline = env.limits.header_timeout + env.limits.margin
    opened = {}
    try:
        for _ in range(env.hold):
            since = time.monotonic()
            sock = env.connect()
            opened[sock] = since
            _send(env, sock, env.proxy() + PARTIAL_HEAD)
        start = time.monotonic()
        control = env.exchange([wire.Step(env.proxy() + get(env))], env.limits.response)
        verdict, reason = judge.judge(judge.accepted(), control)
        gone = _wait_hangups(env, list(opened), 0)
        held = env.hold - len(gone)
        rest = [sock for sock in opened if sock not in gone]
        gone |= _wait_hangups(env, rest, max(0, start + deadline - time.monotonic()))
        first = min((at - opened[sock] for sock, at in gone.items()), default=deadline)
        unreleased = len(wire.still_open(list(gone), env.budget, env.limits.margin))
    finally:
        for sock in opened:
            sock.close()
    unended = env.hold - len(gone)
    if unended:
        return judge.FAIL, f"{unended} of {env.hold} held connections not closed after {deadline:.0f} s"
    if unreleased:
        return judge.FAIL, f"{unreleased} of {env.hold} held connections only shut down, not closed"
    if verdict != judge.PASS:
        return verdict, f"while {env.hold} connections were held: {reason}"
    if held < env.hold:
        return judge.INCONCLUSIVE, f"only {held} of {env.hold} connections were still held when another was served"
    if first < _earliest(env.limits.header_timeout, env.limits.margin):
        return judge.INCONCLUSIVE, f"a held connection was closed after {first:.1f} s, before the header deadline"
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
