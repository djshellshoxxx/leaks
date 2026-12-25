# SPDX-License-Identifier: AGPL-3.0-or-later
"""Expected outcomes and verdicts. Every outcome requires the server to close the
connection (both directions), with at most one complete response and nothing after
it (07 §5.1)."""
from dataclasses import dataclass

import wire

PASS, FAIL, INCONCLUSIVE = "PASS", "FAIL", "INCONCLUSIVE"
BUSY = (429, 503)  # limit pages (07 §11): the case was not really tried


@dataclass(frozen=True)
class Expect:
    statuses: frozenset
    silent: bool = False  # closing without any response is also right


def accepted():
    return Expect(frozenset({200}))


def refused(*statuses):
    return Expect(frozenset(statuses))


def closed_or_refused(*statuses):
    return Expect(frozenset(statuses), silent=True)


def judge(expect, result):
    if result.overflow:
        return FAIL, "response larger than the per-connection bound"
    responses, rest = wire.parse_responses(result.data)
    if len(responses) > 1:
        return FAIL, f"{len(responses)} responses on one connection"
    if rest:
        return FAIL, f"{len(rest)} bytes that are not part of a response"
    if responses and not responses[0].complete:
        return FAIL, "truncated response"
    if not result.closed:
        if result.eof:
            return FAIL, "the server ended its side but had not closed the connection after the margin"
        return FAIL, f"connection still open after {result.elapsed:.1f} s"
    if not responses:
        reason = f"closed without a response after {result.elapsed:.1f} s"
        return (PASS if expect.silent else FAIL), reason
    status = responses[0].status
    if status in expect.statuses:
        return PASS, f"status {status}, closed after {result.elapsed:.1f} s"
    if status in BUSY:
        return INCONCLUSIVE, f"limit page (status {status})"
    wanted = "/".join(map(str, sorted(expect.statuses)))
    return FAIL, f"status {status}, expected {wanted}"
