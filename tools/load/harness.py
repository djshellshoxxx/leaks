#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Hostile-request harness for the Candor intake web server (ST-075, ST-101; RM2-09).

    python3 tools/load/harness.py --unix PATH --host ONION
    python3 tools/load/harness.py --tcp 127.0.0.1:8080 --host ONION

Exit codes: 0 every case run passed, 1 a case failed, 2 refused target or could not check.
"""
import argparse
import sys

import cases
import judge
from budget import HARD_CONCURRENT, HARD_CONNECTIONS, HARD_SECONDS, Budget, BudgetExceeded
from limits import Limits
from target import Target, TargetRefused, TargetUnreachable

ERROR = "ERROR"


def parser():
    p = argparse.ArgumentParser(description="Hostile requests against our own intake web server, on this machine only.")
    where = p.add_mutually_exclusive_group()
    where.add_argument("--unix", metavar="PATH", help="the server's unix socket")
    where.add_argument("--tcp", metavar="ADDR:PORT", help="a literal loopback address, e.g. 127.0.0.1:8080")
    p.add_argument("--host", help="onion host name the server is configured with")
    which = p.add_mutually_exclusive_group()
    which.add_argument("--only", action="append", metavar="ID", help="run this case (repeatable); controls always run")
    which.add_argument("--skip-slow", action="store_true", help="leave out the cases that wait for a server deadline")
    p.add_argument("--hold", type=int, default=32, help=f"connections held by slow-hold (max {HARD_CONCURRENT})")
    p.add_argument("--max-connections", type=int, default=512, help=f"for the whole run (max {HARD_CONNECTIONS})")
    p.add_argument("--max-seconds", type=float, default=600, help=f"for the whole run (max {HARD_SECONDS})")
    p.add_argument("--list", action="store_true", help="list the cases and exit")
    return p


def run_case(case, env):
    try:
        return case.run(env)
    except (TargetRefused, TargetUnreachable) as e:  # mid-run too: keep what has failed
        return ERROR, str(e)
    except OSError as e:
        return ERROR, f"harness I/O error: {type(e).__name__}"


def report(case_id, verdict, reason):
    print(f"{verdict:<12} {case_id}  {reason}", flush=True)


def run(env, selected, verdicts):
    """Controls, the selected cases, then one control again. False if a control failed first."""
    for case in cases.CONTROLS:
        verdict, reason = run_case(case, env)
        report(case.id, verdict, reason)
        if verdict != judge.PASS:
            print("could not check: a control did not pass, so no hostile case was run")
            return False
    for case in selected:
        verdict, reason = run_case(case, env)
        verdicts.append(verdict)
        report(case.id, verdict, reason)
    verdict, reason = run_case(cases.CONTROLS[0], env)
    verdict = judge.FAIL if verdict == ERROR else verdict  # it answered before, not now
    verdicts.append(verdict)
    report("control-after", verdict, reason)
    return True


def main(argv=None, limits=None):
    args = parser().parse_args(argv)
    if args.list:
        for case in cases.ALL:
            print(f"{case.id:<26} {case.ref:<7} {'slow ' if case.slow else '     '}{case.basis}")
        return 0
    verdicts = []
    try:
        if args.unix is not None:
            target = Target.unix(args.unix)
        elif args.tcp is not None:
            target = Target.tcp(args.tcp)
        else:
            raise TargetRefused("give --unix PATH or --tcp ADDR:PORT")
        unknown = set(args.only or []) - {case.id for case in cases.ALL}
        if unknown:
            raise ValueError(f"unknown case id: {', '.join(sorted(unknown))}")
        budget = Budget(connections=args.max_connections, seconds=args.max_seconds)
        env = cases.Env(target, budget, args.host or "", limits or Limits(), hold=args.hold)
        selected = [c for c in cases.ALL if c not in cases.CONTROLS
                    and (not args.only or c.id in args.only) and not (args.skip_slow and c.slow)]
        if not run(env, selected, verdicts):
            return 2
        if args.skip_slow:
            print(f"NOT RUN: {sum(c.slow for c in cases.ALL)} slow cases (--skip-slow)")
    except TargetRefused as e:
        print(f"refused target: {e}", file=sys.stderr)
        return 2
    except (ValueError, BudgetExceeded) as e:
        print(f"could not check: {e}", file=sys.stderr)
        return 1 if judge.FAIL in verdicts else 2
    counts = {v: verdicts.count(v) for v in (judge.PASS, judge.FAIL, judge.INCONCLUSIVE, ERROR)}
    print(f"{len(selected)} cases and control-after: " + ", ".join(f"{n} {v}" for v, n in counts.items()))
    if counts[judge.FAIL]:
        return 1
    return 2 if counts[judge.INCONCLUSIVE] or counts[ERROR] else 0


if __name__ == "__main__":
    sys.exit(main())
