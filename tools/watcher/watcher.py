#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Reference External Watcher, static part (ADR-035(1), ARCH-050, ST-155, CE F33). See README.md.

  watcher.py generate --out release.json [--root DIR]
  watcher.py check --release release.json --onion ADDRESS.onion [--proxy 127.0.0.1:9050]

Exit codes of `check`: 0 every route matched, 1 a mismatch, 2 could not check.
"""
import argparse
import datetime
import json
import pathlib
import re
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import compare  # noqa: E402
import onionhttp  # noqa: E402
import releaselist  # noqa: E402
import socks5  # noqa: E402
import tree_release  # noqa: E402

MAX_TIMEOUT = 300.0
REPORT_FORMAT = "candor-watcher-report/1"
CODES = {"match": 0, "mismatch": 1, "not-checked": 2}


def check_route(release, route, proxy, onion, timeout):
    try:
        response = onionhttp.fetch(proxy, onion, route["path"], timeout)
        findings = compare.compare(release, route, response)
    except onionhttp.Violation as e:
        findings = [str(e)]
    except onionhttp.FetchError as e:
        return {"path": route["path"], "result": "not-checked", "findings": [str(e)]}
    return {"path": route["path"], "result": "mismatch" if findings else "match",
            "findings": findings}


def check(release, proxy, onion, timeout):
    """One pass over every route, each on its own circuit."""
    routes = [check_route(release, r, proxy, onion, timeout) for r in release["routes"]]
    results = {r["result"] for r in routes}
    result = next(r for r in ("mismatch", "not-checked", "match") if r in results)
    now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {"format": REPORT_FORMAT, "checked_at": now, "result": result, "routes": routes}


def parse_onion(value):
    match = re.fullmatch(r"(?:http://)?([^/]+)/?", value)
    if not match:
        raise socks5.ProxyError("the target must be ADDRESS.onion or http://ADDRESS.onion/")
    return socks5.check_onion(match[1])


def _arguments(argv):
    parser = argparse.ArgumentParser(description="Candor reference External Watcher (static part)")
    sub = parser.add_subparsers(dest="command", required=True)
    make = sub.add_parser("generate", help="make the release digest list from a tree")
    make.add_argument("--root", default=pathlib.Path(__file__).resolve().parents[2])
    make.add_argument("--out", required=True)
    run = sub.add_parser("check", help="fetch over Tor and compare")
    run.add_argument("--release", required=True)
    run.add_argument("--onion", required=True)
    run.add_argument("--proxy", default="127.0.0.1:9050")
    run.add_argument("--timeout", type=float, default=90.0, help="seconds per fetch")
    return parser.parse_args(argv)


def _run(args):
    if args.command == "generate":
        data = releaselist.dump(tree_release.build(args.root))
        pathlib.Path(args.out).write_bytes(data)
        return 0
    if not 0 < args.timeout <= MAX_TIMEOUT:
        raise ValueError(f"--timeout must be over 0 and at most {MAX_TIMEOUT:g}")
    release = releaselist.load(args.release)
    report = check(release, socks5.parse_proxy(args.proxy), parse_onion(args.onion), args.timeout)
    print(json.dumps(report, indent=1))
    return CODES[report["result"]]


def main(argv=None):
    args = _arguments(argv)
    try:
        return _run(args)
    except (releaselist.BadList, socks5.ProxyError, tree_release.CannotGenerate, ValueError) as e:
        print(f"watcher: could not check: {e}", file=sys.stderr)
    except Exception as e:  # exit 1 means mismatch, so a crash must not produce it
        print(f"watcher: could not check: internal error ({type(e).__name__})", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
