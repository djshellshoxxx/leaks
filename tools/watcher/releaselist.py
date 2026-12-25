# SPDX-License-Identifier: AGPL-3.0-or-later
"""The release digest list: its format, strict loading and writing. No I/O beyond `load`.

The list is not signed or logged; the watcher trusts whoever generated the file it is given.
"""
import json
import pathlib
import re
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
import lint_io  # noqa: E402

import onionhttp  # noqa: E402

FORMAT = "candor-watcher-release/1"
MAX_BYTES = 64 * 1024
MAX_ROUTES = 32
MAX_HEADERS = 32
DIGEST_RE = re.compile(r"[0-9a-f]{64}")
NAME_RE = re.compile(r"[A-Za-z0-9_-]{1,64}")
VALUE_RE = re.compile(r"[ -~]{0,2048}")
LANGUAGE_RE = re.compile(r"[a-z]{2}(-[A-Z]{2})?")
TOP = {"format", "head_bytes", "style_sha256", "pre_session_cookie", "routes"}
ROUTE = {"page": {"path", "type", "language", "body_bytes", "headers"},
         "static": {"path", "type", "body_bytes", "body_sha256", "headers"}}


class BadList(Exception):
    pass


def _need(condition, what):
    if not condition:
        raise BadList(f"release list: {what}")


def _text(value, pattern, what):
    _need(isinstance(value, str) and pattern.fullmatch(value), f"bad {what}")


def _size(value, limit, what):
    _need(type(value) is int and 0 < value <= limit, f"bad {what}")


def _route(route):
    _need(isinstance(route, dict) and route.get("type") in ("page", "static"), "bad route type")
    _need(set(route) == ROUTE[route["type"]], "a route has missing or unknown keys")
    _text(route["path"], onionhttp.PATH_RE, "path")
    _size(route["body_bytes"], onionhttp.MAX_BODY, "body_bytes")
    if route["type"] == "page":
        _text(route["language"], LANGUAGE_RE, "language")
    else:
        _text(route["body_sha256"], DIGEST_RE, "body_sha256")
    headers = route["headers"]
    _need(isinstance(headers, list) and 0 < len(headers) <= MAX_HEADERS, "bad header list")
    for pair in headers:
        _need(isinstance(pair, list) and len(pair) == 2, "bad header")
        _text(pair[0], NAME_RE, "header name")
        _text(pair[1], VALUE_RE, "header value")
    by_name = {name.lower(): value for name, value in headers}
    _need(len(by_name) == len(headers), "a header is listed twice")
    _need("content-security-policy" in by_name, "no Content-Security-Policy")
    _need(by_name.get("content-length") == str(route["body_bytes"]), "Content-Length disagrees")
    _need(not {"set-cookie", "x-pad"} & set(by_name), "Set-Cookie and X-Pad are not listable")


def _object(pairs):
    out = dict(pairs)
    _need(len(out) == len(pairs), "duplicate key")
    return out


def parse(raw):
    _need(len(raw) <= MAX_BYTES, "too large")
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=_object)
    except (ValueError, RecursionError):
        raise BadList("release list: not UTF-8 JSON") from None
    _need(isinstance(value, dict) and set(value) == TOP, "missing or unknown keys")
    _need(value["format"] == FORMAT, "unknown format")
    _size(value["head_bytes"], onionhttp.MAX_HEAD, "head_bytes")
    _text(value["style_sha256"], DIGEST_RE, "style_sha256")
    cookie = value["pre_session_cookie"]
    _need(isinstance(cookie, dict) and set(cookie) == {"name", "attributes"}, "bad cookie rule")
    _text(cookie["name"], NAME_RE, "cookie name")
    _text(cookie["attributes"], VALUE_RE, "cookie attributes")
    routes = value["routes"]
    _need(isinstance(routes, list) and 0 < len(routes) <= MAX_ROUTES, "bad route list")
    for route in routes:
        _route(route)
    _need(len({r["path"] for r in routes}) == len(routes), "a path is listed twice")
    return value


def load(path):
    try:
        return parse(lint_io.read(pathlib.Path(path), MAX_BYTES).encode("utf-8"))
    except (lint_io.CannotCheck, OSError) as e:
        raise BadList(f"release list: cannot read ({type(e).__name__})") from None


def dump(value):
    raw = (json.dumps(value, indent=1, sort_keys=True) + "\n").encode("ascii")
    parse(raw)
    return raw
