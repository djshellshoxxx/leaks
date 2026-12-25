# SPDX-License-Identifier: AGPL-3.0-or-later
"""Compares one response with one route of a release list. Pure.

Findings are printable and bounded, and never hold a cookie value or page text.
"""
import hashlib
import re

import markup

PAD_HEADER = "X-Pad"


def _clip(value):
    """A server-supplied string made safe to print."""
    return ascii(value[:100])[:140]


def _headers(release, route, response):
    findings = []
    wanted = [name for name, _ in route["headers"]]
    if route["type"] == "page":
        wanted.append("Set-Cookie")
    wanted.append(PAD_HEADER)
    got = [name for name, _ in response.headers]
    if got != wanted:
        left = list(wanted)
        for name in got:
            if name in left:
                left.remove(name)
            else:
                findings.append(f"unexpected or repeated header {_clip(name)}")
        findings.extend(f"missing header {name}" for name in left)
        findings = findings or ["headers are not in the released order"]
    values = {name.lower(): value for name, value in route["headers"]}
    cookie = release["pre_session_cookie"]
    cookie_re = re.escape(cookie["name"]) + "=[0-9a-f]{64}" + re.escape(cookie["attributes"])
    for name, value in response.headers:
        key = name.lower()
        if key in values and value != values[key]:
            findings.append(f"header {_clip(name)} differs: {_clip(value)}")
        elif key == "set-cookie" and route["type"] == "page" and not re.fullmatch(cookie_re, value):
            findings.append("Set-Cookie is not the released pre-session cookie")
        elif name == PAD_HEADER and value.strip("0"):
            findings.append("X-Pad holds something other than padding")
    return findings


def compare(release, route, response):
    findings = list(response.faults)
    if response.status_line != "HTTP/1.1 200 OK":
        findings.append(f"status is {_clip(response.status_line)}, not 200 OK")
        for name, value in response.headers:
            if 300 <= response.status < 400 and name.lower() == "location":
                findings.append(f"redirect not followed: {_clip(value)}")
        return findings[:markup.MAX_FINDINGS]
    findings += _headers(release, route, response)
    if response.head_bytes != release["head_bytes"]:
        findings.append(f"response head is {response.head_bytes} bytes, not {release['head_bytes']}")
    if len(response.body) != route["body_bytes"]:
        findings.append(f"body is {len(response.body)} bytes, not {route['body_bytes']}")
    if route["type"] == "static":
        if hashlib.sha256(response.body).hexdigest() != route["body_sha256"]:
            findings.append("body digest differs from the release")
    else:
        screen = route["path"].removeprefix("/" + route["language"])
        findings += markup.check_page(response.body, release["style_sha256"], route["language"],
                                      screen)
    return findings[:markup.MAX_FINDINGS]
