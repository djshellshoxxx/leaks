# SPDX-License-Identifier: AGPL-3.0-or-later
"""ST-101: oversized heads and bodies, and compressed request bodies.

07 §11 names a 413 page for an oversized body; the implementation has no 413 screen
and answers 500 (SPEC-NOTES decision 6), so both count as refused there.

The bombs are refused either way: a server that ignores Content-Encoding cannot parse
them and one that decompresses them finds them over the form limit. The two
body-encoding cases, small and otherwise acceptable, are what tell tolerance apart.
"""
import gzip
import zlib

import judge
from case import CARRIER_BODY, get, head, post_head, scripted

TOO_LARGE = judge.refused(413, 500)
BOMB = b"\0" * (1 << 20)  # about 1 KiB on the wire


def _case(case_id, basis, build, expect=judge.refused(500)):
    return scripted(case_id, "ST-101", basis, expect, build)


def _encoded(coding, body):
    return lambda env: post_head(env, f"Content-Encoding: {coding}", length=len(body)) + body


ENCODING = "07 §5.1: Content-Encoding rejected"


def _unterminated(env):
    return f"GET /en/ HTTP/1.1\r\nHost: {env.host}\r\nX-Big: ".encode() + b"a" * env.limits.head_max


CASES = [
    _case("head-too-large", "07 §5.1: head <= 16 KiB",
          lambda env: get(env, "X-Big: " + "a" * env.limits.head_max)),
    _case("head-never-ends", "07 §5.1: head <= 16 KiB", _unterminated),
    _case("request-line-too-long", "07 §5.1: request line <= 4 KiB",
          lambda env: head(f"GET /{'a' * env.limits.request_line_max} HTTP/1.1", f"Host: {env.host}")),
    _case("too-many-headers", "07 §5.1: <= 50 headers",  # Host is one of them
          lambda env: get(env, *[f"X-{i}: v" for i in range(env.limits.max_headers)])),
    _case("body-over-limit", "07 §11: form body <= 112 KiB, refused before it is sent",
          lambda env: post_head(env, length=env.limits.form_body_max + 1) + CARRIER_BODY[:5], TOO_LARGE),
    _case("body-huge-declared", "07 §11: form body <= 112 KiB",
          lambda env: post_head(env, length=10**18) + CARRIER_BODY[:5], TOO_LARGE),
    _case("body-encoding-plain", ENCODING, _encoded("gzip", CARRIER_BODY)),  # 200 if ignored
    _case("body-encoding-gzip", ENCODING,  # 200 if decompressed
          _encoded("gzip", gzip.compress(CARRIER_BODY, mtime=0))),
    _case("body-gzip-bomb", ENCODING, _encoded("gzip", gzip.compress(BOMB, mtime=0))),
    _case("body-deflate-bomb", ENCODING, _encoded("deflate", zlib.compress(BOMB))),
]
