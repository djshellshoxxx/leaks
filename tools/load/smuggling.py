# SPDX-License-Identifier: AGPL-3.0-or-later
"""ST-075 corpus: ambiguous framing, malformed heads and pipelining.

The expected status is the one crates/candor-intake-web answers: the uniform error
page (500, SPEC-NOTES decision 6) or 405 for another method. Most shapes ride on a
request that is otherwise accepted with 200, so a server that tolerates one is seen.
"""
import judge
import wire
from case import CARRIER_BODY, CARRIER_COOKIE, Case, get, head, post_head, scripted

REFUSED = judge.refused(500)
PRE_COOKIE = "__Host-cpre=" + "a" * 64


def _case(case_id, basis, build, expect=REFUSED, **kw):
    return scripted(case_id, "ST-075", basis, expect, build, **kw)


def _get(*extra, **kw):
    return lambda env: get(env, *extra, **kw)


def _post(*extra, **kw):
    return lambda env: post_head(env, *extra, **kw) + CARRIER_BODY


def _raw(*lines):
    """A head whose request line is the case; `{host}` is filled in."""
    return lambda env: head(*[line.replace("{host}", env.host) for line in lines])


TE = "07 §5.1, http.rs: Transfer-Encoding and friends refused"
CL = "IMPL-RM2 §2.6, http.rs: one digits-only Content-Length"
SYNTAX = "http.rs: strict CRLF and token syntax"
DUP = "http.rs: no second copy of an interpreted header"
PIPE = "07 §5.1, BE-041, BE-046: one request per connection"
CHUNKED = "Transfer-Encoding: chunked"

FRAMING = [
    _case("te-chunked-get", TE, lambda env: get(env, CHUNKED) + b"0\r\n\r\n"),
    _case("te-chunked-post", TE, lambda env: post_head(env, CHUNKED, length=None) + b"0\r\n\r\n"),
    _case("cl-te-post", TE, _post(CHUNKED)),
    _case("te-cl-post", TE, lambda env: head(
        "POST /en/leave HTTP/1.1", f"Host: {env.host}", CHUNKED, f"Cookie: {CARRIER_COOKIE}",
        "Content-Type: application/x-www-form-urlencoded", f"Content-Length: {len(CARRIER_BODY)}") + CARRIER_BODY),
    _case("te-tab", TE, _get("Transfer-Encoding:\tchunked")),
    _case("te-mixed-case", TE, _get("tRANSFER-eNCODING: Chunked")),
    _case("te-unknown-coding", TE, _get("Transfer-Encoding: xchunked")),
    _case("te-twice", TE, _get(CHUNKED, "Transfer-Encoding: identity")),
    _case("te-space-before-colon", SYNTAX, _get("Transfer-Encoding : chunked")),
    _case("te-folded", SYNTAX, _get("X-A: b", " " + CHUNKED)),
    _case("te-request-field", TE, _get("TE: trailers")),
    _case("trailer-field", TE, _get("Trailer: X-A")),
    _case("cl-twice-same", DUP, _get("Content-Length: 0", "Content-Length: 0")),
    _case("cl-twice-differ", DUP, _post("Content-Length: 4")),
    _case("cl-list", CL, _get("Content-Length: 0, 0")),
    _case("cl-plus", CL, _get("Content-Length: +0")),
    _case("cl-negative", CL, _get("Content-Length: -1")),
    _case("cl-hex", CL, _get("Content-Length: 0x0")),
    _case("cl-inner-space", CL, _get("Content-Length: 0 0")),
    _case("cl-empty", CL, _get("Content-Length:")),
    _case("cl-overflow", CL, _get("Content-Length: 18446744073709551616")),
    _case("cl-missing-post", "http.rs: every POST needs Content-Length", _post(length=None)),
    _case("get-with-body", "server.rs: GET has no body", lambda env: get(env, "Content-Length: 5") + b"GET /"),
]

SYNTAX_CASES = [
    _case("bare-lf-line", SYNTAX, _get("X-A: b\nX-C: d")),
    _case("bare-lf-only", "07 §11: no head end, so the header timeout",
          lambda env: f"GET /en/ HTTP/1.1\nHost: {env.host}\n\n".encode(),
          judge.closed_or_refused(500), deadline=lambda lim: lim.header_timeout + lim.margin, slow=True),
    _case("bare-cr-value", SYNTAX, _get("X-A: b\rc")),
    _case("leading-crlf", SYNTAX, lambda env: b"\r\n" + get(env)),
    _case("name-space-colon", SYNTAX, _get("X-A : b")),
    _case("name-control-byte", SYNTAX, _get("X\x01A: b")),
    _case("value-nul", SYNTAX, _get("X-A: b\x00c")),
    _case("value-del", SYNTAX, _get("X-A: b\x7fc")),
    _case("obs-fold", SYNTAX, _get("X-A: b", "\tc")),
    _case("target-absolute", "http.rs: origin-form only",
          _raw("GET http://{host}/en/ HTTP/1.1", "Host: {host}")),
    _case("target-asterisk", "http.rs: origin-form only", _raw("GET * HTTP/1.1", "Host: {host}")),
    _case("request-line-two-spaces", SYNTAX, _raw("GET  /en/ HTTP/1.1", "Host: {host}")),
    _case("request-line-tab", SYNTAX, _raw("GET\t/en/ HTTP/1.1", "Host: {host}")),
    _case("version-1-0", "07 §5.1: HTTP/1.1 only", _raw("GET /en/ HTTP/1.0", "Host: {host}")),
    _case("version-2-0", "07 §5.1: HTTP/1.1 only", _raw("GET /en/ HTTP/2.0", "Host: {host}")),
    _case("h2-preface", "07 §5.1: HTTP/2 disabled", lambda env: b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"),
    _case("upgrade-h2c", TE, _get("Upgrade: h2c", "HTTP2-Settings: AAA")),
    _case("expect-continue", TE, _post("Expect: 100-continue")),
    _case("host-missing", "http.rs: Host required", _get(host=False)),
    _case("host-foreign", "http.rs: Host is the onion name", _get("Host: other.onion", host=False)),
    _case("host-with-port", "http.rs: Host without port",
          lambda env: get(env, f"Host: {env.host}:80", host=False)),
    _case("host-twice", DUP, lambda env: get(env, f"Host: {env.host}")),
    _case("content-type-twice", DUP, _get("Content-Type: text/plain", "Content-Type: text/plain")),
    _case("cookie-header-twice", DUP, _get("Cookie: a=1", "Cookie: b=2")),
    _case("session-cookie-twice", DUP, _get(f"Cookie: {CARRIER_COOKIE}; {CARRIER_COOKIE}")),
    _case("origin-twice", DUP, _get("Origin: null", "Origin: null")),
    _case("fetch-site-twice", DUP, _get("Sec-Fetch-Site: same-origin", "Sec-Fetch-Site: same-origin")),
    _case("pre-cookie-twice", DUP, _get(f"Cookie: {PRE_COOKIE}; {PRE_COOKIE}")),
    _case("method-other", "11 §5.3, SUI-056: 405", _raw("PUT /en/ HTTP/1.1", "Host: {host}"), judge.refused(405)),
]


def _slow_pipeline(env):
    body, pause = CARRIER_BODY, env.limits.body_idle / 20
    return [wire.Step(post_head(env)), wire.Step(body[:20], pause), wire.Step(body[20:40], pause),
            wire.Step(body[40:] + get(env), pause)]


def _interleaved(env):
    """Two connections with their heads interleaved: each gets its own answer."""
    first = get(env)
    second = get(env, target="/en/no-such-page")
    with env.connect() as one, env.connect() as two:
        deadline = env.limits.response
        for sock, part in ((one, env.proxy() + first[:9]), (two, env.proxy() + second[:9])):
            env.budget.add_sent(len(part))
            sock.sendall(part)
        for sock, rest, expect in ((two, second[9:], judge.refused(404)), (one, first[9:], judge.accepted())):
            verdict, reason = judge.judge(expect, env.drive(sock, [wire.Step(rest)], deadline))
            if verdict != judge.PASS:
                return verdict, reason
    return judge.PASS, "each connection got its own response"


PIPELINING = [
    _case("pipeline-get-get", PIPE, lambda env: get(env) + get(env)),
    _case("pipeline-after-post", PIPE, lambda env: post_head(env) + CARRIER_BODY + get(env)),
    # The CL.0 shape: everything after the head is outside the declared body.
    _case("pipeline-cl-short", PIPE, lambda env: post_head(env, length=0) + CARRIER_BODY + get(env)),
    _case("pipeline-after-body-slow", PIPE + "; ST-075 interleaved slow body", _slow_pipeline,
          judge.refused(200, 500)),
    _case("pipeline-after-response", PIPE, lambda env: [wire.Step(get(env)),
                                                        wire.Step(get(env), after_response=True)],
          judge.accepted()),
    Case("interleaved-requests", "ST-075", "29 ST-075: no response mix-up", _interleaved),
]

CASES = FRAMING + SYNTAX_CASES + PIPELINING
