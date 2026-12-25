# SPDX-License-Identifier: AGPL-3.0-or-later
"""One bounded, strict HTTP/1.1 GET of an onion service. Trust Path: parses hostile input.

The server closes after one response (C-06), so the response is read to end of stream and must
be exactly one head and `Content-Length` body bytes. Redirects are returned, never followed.

A source's browser acts on what it received, so once one byte has arrived the reply is judged:
it is never "could not check". A reply whose head parses is returned, with every protocol fault
listed; anything else is a `Violation`.
"""
import dataclasses
import re
import time

import socks5

MAX_HEAD = 8 * 1024
MAX_BODY = 128 * 1024  # the larger source-UI size class (11 §5.4)
PATH_RE = re.compile(r"/(?!/)[A-Za-z0-9/._-]{0,200}")
STATUS_RE = re.compile(rb"HTTP/1\.1 ([1-5][0-9]{2}) [ -~]*")
HEADER_RE = re.compile(rb"([!#$%&'*+.^_`|~0-9A-Za-z-]+): ([ -~]*)")
LENGTH_RE = re.compile(r"0|[1-9][0-9]{0,6}")


class FetchError(Exception):
    """Nothing to compare: the proxy failed or the server sent no byte."""


class Violation(Exception):
    """The server answered with something a Candor source UI never sends."""


@dataclasses.dataclass(frozen=True)
class Response:
    status_line: str
    status: int
    headers: list  # (name, value) in wire order
    body: bytes
    head_bytes: int
    faults: tuple = ()  # how the reply broke the protocol; each one is a mismatch


def parse_response(raw, ended=None):
    """The reply in `raw`. `ended` says why reading stopped, if not at a clean close."""
    end = raw.find(b"\r\n\r\n")
    if end < 0:
        if len(raw) > MAX_HEAD:
            raise Violation("response head is too long")
        raise Violation("no complete HTTP/1.1 response head" + (f" ({ended})" if ended else ""))
    if end + 4 > MAX_HEAD:
        raise Violation("response head is too long")
    lines = raw[:end].split(b"\r\n")
    status = STATUS_RE.fullmatch(lines[0])
    if not status:
        raise Violation("malformed status line")
    headers = []
    for line in lines[1:]:
        match = HEADER_RE.fullmatch(line)
        if not match:
            raise Violation("malformed header line")
        headers.append((match[1].decode("ascii"), match[2].decode("ascii")))
    faults = [ended] if ended else []
    body = raw[end + 4:]
    if any(n.lower() == "transfer-encoding" for n, _ in headers):
        faults.append("Transfer-Encoding is not allowed")
    lengths = [v for n, v in headers if n.lower() == "content-length"]
    if len(lengths) != 1 or not LENGTH_RE.fullmatch(lengths[0]):
        faults.append("Content-Length is missing, repeated or malformed")
    else:
        length = int(lengths[0])
        if length > MAX_BODY:
            faults.append("response body is too large")
        if len(body) > length:
            faults.append("bytes after the response body")
            body = body[:length]  # a client stops here
        elif len(body) < length:
            faults.append("the response ended inside its body")
    return Response(lines[0].decode("ascii"), int(status[1]), headers, body, end + 4,
                    tuple(faults))


def fetch(proxy, onion, path, timeout):
    """GET `path` on a new connection (and circuit). `timeout` bounds the whole exchange."""
    if not PATH_RE.fullmatch(path):
        raise ValueError("path is not a plain absolute path")
    deadline = time.monotonic() + timeout
    try:
        sock = socks5.connect(proxy, onion, 80, deadline)
    except socks5.ProxyError as e:
        raise FetchError(str(e)) from None
    raw, ended = bytearray(), None
    try:
        with sock:
            request = f"GET {path} HTTP/1.1\r\nHost: {onion}\r\nConnection: close\r\n\r\n"
            socks5.send(sock, request.encode("ascii"), deadline)
            while chunk := socks5.recv(sock, 65536, deadline):
                raw += chunk
                if len(raw) > MAX_HEAD + MAX_BODY:
                    ended = "response is too large"
                    break
    except TimeoutError:
        ended = "timed out before the server closed the connection"
    except OSError as e:
        ended = f"the connection failed before the server closed it ({type(e).__name__})"
    if not raw:
        raise FetchError(ended or "the server closed the connection without a reply")
    return parse_response(bytes(raw), ended)
