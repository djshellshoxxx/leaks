# SPDX-License-Identifier: AGPL-3.0-or-later
"""One bounded, strict HTTP/1.1 GET of an onion service. Trust Path: parses hostile input.

The server closes after one response (C-06), so the response is read to end of stream and must
be exactly one head and `Content-Length` body bytes. Redirects are returned, never followed.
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
    """Nothing to compare: unreachable, cut off or too slow."""


class Violation(Exception):
    """The server answered with something a Candor source UI never sends."""


@dataclasses.dataclass(frozen=True)
class Response:
    status_line: str
    status: int
    headers: list  # (name, value) in wire order
    body: bytes
    head_bytes: int


def parse_response(raw):
    end = raw.find(b"\r\n\r\n")
    if end < 0:
        if len(raw) > MAX_HEAD:
            raise Violation("response head is too long")
        raise FetchError("the response ended inside its head")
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
    lengths = [v for n, v in headers if n.lower() == "content-length"]
    if any(n.lower() == "transfer-encoding" for n, _ in headers):
        raise Violation("Transfer-Encoding is not allowed")
    if len(lengths) != 1 or not LENGTH_RE.fullmatch(lengths[0]):
        raise Violation("Content-Length is missing, repeated or malformed")
    length, body = int(lengths[0]), raw[end + 4:]
    if length > MAX_BODY:
        raise Violation("response body is too large")
    if len(body) > length:
        raise Violation("bytes after the response body")
    if len(body) < length:
        raise FetchError("the response ended inside its body")
    return Response(lines[0].decode("ascii"), int(status[1]), headers, body, end + 4)


def fetch(proxy, onion, path, timeout):
    """GET `path` on a new connection (and circuit). `timeout` bounds the whole exchange."""
    if not PATH_RE.fullmatch(path):
        raise ValueError("path is not a plain absolute path")
    deadline = time.monotonic() + timeout
    try:
        sock = socks5.connect(proxy, onion, 80, deadline)
    except socks5.ProxyError as e:
        raise FetchError(str(e)) from None
    raw = bytearray()
    try:
        with sock:
            request = f"GET {path} HTTP/1.1\r\nHost: {onion}\r\nConnection: close\r\n\r\n"
            socks5.send(sock, request.encode("ascii"), deadline)
            while chunk := socks5.recv(sock, 65536, deadline):
                raw += chunk
                if len(raw) > MAX_HEAD + MAX_BODY:
                    raise Violation("response is too large")
    except TimeoutError:
        raise FetchError("timed out") from None
    except OSError as e:
        raise FetchError(f"connection failed ({type(e).__name__})") from None
    return parse_response(bytes(raw))
