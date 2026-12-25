# SPDX-License-Identifier: AGPL-3.0-or-later
"""Send scripted bytes on one connection and record what comes back. The write side
is never half-closed, so a close seen here is the server's own decision."""
import collections
import re
import selectors
import time
from dataclasses import dataclass

from budget import MAX_RESPONSE, BudgetExceeded

STATUS_RE = re.compile(rb"HTTP/1\.[01] ([0-9]{3})(?: [^\r\n]*)?")


@dataclass(frozen=True)
class Step:
    data: bytes
    delay: float = 0  # seconds after the previous step
    after_response: bool = False  # not before one complete response has arrived


@dataclass(frozen=True)
class Result:
    data: bytes
    closed: bool  # the server closed (end of stream or reset)
    elapsed: float
    overflow: bool  # more than MAX_RESPONSE bytes came back


@dataclass(frozen=True)
class Response:
    status: int
    complete: bool


def proxy_line(circuit):
    """The line tor writes before each onion stream (proxy.rs, 16 §7.1)."""
    return (f"PROXY TCP6 fc00:dead:beef:4dad::{circuit >> 16 & 0xffff:x}:{circuit & 0xffff:x} "
            f"::1 {circuit & 0xffff} 80\r\n").encode()


def _content_lengths(fields):
    """The values of the Content-Length lines. No regex: the bytes are the server's, and
    one that backtracks could not be interrupted by the run's time bound."""
    split = (line.partition(b":") for line in fields)
    return [value.strip(b" \t") for name, colon, value in split if colon and name.lower() == b"content-length"]


def parse_responses(data):
    """Responses framed by Content-Length, and the bytes that belong to none."""
    out, pos = [], 0
    while pos < len(data):
        end = data.find(b"\r\n\r\n", pos)
        if end < 0:
            break
        first, *fields = data[pos:end].split(b"\r\n")
        status = STATUS_RE.fullmatch(first)
        if not status:
            break
        length = 0
        lengths = _content_lengths(fields)
        if lengths:
            if len(lengths) > 1 or not lengths[0].isdigit() or len(lengths[0]) > 10:
                break
            length = int(lengths[0])
        after = end + 4 + length
        out.append(Response(int(status.group(1)), after <= len(data)))
        pos = min(after, len(data))
    return out, data[pos:]


def drive(sock, budget, steps, deadline):
    """Run `steps` on a connected socket until the server closes or `deadline` seconds pass."""
    start = time.monotonic()
    clipped = budget.remaining() < deadline
    end = start + min(deadline, budget.remaining())
    queue = collections.deque(steps)
    pending, due, broken = b"", None, False
    data = bytearray()
    closed = overflow = False
    sock.setblocking(False)
    with selectors.DefaultSelector() as selector:
        selector.register(sock, selectors.EVENT_READ)
        while not (closed or overflow):
            now = time.monotonic()
            if now >= end:
                break
            if not pending and queue and not broken:
                if not queue[0].after_response or any(r.complete for r in parse_responses(data)[0]):
                    due = now + queue[0].delay if due is None else due
                    if now >= due:
                        pending, due = queue.popleft().data, None
                        budget.add_sent(len(pending))
            wait = end - now
            if due is not None:
                wait = min(wait, due - now)
            selector.modify(sock, selectors.EVENT_READ | (selectors.EVENT_WRITE if pending else 0))
            for _, events in selector.select(max(0, wait)):
                if events & selectors.EVENT_READ:
                    try:
                        chunk = sock.recv(65536)
                    except BlockingIOError:
                        chunk = None
                    except OSError:  # reset: closed by the server
                        chunk = b""
                    if chunk == b"":
                        closed = True
                        break
                    if chunk:
                        budget.add_received(len(chunk))
                        data += chunk
                        overflow = len(data) > MAX_RESPONSE
                if events & selectors.EVENT_WRITE and pending:
                    try:
                        pending = pending[sock.send(pending):]
                    except BlockingIOError:
                        pass
                    except OSError:  # the server stopped reading: keep listening
                        pending, broken = b"", True
    if clipped and not (closed or overflow):
        raise BudgetExceeded("run time bound reached")
    return Result(bytes(data), closed, time.monotonic() - start, overflow)


def exchange(target, budget, steps, deadline):
    """One new connection, driven and closed."""
    budget.take_connection()
    with target.connect(max(0.1, min(deadline, budget.remaining()))) as sock:
        return drive(sock, budget, steps, deadline)
