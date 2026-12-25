# SPDX-License-Identifier: AGPL-3.0-or-later
"""In-process fake intake servers for the self-tests.

`Strict` does what the harness expects of the intake web server. It is a small
independent stand-in, not a model of crates/candor-intake-web: passing against it
shows that a case can pass, nothing about Candor. `Lax` accepts anything, serves
pipelined requests, keeps connections open and has no limits. The others are
each wrong in one way: `IgnoresEncoding` and `Inflates` tolerate Content-Encoding,
`LaxClosing` accepts anything and then closes, `Drops` waits for no slow client,
`HalfClose` shuts down its write side and never releases the connection.
`Deny` refuses everything.
"""
import gzip
import os
import re
import shutil
import socket
import tempfile
import threading
import time
import zlib

import context  # noqa: F401

HOST = "a" * 56 + ".onion"
PROXY_RE = re.compile(rb"PROXY TCP6 fc00:dead:beef:4dad::[0-9a-f]{1,4}:[0-9a-f]{1,4} ::1 \d{1,5} \d{1,5}\r\n")
TOKEN_RE = re.compile(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
REFUSED_FIELDS = {b"transfer-encoding", b"content-encoding", b"expect", b"upgrade", b"te", b"http2-settings", b"trailer"}
UNIQUE = {b"host", b"content-length", b"content-type", b"cookie", b"origin", b"sec-fetch-site"}


def response(status, body=b"x"):
    return b"HTTP/1.1 %d X\r\nContent-Length: %d\r\n\r\n%s" % (status, len(body), body)


def has_ipv6_loopback():
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as s:
            s.bind(("::1", 0))
    except OSError:
        return False
    return True


class Base:
    def __init__(self, family="unix"):
        self.dir = None
        if family == "unix":
            self.dir = tempfile.mkdtemp(prefix="cl-", dir="/tmp")
            self.path = os.path.join(self.dir, "s")
            self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self.sock.bind(self.path)
        else:
            host = "::1" if family == "tcp6" else "127.0.0.1"
            self.sock = socket.socket(socket.AF_INET6 if family == "tcp6" else socket.AF_INET, socket.SOCK_STREAM)
            self.sock.bind((host, 0))
            port = self.sock.getsockname()[1]
            self.address = f"[::1]:{port}" if family == "tcp6" else f"127.0.0.1:{port}"
        self.sock.listen(256)
        self.accepted = 0
        self.conns = set()
        self.lock = threading.Lock()
        self.thread = threading.Thread(target=self._accept, daemon=True)
        self.thread.start()

    def _accept(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            with self.lock:
                self.accepted += 1
                self.conns.add(conn)
            threading.Thread(target=self._run, args=(conn,), daemon=True).start()

    def _run(self, conn):
        try:
            self.serve(conn)
        except OSError:
            pass
        finally:
            with self.lock:
                self.conns.discard(conn)
            conn.close()

    def serve(self, conn):
        raise NotImplementedError

    def close(self):
        for s in [self.sock, *list(self.conns)]:
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        self.sock.close()
        self.thread.join(2)
        if self.dir:
            shutil.rmtree(self.dir, ignore_errors=True)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


class Strict(Base):
    refused_fields = REFUSED_FIELDS
    unique_fields = UNIQUE
    unique_cookies = (b"__Host-cs=", b"__Host-cpre=")

    def __init__(self, limits, family="unix", capacity=10_000):
        self.limits = limits
        self.capacity = capacity
        super().__init__(family)

    def serve(self, conn):
        if len(self.conns) > self.capacity:
            return
        lim = self.limits
        deadline = time.monotonic() + lim.header_timeout
        buf = b""
        while True:
            if b"\r\n" in buf:
                m = PROXY_RE.match(buf)
                if not m:
                    return
                rest = buf[m.end():]
                end = rest.find(b"\r\n\r\n")
                if end >= 0 or len(rest) >= lim.head_max:
                    break
            elif len(buf) >= 107:
                return
            more = self._recv(conn, deadline)
            if not more:
                return
            buf += more
        if end < 0 or end + 4 > lim.head_max:
            return self._finish(conn, response(500))
        head, leftover = rest[: end + 4], rest[end + 4:]
        status, method, target, length = self._check(head)
        if status == 200 and (len(leftover) > length or (method != b"POST" and length) or length > lim.form_body_max):
            status = 500
        if status == 200 and length:
            start = time.monotonic()
            body = leftover
            while len(body) < length:
                more = self._recv(conn, min(time.monotonic() + lim.body_idle, start + lim.form_total))
                if not more:
                    status = 500
                    break
                body += more
            if status == 200 and not self._form_ok(head, body[:length]):
                status = 500
        if status == 200 and target != b"/en/" and target != b"/en/leave":
            status = 404
        self._finish(conn, response(status))

    def decode(self, head, body):
        return body

    def _form_ok(self, head, body):
        try:
            body = self.decode(head, body)
        except (OSError, EOFError, zlib.error):
            return False
        return len(body) <= self.limits.form_body_max and bool(re.fullmatch(rb"[A-Za-z0-9%+=&._*-]*", body))

    def _check(self, head):
        bad = (500, b"", b"", 0)
        if re.search(rb"\r(?!\n)|(?<!\r)\n|\r\n[ \t]", head) or head.startswith(b"\r\n"):
            return bad
        lines = head[:-4].split(b"\r\n")
        parts = lines[0].split(b" ")
        if len(lines[0]) > self.limits.request_line_max or len(parts) != 3:
            return bad
        method, target, version = parts
        if version != b"HTTP/1.1" or not TOKEN_RE.fullmatch(method) or not target.startswith(b"/"):
            return bad
        if method not in (b"GET", b"HEAD", b"POST"):
            return (405, method, target, 0)
        if len(lines) - 1 > self.limits.max_headers:
            return bad
        seen = {}
        for line in lines[1:]:
            name, colon, value = line.partition(b":")
            if not colon or not TOKEN_RE.fullmatch(name) or re.search(rb"[\x00-\x08\x0a-\x1f\x7f]", value):
                return bad
            name, value = name.lower(), value.strip(b" \t")
            if name in self.refused_fields or (name in self.unique_fields and name in seen):
                return bad
            seen[name] = value
        cookie = seen.get(b"cookie", b"")
        if seen.get(b"host") != HOST.encode() or any(cookie.count(c) > 1 for c in self.unique_cookies):
            return bad
        length = seen.get(b"content-length")
        if length is None:
            return bad if method == b"POST" else (200, method, target, 0)
        if not re.fullmatch(rb"[0-9]{1,19}", length):
            return bad
        return (200, method, target, int(length))

    @staticmethod
    def _recv(conn, deadline):
        left = deadline - time.monotonic()
        if left <= 0:
            return b""
        conn.settimeout(left)
        try:
            return conn.recv(65536)
        except OSError:
            return b""

    def _finish(self, conn, data):
        conn.settimeout(self.limits.write_timeout)
        conn.sendall(data)
        conn.shutdown(socket.SHUT_WR)
        deadline = time.monotonic() + 0.2
        drained = 0
        while drained < 1 << 20:
            more = self._recv(conn, deadline)
            if not more:
                break
            drained += len(more)


class Lax(Base):
    """Answers every request it can find, 200, and never closes first."""

    def serve(self, conn):
        buf = b""
        while True:
            m = re.search(rb"\r?\n\r?\n", buf)
            if m:
                head = buf[: m.end()]
                cl = re.search(rb"content-length:\s*(\d+)", head, re.I)
                end = m.end() + (int(cl.group(1)) if cl and b"chunked" not in head else 0)
                if len(buf) >= end:
                    conn.sendall(response(200))
                    buf = buf[end:]
                    continue
            more = conn.recv(65536)
            if not more:
                return
            buf = (buf + more)[-(1 << 20):]


class IgnoresEncoding(Strict):
    """Strict, except that Content-Encoding is neither refused nor applied."""

    refused_fields = REFUSED_FIELDS - {b"content-encoding"}


class Inflates(IgnoresEncoding):
    """Strict, except that a compressed request body is decompressed."""

    def decode(self, head, body):
        coding = re.search(rb"(?i)\r\ncontent-encoding: (gzip|deflate)\r\n", head)
        if not coding:
            return body
        return gzip.decompress(body) if coding.group(1) == b"gzip" else zlib.decompress(body)


class LaxClosing(Lax):
    """`Lax`, but it closes once a client pauses for `idle` seconds."""

    idle = 0.15

    def serve(self, conn):
        conn.settimeout(self.idle)
        super().serve(conn)  # the timeout is an OSError: `_run` closes


class Drops(Strict):
    """Strict with whole heads; drops at once a connection that does not open with one."""

    def serve(self, conn):
        conn.settimeout(0.05)  # a silent client is dropped too
        if b"\r\n\r\n" in conn.recv(65536, socket.MSG_PEEK):
            super().serve(conn)


class HalfClose(Strict):
    """Strict, but a connection `keeps` names is never released: only its write side is shut."""

    def __init__(self, limits, family="unix"):
        self.released = threading.Event()
        self.answered = set()
        super().__init__(limits, family)

    def keeps(self, answered):
        return True

    def _finish(self, conn, data):
        self.answered.add(conn)
        super()._finish(conn, data)

    def serve(self, conn):
        super().serve(conn)
        if self.keeps(conn in self.answered):
            try:
                conn.shutdown(socket.SHUT_WR)
            except OSError:
                pass  # shut already
            self.released.wait()

    def close(self):
        self.released.set()
        super().close()


class Deny(Base):
    """Refuses everything with one status, then closes."""

    def __init__(self, status=500, body=b"x", family="unix"):
        self.status, self.body = status, body
        super().__init__(family)

    def serve(self, conn):
        conn.settimeout(2)
        conn.recv(65536)
        conn.sendall(response(self.status, self.body))
        conn.shutdown(socket.SHUT_WR)
