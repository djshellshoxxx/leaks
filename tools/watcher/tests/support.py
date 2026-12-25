# SPDX-License-Identifier: AGPL-3.0-or-later
"""Test support: import path, a fake Tor SOCKS5 proxy on loopback and a faked onion site."""
import base64
import hashlib
import pathlib
import socket
import sys
import threading
import time

WATCHER = pathlib.Path(__file__).resolve().parent.parent
ROOT = WATCHER.parent.parent
sys.path.insert(0, str(WATCHER))


def onion_for(pubkey):
    checksum = hashlib.sha3_256(b".onion checksum" + pubkey + b"\x03").digest()[:2]
    return base64.b32encode(pubkey + checksum + b"\x03").decode().lower() + ".onion"


ONION = onion_for(bytes(range(32)))
CSS = "body{margin:0}"
CSS_HASH = base64.b64encode(hashlib.sha256(CSS.encode()).digest()).decode()
CSP = f"default-src 'none'; style-src 'sha256-{CSS_HASH}'; form-action 'self'"
ROBOTS_TEXT = b"User-agent: *\nDisallow: /\n"
ROBOTS = ROBOTS_TEXT + b" " * (65536 - len(ROBOTS_TEXT))
COOKIE_VALUE = "ab" * 32
COOKIE_ATTRS = "; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=900"

PAGE_HEADERS = [["Content-Type", "text/html; charset=utf-8"], ["Content-Length", "65536"],
                ["Content-Security-Policy", CSP], ["X-Content-Type-Options", "nosniff"],
                ["Content-Language", "en"]]
ROBOTS_HEADERS = [["Content-Type", "text/plain; charset=utf-8"], ["Content-Length", "65536"],
                  ["Content-Security-Policy", CSP], ["X-Content-Type-Options", "nosniff"]]


def release():
    return {
        "format": "candor-watcher-release/1",
        "head_bytes": 2048,
        "style_sha256": hashlib.sha256(CSS.encode()).hexdigest(),
        "pre_session_cookie": {"name": "__Host-cpre", "attributes": COOKIE_ATTRS},
        "routes": [
            {"path": "/en/", "type": "page", "language": "en", "body_bytes": 65536,
             "headers": [list(h) for h in PAGE_HEADERS]},
            {"path": "/robots.txt", "type": "static", "body_bytes": 65536,
             "body_sha256": hashlib.sha256(ROBOTS).hexdigest(),
             "headers": [list(h) for h in ROBOTS_HEADERS]},
        ],
    }


# The released forms of /en/new and /en/login, inside the elements candor-source-ui puts them in.
_TOKEN_INPUT = f'<input type="hidden" name="csrf" value="{"c" * 64}">'
NEW_FORM = (
    f'<form method="post" action="/en/new">{_TOKEN_INPUT}<fieldset><legend>q</legend>'
    '<input type="radio" name="channel_id" value="c1c1" id="f-channel_id" '
    'aria-describedby="d-channel-0" checked><label for="f-channel_id"><bdi>n</bdi></label>'
    '<input type="radio" name="channel_id" value="c2-_" id="f-channel_id-1" '
    'aria-describedby="d-channel-1" disabled><label for="f-channel_id-1">n</label>'
    '</fieldset><fieldset><legend>q</legend>'
    '<input type="radio" name="mode" value="anonymous" id="f-mode" aria-describedby="d-mode-0" '
    'checked><label for="f-mode">a</label>'
    '<input type="radio" name="mode" value="confidential" id="f-mode-1" '
    'aria-describedby="d-mode-1"><label for="f-mode-1">c</label>'
    '<input type="radio" name="mode" value="identified" id="f-mode-2" '
    'aria-describedby="d-mode-2"><label for="f-mode-2">i</label>'
    '</fieldset><button class="btn-primary" type="submit">Continue</button></form>')
PASSPHRASE_INPUT = (
    '<input type="text" id="f-passphrase" name="passphrase" autocomplete="off" '
    'autocapitalize="none" spellcheck="false" dir="ltr" maxlength="256" '
    'aria-describedby="h-passphrase">')
OPEN_BUTTON = ('<button type="submit" name="action" value="login" class="btn-primary">Open'
               '</button>')
LOGIN_FORM = (
    f'<form method="post" action="/en/login">{_TOKEN_INPUT}<div class="field">'
    '<label for="f-passphrase">p</label>'
    f'<p class="hint" id="h-passphrase">w</p>{PASSPHRASE_INPUT}</div>'
    f'<div class="actions">{OPEN_BUTTON}'
    '<button type="submit" name="layout" value="ten">Ten</button></div></form>')


SAFETY_LEAVE = (f'<div class="actions"><form method="post" action="/en/leave">{_TOKEN_INPUT}'
                '<button type="submit">Leave</button></form></div>')


def page(css=CSS, head_extra="", main="<h1>Hello</h1>", tail=""):
    html = (
        '<!DOCTYPE html>\n<html lang="en" dir="ltr">\n<head>\n<meta charset="utf-8">\n'
        '<meta name="referrer" content="no-referrer">\n<link rel="icon" href="data:,">\n'
        f"<title>t</title>\n<style>{css}</style>\n{head_extra}</head>\n<body>\n"
        f'<a class="skip" href="#main">s</a>\n<header><p>b</p></header>\n'
        f'<main id="main" tabindex="-1">{main}</main>\n'
        '<footer><nav aria-label="f"><ul><li><form method="post" action="/en/leave">'
        f'<input type="hidden" name="csrf" value="{"c" * 64}">'
        '<button type="submit">Leave</button></form></li></ul></nav></footer>\n'
    )
    end = f"</body>\n</html>{tail}"
    fill = 65536 - len((html + "<!---->" + end).encode())
    return (html + "<!--" + " " * fill + "-->" + end).encode()


def head(headers, status="200 OK", size=2048):
    """A response head padded with X-Pad to `size` bytes, as source-ui does."""
    lines = [f"HTTP/1.1 {status}"] + [f"{n}: {v}" for n, v in headers]
    used = len("\r\n".join(lines).encode()) + 4
    lines.append("X-Pad: " + "0" * max(0, size - used - len("X-Pad: \r\n")))
    return ("\r\n".join(lines) + "\r\n\r\n").encode()


def page_response(body=None, headers=None, cookie=True, status="200 OK"):
    body = page() if body is None else body
    headers = [list(h) for h in (PAGE_HEADERS if headers is None else headers)]
    if cookie:
        headers.append(["Set-Cookie", f"__Host-cpre={COOKIE_VALUE}{COOKIE_ATTRS}"])
    return head(headers, status) + body


def robots_response(body=ROBOTS, headers=None):
    return head(ROBOTS_HEADERS if headers is None else headers) + body


def clean_site(path):
    return robots_response() if path == "/robots.txt" else page_response()


class FakeTor:
    """A SOCKS5 server on 127.0.0.1 that answers CONNECTs itself (nothing is forwarded).

    `site(path)` returns the raw bytes of the "onion" response; `mode` breaks one step.
    """

    def __init__(self, site=clean_site, mode=None):
        self.site, self.mode = site, mode
        self.connects, self.requests, self.auths = [], [], []
        self.connections = 0

    def __enter__(self):
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(16)
        self.listener.settimeout(0.05)
        self.address = self.listener.getsockname()
        self.proxy = "%s:%d" % self.address
        self.stop = threading.Event()
        self.threads = [threading.Thread(target=self._accept, daemon=True)]
        self.threads[0].start()
        return self

    def __exit__(self, *exc):
        self.stop.set()
        for t in self.threads:
            t.join(5)
        self.listener.close()

    def _accept(self):
        while not self.stop.is_set():
            try:
                conn, _ = self.listener.accept()
            except socket.timeout:
                continue
            self.connections += 1
            t = threading.Thread(target=self._serve, args=(conn,), daemon=True)
            self.threads.append(t)
            t.start()

    def _serve(self, conn):
        with conn:
            conn.settimeout(5)
            try:
                self._talk(conn)
            except (OSError, EOFError):
                pass

    def _read(self, conn, n):
        data = b""
        while len(data) < n:
            chunk = conn.recv(n - len(data))
            if not chunk:
                raise EOFError
            data += chunk
        return data

    def _talk(self, conn):
        ver, n = self._read(conn, 2)
        methods = self._read(conn, n)
        if self.mode == "hang":
            self.stop.wait(5)
            return
        if self.mode == "bad-version":
            conn.sendall(b"\x04\x02")
            return
        if self.mode == "no-auth":
            conn.sendall(b"\x05\x00")
            return
        assert ver == 5 and 2 in methods
        conn.sendall(b"\x05\x02")
        _, ulen = self._read(conn, 2)
        user = self._read(conn, ulen)
        password = self._read(conn, self._read(conn, 1)[0])
        self.auths.append((user, password))
        if self.mode == "auth-fail":
            conn.sendall(b"\x01\x01")
            return
        conn.sendall(b"\x01\x00")
        _, cmd, _, atyp = self._read(conn, 4)
        if atyp == 3:
            host = self._read(conn, self._read(conn, 1)[0]).decode()
        else:
            host = self._read(conn, 4 if atyp == 1 else 16)
        port = int.from_bytes(self._read(conn, 2), "big")
        self.connects.append((cmd, atyp, host, port))
        replies = {
            "refused": b"\x05\x05\x00\x01" + bytes(6),
            "bad-atyp": b"\x05\x00\x00\x09" + bytes(6),
            "short-reply": b"\x05\x00\x00\x01\x00",
            "reply-version": b"\x04\x00\x00\x01" + bytes(6),
            "reply-reserved": b"\x05\x00\x01\x01" + bytes(6),
        }
        if self.mode in replies:
            conn.sendall(replies[self.mode])
            return
        if self.mode == "domain-bind":
            conn.sendall(b"\x05\x00\x00\x03\x04abcd\x00\x50")
        else:
            conn.sendall(b"\x05\x00\x00\x01" + bytes(6))
        request = b""
        while b"\r\n\r\n" not in request:
            chunk = conn.recv(4096)
            if not chunk:
                return
            request += chunk
        self.requests.append(request)
        response = self.site(request.split(b" ")[1].decode())
        if self.mode == "drip":
            for i in range(len(response)):
                if self.stop.is_set():
                    return
                conn.sendall(response[i:i + 1])
                time.sleep(0.02)
            return
        conn.sendall(response)
        if self.mode == "no-close":
            self.stop.wait(5)
