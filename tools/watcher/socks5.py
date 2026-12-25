# SPDX-License-Identifier: AGPL-3.0-or-later
"""The only network path of the watcher: a SOCKS5 CONNECT through a loopback Tor proxy.

The onion name goes to the proxy as a SOCKS5 domain address, so nothing is resolved here, and
the only address this module ever connects to is the loopback proxy. There is no fallback.
Each connection authenticates with fresh random credentials: with Tor's default
IsolateSOCKSAuth that puts it on its own circuit.
"""
import base64
import hashlib
import ipaddress
import re
import secrets
import socket
import time

ONION_RE = re.compile(r"[a-z2-7]{56}\.onion")
PROXY_RE = re.compile(r"(\[[0-9A-Fa-f:]{2,45}\]|[0-9.]{7,15}):([0-9]{1,5})")


class ProxyError(Exception):
    """The connection could not be made. Messages carry no address or credential."""


def check_onion(host):
    """`host` if it is a well-formed version 3 onion address (checksum included)."""
    if not ONION_RE.fullmatch(host):
        raise ProxyError("not a lower-case v3 .onion host name")
    raw = base64.b32decode(host[:56].upper())
    pubkey, checksum, version = raw[:32], raw[32:34], raw[34:]
    want = hashlib.sha3_256(b".onion checksum" + pubkey + version).digest()[:2]
    if version != b"\x03" or checksum != want:
        raise ProxyError("onion address checksum or version is wrong")
    return host


def _check_proxy(ip, port):
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        raise ProxyError("the proxy must be an IP address, not a name") from None
    if not address.is_loopback or not 0 < port < 65536:
        raise ProxyError("the proxy must be a loopback address with a valid port")
    return address


def parse_proxy(spec):
    """("127.0.0.1", 9050) from "127.0.0.1:9050" or "[::1]:9050"."""
    match = PROXY_RE.fullmatch(spec)
    if not match:
        raise ProxyError("the proxy must be given as IP:PORT")
    ip, port = match[1].strip("[]"), int(match[2])
    _check_proxy(ip, port)
    return ip, port


def remaining(deadline):
    left = deadline - time.monotonic()
    if left <= 0:
        raise TimeoutError("deadline passed")
    return left


def send(sock, data, deadline):
    sock.settimeout(remaining(deadline))
    sock.sendall(data)


def recv(sock, size, deadline):
    sock.settimeout(remaining(deadline))
    return sock.recv(size)


def _exact(sock, size, deadline):
    data = b""
    while len(data) < size:
        chunk = recv(sock, size - len(data), deadline)
        if not chunk:
            raise ProxyError("the proxy closed the connection")
        data += chunk
    return data


def _handshake(sock, host, port, deadline):
    send(sock, b"\x05\x01\x02", deadline)  # one method offered: username/password
    if _exact(sock, 2, deadline) != b"\x05\x02":
        raise ProxyError("the proxy did not accept SOCKS5 with isolation credentials")
    token = secrets.token_hex(16).encode()
    field = bytes([len(token)]) + token
    send(sock, b"\x01" + field + field, deadline)
    if _exact(sock, 2, deadline) != b"\x01\x00":
        raise ProxyError("the proxy rejected the isolation credentials")
    name = host.encode("ascii")
    send(sock, b"\x05\x01\x00\x03" + bytes([len(name)]) + name + port.to_bytes(2, "big"), deadline)
    version, reply, reserved, kind = _exact(sock, 4, deadline)
    if version != 5 or reserved != 0:
        raise ProxyError("malformed SOCKS5 reply")
    if reply != 0:
        raise ProxyError(f"SOCKS5 CONNECT refused (reply {reply})")
    if kind == 1:
        _exact(sock, 4 + 2, deadline)
    elif kind == 4:
        _exact(sock, 16 + 2, deadline)
    elif kind == 3:
        _exact(sock, _exact(sock, 1, deadline)[0] + 2, deadline)
    else:
        raise ProxyError("malformed SOCKS5 reply")


def connect(proxy, host, port, deadline):
    """A socket to `host`:`port` through the proxy; the caller closes it."""
    check_onion(host)
    address = _check_proxy(*proxy)
    family = socket.AF_INET6 if address.version == 6 else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    try:
        sock.settimeout(remaining(deadline))
        sock.connect(proxy)
        _handshake(sock, host, port, deadline)
    except TimeoutError:
        sock.close()
        raise ProxyError("timed out connecting through the proxy") from None
    except OSError as e:
        sock.close()
        raise ProxyError(f"proxy connection failed ({type(e).__name__})") from None
    except ProxyError:
        sock.close()
        raise
    return sock
