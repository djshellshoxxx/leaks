# SPDX-License-Identifier: AGPL-3.0-or-later
"""The only place a socket is opened. Fails closed: a target is a unix socket or a
literal loopback address, never a host name, so nothing is ever resolved.

The check is on the address, not on what listens there: a local forwarder (socat,
ssh -L) behind either kind of target can lead elsewhere. That is the operator's to know.
"""
import ipaddress
import os
import re
import socket
import stat
from dataclasses import dataclass

TCP_RE = re.compile(r"(?:\[([0-9a-fA-F:.]+)\]|([0-9.]+)):([0-9]{1,5})")


class TargetRefused(Exception):
    """Not a target this harness will talk to."""


class TargetUnreachable(Exception):
    """An allowed target that did not accept the connection."""


def _loopback(address):
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    if ip.version == 6 and (ip.ipv4_mapped is not None or ip.scope_id is not None):
        return False
    return ip.is_loopback


@dataclass(frozen=True)
class Target:
    family: str  # "unix" or "tcp"
    address: str
    port: int | None = None

    def __post_init__(self):
        self._check()

    def _check(self):
        if self.family == "unix":
            if not self.address or "\0" in self.address:
                raise TargetRefused("not a unix socket path")
            try:
                mode = os.stat(self.address).st_mode
            except OSError:
                raise TargetRefused("unix socket path cannot be examined") from None
            if not stat.S_ISSOCK(mode):
                raise TargetRefused("path is not a unix socket")
        elif self.family == "tcp":
            if not isinstance(self.port, int) or not 0 < self.port <= 65535:
                raise TargetRefused("port out of range")
            if not _loopback(self.address):
                raise TargetRefused("not a literal loopback address")
        else:
            raise TargetRefused("unknown target family")

    @classmethod
    def unix(cls, path):
        return cls("unix", path)

    @classmethod
    def tcp(cls, text):
        """`127.0.0.1:8080` or `[::1]:8080`."""
        m = TCP_RE.fullmatch(text)
        if not m or (m.group(1) is not None and ":" not in m.group(1)):
            raise TargetRefused("expected 127.x.y.z:PORT or [::1]:PORT")
        return cls("tcp", m.group(1) or m.group(2), int(m.group(3)))

    def connect(self, timeout):
        self._check()
        if self.family == "unix":
            family, address = socket.AF_UNIX, self.address
        elif ":" in self.address:
            family, address = socket.AF_INET6, (self.address, self.port, 0, 0)
        else:
            family, address = socket.AF_INET, (self.address, self.port)
        sock = socket.socket(family, socket.SOCK_STREAM)
        try:
            sock.settimeout(timeout)
            sock.connect(address)
            if self.family == "tcp" and not _loopback(sock.getpeername()[0]):
                raise TargetRefused("connected peer is not loopback")
        except OSError as e:
            sock.close()
            raise TargetUnreachable(f"connect failed: {type(e).__name__}") from None
        except BaseException:
            sock.close()
            raise
        return sock
