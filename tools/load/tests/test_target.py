# SPDX-License-Identifier: AGPL-3.0-or-later
"""The target guard: unix sockets and literal loopback addresses only."""
import os
import socket
import tempfile
import unittest
from unittest import mock

import context  # noqa: F401
import fakes
from target import Target, TargetRefused, TargetUnreachable


class Refusals(unittest.TestCase):
    def test_non_loopback_and_names_are_refused(self):
        for text in (
            "1.2.3.4:80", "10.0.0.1:80", "192.168.1.1:80", "169.254.1.1:80", "0.0.0.0:80", "[::]:80",
            "[::ffff:127.0.0.1]:80", "[::ffff:8.8.8.8]:80", "[2001:db8::1]:80", "[fe80::1%lo]:80",
            "[::1%eth0]:80", "localhost:80", "example.onion:80", "127.0.0.1.example.com:80",
            "127.1:80", "2130706433:80", "0x7f000001:80", "::1:80", "127.0.0.1", "127.0.0.1:0",
            "127.0.0.1:65536", "127.0.0.1:+80", "127.0.0.1: 80", "127.0.0.1:80/x", "user@127.0.0.1:80",
            "[127.0.0.1]:80", "", ":80", "127.0.0.1:８０",
        ):
            with self.subTest(text=text), self.assertRaises(TargetRefused):
                Target.tcp(text)

    def test_loopback_literals_are_accepted(self):
        for text in ("127.0.0.1:8080", "127.255.0.1:1", "[::1]:65535"):
            with self.subTest(text=text):
                Target.tcp(text)

    def test_direct_construction_is_guarded_too(self):
        for args in (("tcp", "8.8.8.8", 80), ("tcp", "localhost", 80), ("udp", "127.0.0.1", 80),
                     ("tcp", "127.0.0.1", None), ("unix", "/nonexistent", None)):
            with self.subTest(args=args), self.assertRaises(TargetRefused):
                Target(*args)

    def test_unix_must_be_a_socket(self):
        with tempfile.NamedTemporaryFile() as f:
            for path in (f.name, os.path.dirname(f.name), "/nonexistent/sock", "", "\0abstract"):
                with self.subTest(path=path), self.assertRaises(TargetRefused):
                    Target.unix(path)

    def test_replaced_socket_is_refused_at_connect(self):
        with fakes.Deny() as server:
            target = Target.unix(server.path)
            os.unlink(server.path)
            open(server.path, "w").close()
            with self.assertRaises(TargetRefused):
                target.connect(1)


class Connecting(unittest.TestCase):
    def test_no_name_resolution(self):
        with fakes.Deny(family="tcp4") as server, mock.patch.object(
            socket, "getaddrinfo", side_effect=AssertionError("DNS")
        ):
            Target.tcp(server.address).connect(1).close()

    def test_unix_connect(self):
        with fakes.Deny() as server:
            Target.unix(server.path).connect(1).close()

    @unittest.skipUnless(fakes.has_ipv6_loopback(), "no IPv6 loopback on this host")
    def test_ipv6_connect(self):
        with fakes.Deny(family="tcp6") as server:
            Target.tcp(server.address).connect(1).close()

    def test_refused_connection_is_unreachable(self):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        with self.assertRaises(TargetUnreachable):
            Target.tcp(f"127.0.0.1:{port}").connect(1)


if __name__ == "__main__":
    unittest.main()
