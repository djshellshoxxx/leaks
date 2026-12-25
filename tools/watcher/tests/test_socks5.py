# SPDX-License-Identifier: AGPL-3.0-or-later
import socket
import time
import unittest
from unittest import mock

import support
import socks5

ONION = support.ONION


def open_to(tor, host=ONION, timeout=2.0):
    return socks5.connect(socks5.parse_proxy(tor.proxy), host, 80, time.monotonic() + timeout)


class Addresses(unittest.TestCase):
    def test_only_a_valid_v3_onion_is_accepted(self):
        self.assertEqual(socks5.check_onion(ONION), ONION)
        flipped = ("b" if ONION[0] == "a" else "a") + ONION[1:]
        for bad in ("example.org", "127.0.0.1", "::1", "", ".onion", "facebookcorewwwi.onion",
                    "www." + ONION, ONION + ".", ONION.upper(), flipped, ONION + ":80",
                    ONION + "\n", "a" * 56 + ".onion"):
            with self.subTest(bad), self.assertRaises(socks5.ProxyError):
                socks5.check_onion(bad)

    def test_proxy_must_be_a_loopback_ip_literal(self):
        self.assertEqual(socks5.parse_proxy("127.0.0.1:9050"), ("127.0.0.1", 9050))
        self.assertEqual(socks5.parse_proxy("[::1]:9050"), ("::1", 9050))
        for bad in ("localhost:9050", "tor:9050", "10.0.0.1:9050", "0.0.0.0:9050", "127.0.0.1",
                    "127.0.0.1:0", "127.0.0.1:65536", "127.0.0.1:x", "::1:9050",
                    "socks5h://127.0.0.1:9050"):
            with self.subTest(bad), self.assertRaises(socks5.ProxyError):
                socks5.parse_proxy(bad)


class Connect(unittest.TestCase):
    def test_sends_the_name_to_the_proxy_and_never_resolves(self):
        with support.FakeTor() as tor:
            targets = []
            real = socket.socket.connect

            def spy(sock, address):
                targets.append(address)
                return real(sock, address)

            no_dns = AssertionError("local name resolution")
            with mock.patch.object(socket, "getaddrinfo", side_effect=no_dns), \
                    mock.patch.object(socket, "gethostbyname", side_effect=no_dns), \
                    mock.patch.object(socket.socket, "connect", spy):
                open_to(tor).close()
            self.assertEqual(targets, [tor.address])
            self.assertEqual(tor.connects, [(1, 3, ONION, 80)])

    def test_each_connection_uses_fresh_isolation_credentials(self):
        with support.FakeTor() as tor:
            for _ in range(3):
                open_to(tor).close()
        self.assertEqual(len(set(tor.auths)), 3)

    def test_accepts_a_domain_bound_address(self):
        with support.FakeTor(mode="domain-bind") as tor:
            open_to(tor).close()

    def test_every_broken_proxy_step_fails(self):
        for mode in ("bad-version", "no-auth", "auth-fail", "refused", "bad-atyp", "short-reply",
                     "reply-version", "reply-reserved"):
            with self.subTest(mode), support.FakeTor(mode=mode) as tor:
                with self.assertRaises(socks5.ProxyError):
                    open_to(tor)
                if mode in ("bad-version", "no-auth", "auth-fail"):
                    self.assertEqual(tor.connects, [])

    def test_silent_proxy_hits_the_deadline(self):
        with support.FakeTor(mode="hang") as tor:
            start = time.monotonic()
            with self.assertRaises(socks5.ProxyError):
                open_to(tor, timeout=0.3)
            self.assertLess(time.monotonic() - start, 2)

    def test_proxy_down_means_no_other_connection(self):
        with support.FakeTor() as tor:
            address = tor.address
        targets = []
        real = socket.socket.connect

        def spy(sock, target):
            targets.append(target)
            return real(sock, target)

        with mock.patch.object(socket.socket, "connect", spy), self.assertRaises(socks5.ProxyError):
            socks5.connect(address, ONION, 80, time.monotonic() + 1)
        self.assertEqual(targets, [address])

    def test_refuses_a_non_onion_target_before_connecting(self):
        with support.FakeTor() as tor:
            with self.assertRaises(socks5.ProxyError):
                open_to(tor, "example.org")
        self.assertEqual(tor.connections, 0)

    def test_no_module_can_open_another_kind_of_connection(self):
        for path in support.WATCHER.glob("*.py"):
            source = path.read_text(encoding="utf-8")
            for banned in ("create_connection", "getaddrinfo", "gethostby", "urllib", "http.client",
                           "ssl", "requests", "subprocess"):
                self.assertNotRegex(source, rf"(?m)^\s*(import|from)\s+{banned}\b|\b{banned}\(",
                                    f"{path.name}: {banned}")


if __name__ == "__main__":
    unittest.main()
