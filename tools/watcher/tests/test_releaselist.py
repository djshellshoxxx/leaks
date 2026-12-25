# SPDX-License-Identifier: AGPL-3.0-or-later
import json
import unittest

import support
import releaselist


def parse(value):
    return releaselist.parse(json.dumps(value).encode())


class ReleaseList(unittest.TestCase):
    def test_round_trip(self):
        self.assertEqual(releaselist.parse(releaselist.dump(support.release())), support.release())

    def test_hostile_or_empty_lists_are_refused(self):
        def edit(fn):
            value = support.release()
            fn(value)
            return value

        cases = {
            "not an object": [],
            "unknown format": edit(lambda r: r.update(format="candor-watcher-release/2")),
            "extra key": edit(lambda r: r.update(skip=True)),
            "no routes": edit(lambda r: r.update(routes=[])),
            "too many routes": edit(lambda r: r.update(routes=r["routes"] * 100)),
            "duplicate route": edit(lambda r: r["routes"].append(dict(r["routes"][0]))),
            "no headers": edit(lambda r: r["routes"][0].update(headers=[])),
            "no CSP": edit(lambda r: r["routes"][0].update(headers=[["A", "b"]])),
            "crlf header": edit(lambda r: r["routes"][0]["headers"].append(["A", "b\r\nC: d"])),
            "bad path": edit(lambda r: r["routes"][0].update(path="//evil.example/")),
            "absolute path": edit(lambda r: r["routes"][0].update(path="http://evil.example/")),
            "bad type": edit(lambda r: r["routes"][0].update(type="any")),
            "static without digest": edit(lambda r: r["routes"][1].pop("body_sha256")),
            "short digest": edit(lambda r: r.update(style_sha256="ab")),
            "bool size": edit(lambda r: r.update(head_bytes=True)),
            "huge body": edit(lambda r: r["routes"][0].update(body_bytes=10**12)),
            "bad language": edit(lambda r: r["routes"][0].update(language='en"/>')),
            "listed cookie": edit(lambda r: r["routes"][0]["headers"].append(["Set-Cookie", "a=b"])),
            "listed padding": edit(lambda r: r["routes"][0]["headers"].append(["X-Pad", "0"])),
        }
        for name, value in cases.items():
            with self.subTest(name), self.assertRaises(releaselist.BadList):
                parse(value)

    def test_a_valid_list_over_the_size_limit_is_refused(self):
        raw = releaselist.dump(support.release())
        releaselist.parse(raw.ljust(releaselist.MAX_BYTES))
        with self.assertRaises(releaselist.BadList):
            releaselist.parse(raw.ljust(releaselist.MAX_BYTES + 1))

    def test_hostile_bytes(self):
        duplicate = releaselist.dump(support.release()).replace(
            b'"format"', b'"head_bytes": 1, "format"', 1)
        for raw in (b"", b"{", b"\xff", b"[" * 100000, b" " * (releaselist.MAX_BYTES + 1), duplicate):
            with self.subTest(raw[:10]), self.assertRaises(releaselist.BadList):
                releaselist.parse(raw)


if __name__ == "__main__":
    unittest.main()
