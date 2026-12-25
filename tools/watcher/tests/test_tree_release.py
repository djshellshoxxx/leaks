# SPDX-License-Identifier: AGPL-3.0-or-later
import base64
import pathlib
import shutil
import tempfile
import unittest

import support
import releaselist
import tree_release


class FromTheTree(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.release = tree_release.build(support.ROOT)
        cls.routes = {r["path"]: r for r in cls.release["routes"]}

    def test_is_a_valid_list_and_deterministic(self):
        raw = releaselist.dump(self.release)
        self.assertEqual(releaselist.parse(raw), self.release)
        self.assertEqual(releaselist.dump(tree_release.build(support.ROOT)), raw)

    def test_watches_the_static_anonymous_routes(self):
        self.assertEqual(sorted(self.routes), [
            "/", "/en/", "/en/login", "/en/new", "/en/safety", "/en/safety/tips", "/en/status",
            "/robots.txt"])

    def test_headers_match_the_tier_w_contract(self):
        names = [n for n, _ in self.routes["/en/"]["headers"]]
        # The order wire_bytes.rs pins (AUD-RM1-SUI-14).
        self.assertEqual(names, [
            "Content-Type", "Content-Length", "Content-Security-Policy", "Cache-Control",
            "Referrer-Policy", "X-Content-Type-Options", "X-Frame-Options",
            "Cross-Origin-Opener-Policy", "Cross-Origin-Embedder-Policy",
            "Cross-Origin-Resource-Policy", "Origin-Agent-Cluster", "Permissions-Policy",
            "X-Robots-Tag", "Content-Language"])
        headers = dict(self.routes["/en/"]["headers"])
        style = base64.b64encode(bytes.fromhex(self.release["style_sha256"])).decode()
        self.assertEqual(headers["Content-Security-Policy"], (
            f"default-src 'none'; style-src 'sha256-{style}'; img-src 'self' data:; "
            "form-action 'self'; frame-ancestors 'none'; base-uri 'none'; "
            "sandbox allow-forms allow-same-origin; require-trusted-types-for 'script'"))
        self.assertTrue(headers["Permissions-Policy"].startswith("accelerometer=(), ambient"))
        self.assertTrue(headers["Permissions-Policy"].endswith("browsing-topics=()"))
        self.assertNotIn("\n", headers["Permissions-Policy"])
        self.assertEqual(headers["Content-Length"], "65536")
        robots = dict(self.routes["/robots.txt"]["headers"])
        self.assertEqual(robots["Content-Type"], "text/plain; charset=utf-8")
        self.assertNotIn("Content-Language", robots)

    def test_stylesheet_is_minified_like_source_ui(self):
        self.assertEqual(tree_release.minify_css("a{}\n/* x\n y */\n  b{c:d} \r\n\n/* z */q"),
                         "a{}b{c:d}q")
        # As the Rust scan does, the "*" of the opener may also close the comment.
        self.assertEqual(tree_release.minify_css("a/*/b"), "ab")
        self.assertEqual(tree_release.minify_css("a{}/* open"), "a{}")

    def test_a_changed_source_shape_fails_closed(self):
        edits = {
            "crates/candor-source-ui/src/page.rs": [
                ('("X-Frame-Options", "DENY".to_owned()),', '("X-Frame-Options", frame()),'),
                ("if clear_site_data {", "h.push((\"X-New\", \"1\".to_owned()));\n    if clear_site_data {"),
                ("pub fn content_security_policy()", "pub fn csp()"),
                ("const HEAD_BYTES: usize", "const HEAD_LEN: usize"),
            ],
            "crates/candor-source-ui/src/locale.rs": [("[Locale::En];", "[Locale::En, Locale::Fr];")],
            "crates/candor-source-ui/src/routes.rs": [('Route::Safety => "/safety",', "")],
            "crates/candor-intake-web/src/token.rs": [
                ("s.push_str(cpre_hex);", 's.push_str(cpre_hex);\n    s.push_str("; Domain=x");')],
            "crates/candor-intake-web/src/limits.rs": [
                ("PRE_SESSION_LIFETIME_SECS: u64 = 15 * 60;",
                 "PRE_SESSION_LIFETIME_SECS: u64 = minutes(15);")],
        }
        for rel, changes in edits.items():
            for old, new in changes:
                with self.subTest(old), tempfile.TemporaryDirectory() as tmp:
                    for name in tree_release.INPUTS:
                        target = pathlib.Path(tmp, name)
                        target.parent.mkdir(parents=True, exist_ok=True)
                        shutil.copy(support.ROOT / name, target)
                    path = pathlib.Path(tmp, rel)
                    text = path.read_text(encoding="utf-8")
                    self.assertIn(old, text)
                    path.write_text(text.replace(old, new, 1), encoding="utf-8")
                    with self.assertRaises(tree_release.CannotGenerate):
                        tree_release.build(pathlib.Path(tmp))

    def test_missing_input(self):
        with tempfile.TemporaryDirectory() as tmp, self.assertRaises(tree_release.CannotGenerate):
            tree_release.build(pathlib.Path(tmp))


if __name__ == "__main__":
    unittest.main()
