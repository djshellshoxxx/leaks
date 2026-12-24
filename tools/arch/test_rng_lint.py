#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Seeded failing fixtures for rng_lint.py, and the checked-in tree."""
import pathlib
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import rng_lint  # noqa: E402
from archlib import CannotCheck, HERE, ROOT  # noqa: E402

CLEAN = "pub fn f(b: &mut [u8]) { let _ = getrandom::fill(b); }\n"


def write(root, rel, text):
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


class RngLint(unittest.TestCase):
    def codes(self, source=CLEAN, deps="", kind="dependencies", files=None, allow=""):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            write(root, "Cargo.toml", '[workspace]\nmembers = ["crates/*"]\n')
            write(root, "crates/x/Cargo.toml", f'[package]\nname = "x"\n[{kind}]\n{deps}\n')
            write(root, "crates/x/src/lib.rs", source)
            for rel, text in (files or {}).items():
                write(root, rel, text)
            write(root, "allow.toml", "schema = 1\n" + allow)
            errors, _, _ = rng_lint.check(root, root / "allow.toml")
            return sorted({code for code, _ in errors})

    def test_approved_source(self):
        ok = [CLEAN,
              "pub fn f(b: &mut [u8]) { rustix::rand::getrandom(b); crate::rand::fill(b); }\n",
              "mod rand;\npub use rand::fill as fill_random;\nfn g() { rand::uniform_below(3); }\n",
              "// thread_rng() and /dev/urandom are banned\n/* rand::rng() */\nconst S: &str = \"StdRng\";\n"]
        for source in ok:
            self.assertEqual(self.codes(source), [], source)

    def test_seeded_source_violations(self):
        for line in ["let r = rand::thread_rng();", "let r: u8 = rand::random();", "let r = ::rand::rng();",
                     "use rand::Rng;", "use rand::{rngs::OsRng, Rng};", "extern crate rand;", "use rand as r;",
                     "let r = fastrand::u8(..);", "use rand_chacha::ChaCha20Rng;",
                     "let r = ChaCha8Rng::from_seed([0; 32]);", "let r = StdRng::seed_from_u64(1);",
                     "let s = std::collections::hash_map::RandomState::new();", "let u = Uuid::new_v4();"]:
            self.assertEqual(self.codes(f"pub fn f() {{\n    {line}\n}}\n"), ["RN002"], line)

    def test_random_device(self):
        self.assertEqual(self.codes('const P: &str = "/dev/urandom";\n'), ["RN003"])
        self.assertEqual(self.codes('const P: &str = r"/dev/random";\n'), ["RN003"])

    def test_test_code_is_exempt(self):
        inline = CLEAN + '#[cfg(test)]\nmod tests {\n    fn f() { thread_rng(); let _ = "/dev/urandom"; }\n}\n'
        self.assertEqual(self.codes(inline), [])
        self.assertEqual(self.codes("#[cfg(test)]\nmod t;\n", files={"crates/x/src/t.rs": "use rand::Rng;\n"}), [])
        self.assertEqual(self.codes(files={"crates/x/tests/a.rs": "use rand::Rng;\n"}), [])
        self.assertEqual(self.codes(deps='rand = "=1.0.0"', kind="dev-dependencies"), [])

    def test_feature_gated_and_build_code_is_not_exempt(self):
        gated = '#[cfg(any(test, feature = "t"))]\nfn f() { thread_rng(); }\n'
        self.assertEqual(self.codes(gated), ["RN002"])
        self.assertEqual(self.codes(files={"crates/x/build.rs": "fn main() { thread_rng(); }\n"}), ["RN002"])

    def test_seeded_dependencies(self):
        for name in ["rand", "rand_chacha", "rand_core", "fastrand", "oorandom", "tinyrand", "nanorand", "simple-rng"]:
            self.assertEqual(self.codes(deps=f'{name} = "=1.0.0"'), ["RN001"], name)
        self.assertEqual(self.codes(deps='r = { version = "=1.0.0", package = "rand" }'), ["RN001"])
        self.assertEqual(self.codes(deps='rand = "=1.0.0"', kind="build-dependencies"), ["RN001"])
        target = '[target."cfg(unix)".dependencies]\nrand = "=1.0.0"'
        self.assertEqual(self.codes(deps=target), ["RN001"])
        self.assertEqual(self.codes(deps='getrandom = "=0.4.3"'), [])
        self.assertEqual(self.codes(deps='uuid = { version = "=1.0.0", features = ["v4"] }'), ["RN005"])

    def test_backend_override(self):
        config = {".cargo/config.toml": '[build]\nrustflags = ["--cfg", "getrandom_backend=\\"custom\\""]\n'}
        self.assertEqual(self.codes(files=config), ["RN004"])
        self.assertEqual(self.codes("fn __getrandom_v03_custom() {}\n"), ["RN004"])

    def test_allow_entries(self):
        line = "use rand::Rng;"
        allow = f'[[allow]]\npath = "crates/x/src/lib.rs"\nline = "{line}"\nreason = "r"\n'
        self.assertEqual(self.codes(line + "\n", allow=allow), [])
        self.assertEqual(self.codes(f"{line}\n{line}\n", allow=allow), ["RN002"])  # one entry, one line
        self.assertEqual(self.codes(allow=allow), ["RN006"])  # stale
        self.assertEqual(self.codes(line + "\n", allow=allow.replace('"r"', '""')), ["RN002", "RN006"])

    def test_cannot_check(self):
        with tempfile.TemporaryDirectory() as tmp:
            run = subprocess.run([sys.executable, str(HERE / "rng_lint.py"), "--root", tmp],
                                 capture_output=True, text=True)
            self.assertEqual(run.returncode, 2, run.stderr)
        with self.assertRaises(CannotCheck):
            self.codes(files={"crates/x/Cargo.toml": "[package"})

    def test_repository(self):
        errors, _, _ = rng_lint.check(ROOT)
        self.assertEqual(errors, [])


if __name__ == "__main__":
    unittest.main()
