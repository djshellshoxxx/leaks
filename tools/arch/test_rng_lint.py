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

    def test_redirected_files_are_production_code(self):
        bad = "pub fn g() { thread_rng(); }\n"
        for source, rel in [('#[path = "../tests/h.rs"]\nmod h;\n', "crates/x/tests/h.rs"),
                            ('include!("../fuzz/h.rs");\n', "crates/x/fuzz/h.rs"),
                            ('include!("h.inc");\n', "crates/x/src/h.inc"),
                            ('#[cfg_attr(unix, path = "../tests/h.rs")]\npub(crate) mod h;\n', "crates/x/tests/h.rs"),
                            ('#[cfg(test)]\nmod t;\ninclude!("t.rs");\n', "crates/x/src/t.rs")]:
            self.assertEqual(self.codes(source, files={rel: bad}), ["RN002"], source)
        device = {"crates/x/tests/h.rs": 'const P: &str = "/dev/urandom";\n'}
        self.assertEqual(self.codes('#[path = "../tests/h.rs"]\nmod h;\n', files=device), ["RN003"])
        chain = {"crates/x/tests/h.rs": "mod deeper;\n", "crates/x/tests/deeper.rs": bad}
        self.assertEqual(self.codes('#[path = "../tests/h.rs"]\nmod h;\n', files=chain), ["RN002"])
        script = {"crates/x/build.rs": "mod tests;\nfn main() {}\n", "crates/x/tests/mod.rs": bad}
        self.assertEqual(self.codes(files=script), ["RN002"])
        example = {"crates/x/examples/e.rs": '#[path = "../tests/h.rs"]\nmod h;\n', "crates/x/tests/h.rs": bad}
        self.assertEqual(self.codes(files=example), ["RN002"])
        lib = '[lib]\npath = "tests/lib.rs"'
        with_lib = {"crates/x/Cargo.toml": f'[package]\nname = "x"\n{lib}\n', "crates/x/tests/lib.rs": bad}
        self.assertEqual(self.codes(files=with_lib), ["RN002"])

    def test_redirects_that_cannot_be_followed(self):
        for source in ['include!(concat!(env!("OUT_DIR"), "/g.rs"));\n', 'include!("missing.rs");\n',
                       'include!("../../../../outside.rs");\n', 'mod a { #[path = "b.rs"] mod b; }\n',
                       '#[path = "d"]\nmod a { mod b; }\n']:
            with self.assertRaises(CannotCheck, msg=source):
                self.codes(source)

    def test_redirects_in_test_code_comments_and_data_are_ignored(self):
        for source in ['#[cfg(test)]\n#[path = "../tests/h.rs"]\nmod h;\n',
                       '#[cfg(test)]\nmod t { include!("missing.rs"); }\n',
                       '// include!("missing.rs");\n/* #[path = "missing.rs"] */\n',
                       'const S: &str = "include!(x)";\n', 'const S: &str = include_str!("missing.txt");\n']:
            self.assertEqual(self.codes(source), [], source)

    def test_exemption_ends_with_the_test_item(self):
        self.assertEqual(self.codes("pub fn f() { thread_rng(); } #[cfg(test)] mod t {}\n"), ["RN002"])
        self.assertEqual(self.codes('#[cfg(test)] mod t {} const P: &str = "/dev/urandom";\n'), ["RN003"])
        self.assertEqual(self.codes("#[cfg(test)] mod t { fn f() { thread_rng(); } }\n"), [])

    def test_further_generators(self):
        for name in ["urandom", "xorshift", "xoshiro", "mt19937", "ring"]:
            self.assertEqual(self.codes(deps=f'{name} = "=1.0.0"'), ["RN001"], name)
        for line in ["openssl::rand::rand_bytes(&mut b)?;", "use openssl::rand;", "use ring::{digest, rand};",
                     "let r = ring::rand::SystemRandom::new();", "rand::fill(&mut b);", "use rand::*;",
                     "use xorshift::XorShiftRng;"]:
            self.assertEqual(self.codes(f"pub fn f() {{\n    {line}\n}}\n"), ["RN002"], line)

    def test_uuid_feature_table(self):
        uuid = 'uuid = "=1.0.0"\n[features]\n'
        self.assertEqual(self.codes(deps=uuid + 'default = ["uuid/v4"]'), ["RN005"])
        self.assertEqual(self.codes(deps=uuid + 'x = ["uuid?/v7"]'), ["RN005"])
        self.assertEqual(self.codes(deps=uuid + 'x = ["uuid/serde"]'), [])

    def test_backend_override_outside_cargo_files(self):
        flag = "RUSTFLAGS='--cfg getrandom_backend=\"custom\"'\n"
        for rel in ["Makefile", ".github/workflows/ci.yml", "scripts/release-rustflags", "deploy/build.sh"]:
            self.assertEqual(self.codes(files={rel: flag}), ["RN004"], rel)
        self.assertEqual(self.codes(files={"docs/a.md": flag}), [])

    def test_spaced_and_split_paths(self):
        for body in ["use rand ::fill;", "rand :: fill(&mut b);", "rand\n::fill(&mut b);",
                     "rand::\n    fill(&mut b);", "rand\n// c\n::fill(&mut b);", "use ::rand;",
                     "pub use ::rand as r;", "use\n::rand;", "use {std, rand};", "use ::{rand as r};",
                     "use openssl::{\n    rand,\n};", "use std::collections::{\n    hash_map::RandomState,\n};"]:
            self.assertEqual(self.codes(f"pub fn f() {{\n{body}\n}}\n"), ["RN002"], body)
        # A local `mod rand` stays usable however the path is laid out.
        self.assertEqual(self.codes("mod rand;\npub use self ::rand :: fill;\nfn g() {\n    rand\n::f(); }\n"), [])

    def test_leading_path_keeps_its_root(self):
        # A `::rand` after an arrow, a comparison, a shift, a keyword or a lifetime starts a path.
        for body in ["match n {\n _ => ::rand::random::<u8>(),\n }", "0 => ::rand::fill(b),",
                     "_ =>\n ::rand::random::<u8>(),", "_ =>::rand::random::<u8>(),",
                     "a > ::rand::random::<u8>()", "a >> ::rand::random::<u8>()",
                     "a >>\n ::rand::random::<u8>()", "while ::rand::random() {}",
                     "while\n ::rand::random() {}"]:
            self.assertEqual(self.codes(f"pub fn f() {{\n{body}\n}}\n"), ["RN002"], body)
        for item in ["pub fn g() -> ::rand::rngs::OsRng { todo!() }\n",
                     "pub fn g() ->::rand::rngs::OsRng { todo!() }\n",
                     "pub struct S(pub ::rand::rngs::OsRng);\n",
                     "pub struct S<'a>(&'a ::rand::rngs::OsRng);\n"]:
            self.assertEqual(self.codes(item), ["RN002"], item)
        # After a name or a generic-closing `>` the path goes on, so it is not the rand crate.
        for body in ["self ::rand ::fill(b);", "crate\n ::rand::fill(b);"]:
            self.assertEqual(self.codes(f"mod rand;\nfn g() {{\n{body}\n}}\n"), [], body)

    def test_leading_path_after_a_generic_list(self):
        # `>` also closes the generic list of an `impl`, so it never shows that a path goes on.
        for item in ["impl<T> ::rand::distr::Distribution<T> for S {}", "impl<'a> ::rand::RngCore for S<'a> {}",
                     "unsafe impl<const N: usize> ::rand::Fill for S<N> {}", "impl<T>::rand::Fill for S<T> {}",
                     "impl<T>rand::Fill for S<T> {}", "impl<T>\n::rand::Fill for S<T> {}"]:
            self.assertEqual(self.codes(item + "\n"), ["RN002"], item)

    def test_manifest_target_under_src_keeps_its_child_modules(self):
        manifest = '[package]\nname = "x"\n[[bin]]\nname = "e"\npath = "src/tool/entry.rs"\n'
        files = {"crates/x/Cargo.toml": manifest, "crates/x/src/tool/entry.rs": "mod h;\nfn main() {}\n",
                 "crates/x/src/tool/h.rs": "pub fn g() { thread_rng(); }\n"}
        self.assertEqual(self.codes("#[cfg(test)]\nmod tool;\n", files=files), ["RN002"])

    def test_c_library_randomness(self):
        for call in ["RAND_bytes(p, n)", "ffi::RAND_priv_bytes(p, n)", "RAND_pseudo_bytes(p, n)",
                     "RAND_bytes_ex(c, p, n, 0)"]:
            self.assertEqual(self.codes(f"pub fn f() {{\n    unsafe {{ {call}; }}\n}}\n"), ["RN002"], call)

    def test_suffixed_generator_crates(self):
        for name in ["xorshift-rs", "xorshift128plus", "simple_xoshiro256", "mt19937-64", "fastrand2"]:
            self.assertEqual(self.codes(deps=f'{name} = "=1.0.0"'), ["RN001"], name)
        for name in ["ring-buffer", "xorshifting"]:
            self.assertEqual(self.codes(deps=f'{name} = "=1.0.0"'), [], name)

    def test_renamed_include_cannot_be_followed(self):
        for source in ['use std::include as inc;\ninc!("h.inc");\n',
                       'pub(crate) use core::{\n    include as inc,\n};\n']:
            with self.assertRaises(CannotCheck, msg=source):
                self.codes(source)
        for source in ['#[cfg(test)]\nmod t { use std::include as inc; }\n', "fn f(include: u8) { let _ = include as u64; }\n",
                       "// use std::include as inc;\n"]:
            self.assertEqual(self.codes(source), [], source)

    def test_concatenated_device_path(self):
        for expr in ['concat!("/dev/","urandom")', 'concat!(\n    "/dev/",\n    r"random",\n)',
                     "concat!(\"/dev/\", 'u', \"random\")", 'concat!("/de", /* "x" */ "v/urandom")',
                     'concat!(concat!("/dev", "/"), "urandom")']:
            self.assertEqual(self.codes(f"const P: &str = {expr};\n"), ["RN003"], expr)
        for source in ['const P: &str = concat!("/dev/", "null");\n',
                       '#[cfg(test)]\nmod t { const P: &str = concat!("/dev/", "urandom"); }\n',
                       '// concat!("/dev/", "urandom")\n']:
            self.assertEqual(self.codes(source), [], source)

    def test_path_dependency_outside_the_scanned_crates(self):
        package = '[package]\nname = "h"\n'
        for target in ["../../vendor/h", "../x/fuzz", "../../../outside", "/opt/h"]:
            deps = f'h = {{ path = "{target}" }}'
            files = {"vendor/h/Cargo.toml": package, "crates/x/fuzz/Cargo.toml": package}
            for kind in ["dependencies", "build-dependencies", 'target."cfg(unix)".dependencies']:
                self.assertEqual(self.codes(deps=deps, kind=kind, files=files), ["RN007"], (target, kind))
            self.assertEqual(self.codes(deps=deps, kind="dev-dependencies", files=files), [], target)
        inherited = {"Cargo.toml": '[workspace]\nmembers = ["crates/*"]\n[workspace.dependencies]\n'
                                   'h = { path = "vendor/h" }\n', "vendor/h/Cargo.toml": package}
        self.assertEqual(self.codes(deps="h.workspace = true", files=inherited), ["RN007"])
        sibling = {"crates/y/Cargo.toml": '[package]\nname = "y"\n', "crates/y/src/lib.rs": CLEAN}
        self.assertEqual(self.codes(deps='y = { path = "../y" }', files=sibling), [])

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
