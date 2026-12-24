#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""rustscan.py against Rust lexing and `cfg(test)` rules.

`MARK` stands for production code: the lints must still see it.
"""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import classification_lint  # noqa: E402
import rustscan  # noqa: E402
from common import load_fixture, materialize  # noqa: E402

GOOD = Path(__file__).resolve().parent / "fixtures" / "classification" / "good.toml"


def production(source: str) -> str:
    """Stripped source with the test regions blanked, as the lints read it."""
    code = rustscan.strip_rust(source)
    live = list(code)
    for a, b in rustscan.test_regions(code)[0]:
        live[a:b] = " " * (b - a)
    return "".join(live)


def test_only(files: dict[str, str], **kwargs) -> set[str]:
    return rustscan.test_only_files({p: rustscan.strip_rust(s) for p, s in files.items()}, **kwargs)


class Tokens(unittest.TestCase):
    def test_escaped_quote_char(self):
        for literal in (r"'\''", r"b'\''"):
            code = rustscan.strip_rust(f"match c {{ {literal}|'\"' => 1, }}\nMARK();\n\"s\";\n")
            self.assertEqual(code, 'match c { ""|"" => 1, }\nMARK();\n"";\n', literal)

    def test_other_literals(self):
        for literal in (
            r"'\\'", r"'\"'", r"'\n'", r"'\0'", r"'\x7f'", r"'\u{10_FFFF}'", "'\"'", "'é'",
            "'\U0001f600'", r"b'\\'", "b'\"'", r'"\"//"', r'"\\"', '"a\\\n b"', r'b"\"/*"',
            'c"//"', r'r"\"', 'r#"a"//b"#', 'r##"a"#/*"##', r'br"\"', 'cr#""/*"#',
        ):
            newlines = "\n" * literal.count("\n")
            self.assertEqual(rustscan.strip_rust(f"f({literal}); MARK"), f"f(\"\"{newlines}); MARK", literal)

    def test_lifetimes_and_labels_are_code(self):
        source = "fn f<'a, 'b>(x: &'a str, y: &'_ T) -> &'static U { 'o: loop { break 'o } } // '\n"
        self.assertEqual(rustscan.strip_rust(source), source.replace("// '", " "))

    def test_comments(self):
        for comment in ("/**/", "/*/ */", "/* /* */ \" */", "/** ' */", "//* \"", "/*! r#\" */"):
            self.assertEqual(rustscan.strip_rust(f"a {comment}\nMARK"), "a  \nMARK", comment)

    def test_shebang_line_is_not_code(self):
        for bom in ("", "\ufeff"):
            code = rustscan.strip_rust(f'{bom}#!/usr/bin/env run "\nMARK();\n"s";\n')
            self.assertEqual(code.split("\n")[1], "MARK();")

    def test_attribute_is_not_a_shebang(self):
        for source in (
            "#![a]", "#! [a]", "#!\n[a]", "#!/**/[a]", "#! /* /* */ */ [a]", "#!// c\n[a]",
        ):
            self.assertIn("[a]", rustscan.strip_rust(source), source)

    def test_marks_are_rust_whitespace(self):
        # U+200E and U+200F separate tokens in Rust but not in Python's `\s`.
        for mark in ("\u200e", "\u200f"):
            self.assertEqual(rustscan.strip_rust(f"unsafe{mark}{{}}"), "unsafe {}")


class CfgTest(unittest.TestCase):
    def assert_production(self, source: str):
        self.assertIn("MARK", production(source), source)

    def assert_test(self, source: str):
        self.assertNotIn("MARK", production(source), source)

    def test_items_stay_test_code(self):
        for source in (
            "#![cfg(test)]\nMARK",
            "//! d\n#![allow(x)]\n#![cfg(test)]\nMARK",
            "\ufeff#![cfg(test)]\nMARK",
            "#[cfg(test)]\nmod t { MARK }",
            "use a;\n#[cfg(test)]\nfn f() { MARK }",
            "mod a {} #[allow(x)] #[cfg(test)] fn f() { MARK }",
            "#![allow(x)]\n#[test]\nfn f() { MARK }",
            "macro_rules! m { () => { $(#[tokio::test] async fn f() { MARK })* }; }",
        ):
            self.assert_test(source)

    def test_inner_attribute_only_at_the_head_of_the_file(self):
        self.assert_production("MARK();\nm!(#![cfg(test)]);")
        self.assert_production("m![#![cfg(test)]];\nMARK")

    def test_generic_parameter_does_not_cover_the_item(self):
        self.assert_production("fn f<#[cfg(test)] const N: usize>() { MARK }")
        self.assert_production("struct S<T, #[cfg(test)] const N: usize> { MARK: T }")

    def test_region_stops_at_the_enclosing_delimiter(self):
        self.assert_production("m! { #[cfg(test)] fn }\nfn live() { MARK }")
        self.assert_production("m! {{ #[cfg(test)] type T }}\nfn live() { MARK }")

    def test_attribute_among_macro_arguments(self):
        self.assert_production("m!(#[cfg(test)] fn f() { MARK });")


class Files(unittest.TestCase):
    def test_declaration_among_macro_arguments(self):
        files = {"src/lib.rs": "m![a; #[cfg(test)] mod v;];", "src/v.rs": ""}
        self.assertEqual(test_only(files), set())

    def test_production_inline_module_of_the_same_name(self):
        lib = "#[cfg(not(test))]\nmod a { mod v; }\n#[cfg(test)]\nmod a;\n"
        files = {"src/lib.rs": lib, "src/a.rs": "", "src/a/v.rs": ""}
        self.assertEqual(test_only(files), set())

    def test_redirect_reaches_below_a_test_file(self):
        for redirect in ('#[path = "a/b.rs"]\nmod b;', 'include!("a/b.rs");'):
            files = {"src/lib.rs": f"mod a;\n{redirect}\n", "src/a.rs": "#![cfg(test)]\nmod b;", "src/a/b.rs": ""}
            self.assertEqual(test_only(files), {"src/a.rs"}, redirect)

    def test_raw_identifier_path_attribute(self):
        lib = '#[cfg(test)]\nmod v;\n#[r#path = "v.rs"]\nmod live;\n'
        self.assertEqual(test_only({"src/lib.rs": lib, "src/v.rs": ""}), set())

    def test_target_root_is_not_test_only(self):
        files = {"src/lib.rs": "#[cfg(test)]\nmod v;", "src/v.rs": "mod w;", "src/w.rs": ""}
        files["src/lib.rs"] += "\n#[cfg(test)]\nmod w;"
        self.assertEqual(test_only(files, roots={"src/v.rs"}), set())


class Lint(unittest.TestCase):
    def findings(self, files: dict[str, str]) -> list[str]:
        fixture = load_fixture(GOOD)
        with tempfile.TemporaryDirectory() as tmp:
            materialize(fixture["files"] | files, Path(tmp))
            return [f"{c} {m}" for c, m in classification_lint.check_fixture(Path(tmp), fixture)]

    def test_bare_cr_does_not_end_a_line_comment(self):
        # rustc ends a line comment at LF only, so this `/*` opens nothing.
        source = "#![forbid(unsafe_code)]\r\n// x\r/*\r\n#![allow(clippy::todo)]\r\n// */\r\n"
        got = self.findings({"crates/candor-app/src/lib.rs": source})
        self.assertIn("LW004 candor-app: crates/candor-app/src/lib.rs:3 allows clippy::todo", got)

    def test_module_of_a_binary_may_be_test_only(self):
        got = self.findings(
            {
                "crates/candor-app/src/bin/t/main.rs": "#![forbid(unsafe_code)]\n#[cfg(test)]\nmod h;\n",
                "crates/candor-app/src/bin/t/h.rs": "#![forbid(unsafe_code)]\n#![allow(clippy::todo)]\n",
            }
        )
        self.assertEqual(got, [])


if __name__ == "__main__":
    unittest.main()
