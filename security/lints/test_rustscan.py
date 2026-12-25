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

sys.path.insert(1, str(Path(__file__).resolve().parents[2] / "tools" / "arch"))
import rng_lint  # noqa: E402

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

    def test_shebang_follows_rustc(self):
        # rustc drops line 1 unless the next token after whitespace and
        # non-doc comments is `[`. An unterminated comment is such a comment.
        for first in (
            "#!/*", "#! /* a", "#!/* /* */", "#!/* c */ x", "#!/** d */[a]", "#!/*! d */[a]",
            "#!/// d", "#!//! d", "#!\xa0[a]", "#!\x1c[a]",
        ):
            for bom in ("", "\ufeff"):
                source = f"{bom}{first}\nMARK\n"
                self.assertEqual(rustscan.strip_rust(source).split("\n")[1], "MARK", first)
                self.assertEqual(rng_lint.mask(source)[0].split("\n")[1], "MARK", first)

    def test_prefix_r_inside_another_token_opens_no_raw_string(self):
        # A lifetime, a literal suffix or a raw identifier ends the token, so
        # the `"` after it starts an ordinary string holding `\"/*`.
        text = r'''"x\"/*"'''
        for before in (
            "'r", "'br", "'_r", "'\u00e9", "'r#r", '"a"r', '"a"br', "'a'r", "b'a'r", 'r"a"r',
            'r#"a"#r', '"a"x\u0301r', "r#r#", "r#br#",
        ):
            source = f"m!{{{before}{text}}}\nMARK\n"
            for code in (rustscan.strip_rust(source), rng_lint.mask(source)[0]):
                self.assertEqual(code.split("\n")[1], "MARK", before)

    def test_raw_identifiers_and_lifetimes_stay_code(self):
        source = "fn r#fn<'r, 'r#a>(r#type: &'r u8) { r#br }"
        self.assertEqual(rustscan.strip_rust(source), source)
        self.assertEqual(rng_lint.mask(source)[0], source)

    def test_attribute_text_drops_raw_prefixes(self):
        got = [a[3] for a in rustscan.attributes("#[r#cfg_attr(unix, r#path = x)] # [ r#allow(a::r#b) ]")]
        self.assertEqual(got, ["#[cfg_attr(unix,path=x)]", "#[allow(a::b)]"])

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

    def test_macro_argument_after_a_delimiter(self):
        # The macro may drop the attribute and keep the item.
        for source in (
            "keep! { #[cfg(test)] fn f() { MARK } }",
            "a::keep ! { x; #[cfg(test)] fn f() { MARK } }",
            "keep!([x] #[cfg(test)] fn f() { MARK });",
            "keep![{} #[test] fn f() { MARK }];",
            "keep! { mod m { #[cfg(test)] fn f() { MARK } } }",
            "macro_rules! m { () => { keep! { #[cfg(test)] fn f() { MARK } } }; }",
        ):
            self.assert_production(source)

    def test_attribute_outside_a_macro_argument(self):
        for source in (
            "m! {}\n#[cfg(test)]\nfn f() { MARK }",
            "fn f() -> ! { loop {} }\n#[cfg(test)]\nmod t { m! { MARK } }",
            "#[cfg(test)]\nmod t { keep! { #[test] fn f() { MARK } } }",
        ):
            self.assert_test(source)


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

    def test_auto_target_is_not_test_only(self):
        for lib, extra in (
            ("main", {"src/main.rs": ""}),
            ("bin", {"src/bin.rs": "", "src/bin/tool.rs": ""}),
            ("bin", {"src/bin.rs": "", "src/bin/tool/main.rs": ""}),
        ):
            files = {"crates/x/src/lib.rs": f"#[cfg(test)]\nmod {lib};\n"}
            files |= {f"crates/x/{p}": s for p, s in extra.items()}
            self.assertNotIn(list(files)[-1], test_only(files), extra)
        files = {"crates/x/src/lib.rs": '#[cfg(test)]\n#[path = "x"]\nmod a;\n', "crates/x/build.rs": ""}
        self.assertEqual(test_only(files), set())
        # A module that only shares a build script's name is an ordinary module.
        files = {"crates/x/src/lib.rs": "#[cfg(test)]\nmod build;\n", "crates/x/src/build.rs": ""}
        self.assertEqual(test_only(files), {"crates/x/src/build.rs"})

    def test_module_of_a_target_below_a_test_tree(self):
        files = {
            "src/lib.rs": "#[cfg(test)]\nmod bin;\n",
            "src/bin.rs": "",
            "src/bin/tool/main.rs": "mod h;",
            "src/bin/tool/h.rs": "mod i;",
            "src/bin/tool/h/i.rs": "",
            "src/bin/t.rs": "",
        }
        self.assertEqual(test_only(files), {"src/bin.rs"})

    def test_any_module_of_a_target_below_a_test_tree(self):
        main, tool = "src/bin/tool/main.rs", "src/bin/tool"
        for source, modules in (
            ("mod h;", {f"{tool}/h/mod.rs": ""}),
            ("mod h;", {f"{tool}/h/mod.rs": "mod i;", f"{tool}/h/i.rs": ""}),
        ):
            files = {"src/lib.rs": "#[cfg(test)]\nmod bin;\n", "src/bin.rs": "", main: source} | modules
            self.assertEqual(test_only(files), {"src/bin.rs"}, source)
        for source, path in (("mod inner { mod h; }", "inner/h.rs"), ("mod a { mod b { mod h; } }", "a/b/h/mod.rs")):
            files = {"src/lib.rs": "#[cfg(test)]\nmod bin;\n", "src/bin.rs": "", main: source, f"{tool}/{path}": ""}
            self.assertEqual(test_only(files), set(), source)

    def test_nested_declaration_that_cannot_be_placed(self):
        # `h` is src/a/b/h.rs, a directory this reader does not work out.
        files = {
            "src/lib.rs": "mod a;",
            "src/a.rs": "#[cfg(test)]\nmod b;\nfn f() {}",
            "src/main.rs": "mod a { pub mod b { pub mod h; } }",
            "src/a/b.rs": "",
            "src/a/b/h.rs": "",
        }
        self.assertEqual(test_only(files), set())

    def test_inline_module_pulls_in_no_file(self):
        files = {"src/lib.rs": "#[cfg(not(test))]\nmod a {}\n#[cfg(test)]\nmod a;\n", "src/a.rs": ""}
        self.assertEqual(test_only(files), {"src/a.rs"})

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

    def test_modules_of_a_binary_below_a_test_tree(self):
        main = "#![forbid(unsafe_code)]\n"
        bad = "#![allow(clippy::todo)]\n"
        for source, path in (("mod h;", "h/mod.rs"), ("mod inner { mod h; }", "inner/h.rs")):
            got = self.findings(
                {
                    "crates/candor-app/src/lib.rs": "#![forbid(unsafe_code)]\n#[cfg(test)]\nmod bin;\n",
                    "crates/candor-app/src/bin.rs": main,
                    "crates/candor-app/src/bin/tool/main.rs": f"{main}{source}\n",
                    f"crates/candor-app/src/bin/tool/{path}": bad,
                }
            )
            self.assertIn(f"LW004 candor-app: crates/candor-app/src/bin/tool/{path}:1 allows clippy::todo", got)

    def test_visibility_spacing_does_not_hide_a_module(self):
        for head in ("pub (crate) mod", "pub(crate)mod", "pub (in crate) unsafe mod", "pub mod"):
            source = f"#![forbid(unsafe_code)]\n#[allow(clippy::todo)]\n{head} m {{}}\n"
            got = self.findings({"crates/candor-app/src/lib.rs": source})
            self.assertIn("LW004 candor-app: crates/candor-app/src/lib.rs:2 allows clippy::todo", got, head)

    def test_modules_of_a_target_below_a_non_production_directory(self):
        for where in ("tests", "benches", "fuzz", "examples"):
            got = self.findings(
                {
                    "crates/candor-app/Cargo.toml": '[package]\nname = "candor-app"\n[lints]\nworkspace = true\n'
                    f'[[bin]]\nname = "t"\npath = "{where}/t/main.rs"\n',
                    f"crates/candor-app/{where}/t/main.rs": "#![forbid(unsafe_code)]\nmod h;\n",
                    f"crates/candor-app/{where}/t/h.rs": "#![allow(clippy::todo)]\n",
                }
            )
            self.assertIn(f"LW004 candor-app: crates/candor-app/{where}/t/h.rs:1 allows clippy::todo", got)

    def test_redirect_into_a_non_production_directory(self):
        for source in ('#[path = "../tests/h.rs"]\npub mod h;', 'include!("../tests/h.rs");'):
            got = self.findings(
                {
                    "crates/candor-app/src/lib.rs": f"#![forbid(unsafe_code)]\n{source}\n",
                    "crates/candor-app/tests/h.rs": "#![allow(clippy::todo)]\n",
                }
            )
            self.assertIn("LW004 candor-app: crates/candor-app/tests/h.rs:1 allows clippy::todo", got, source)

    def test_redirect_inside_test_code_changes_nothing(self):
        got = self.findings(
            {
                "crates/candor-app/src/lib.rs": '#![forbid(unsafe_code)]\n#[cfg(test)]\n#[path = "../tests/h.rs"]\nmod h;\n',
                "crates/candor-app/tests/h.rs": "#![allow(clippy::todo)]\n",
            }
        )
        self.assertEqual(got, [])

    def test_test_directories_are_not_production(self):
        got = self.findings({"crates/candor-app/tests/it.rs": "#![allow(clippy::todo)]\n"})
        self.assertEqual(got, [])

    def test_shebang_before_an_open_comment(self):
        source = "#!/*\n#![allow(clippy::todo)]\npub fn f() { unsafe {} }\n"
        got = self.findings({"crates/candor-app/src/m.rs": source})
        self.assertIn("LW004 candor-app: crates/candor-app/src/m.rs:2 allows clippy::todo", got)
        self.assertIn("US002 unsafe code outside the allow-list: crates/candor-app/src/m.rs:3", got)


class RngLint(unittest.TestCase):
    """rng_lint.py reads Rust through rustscan.py."""

    BAD = "pub fn g() { thread_rng(); }\n"

    def codes(self, lib: str, files: dict[str, str] | None = None) -> list[str]:
        tree = {
            "Cargo.toml": '[workspace]\nmembers = ["crates/*"]\n',
            "crates/x/Cargo.toml": '[package]\nname = "x"\n',
            "crates/x/src/lib.rs": lib,
            "allow.toml": "schema = 1\n",
        }
        tree |= {f"crates/x/{p}": s for p, s in (files or {}).items()}
        with tempfile.TemporaryDirectory() as tmp:
            materialize(tree, Path(tmp))
            errors, _, _ = rng_lint.check(Path(tmp), Path(tmp) / "allow.toml")
            return sorted({code for code, _ in errors})

    def test_shebang_before_an_open_comment(self):
        self.assertEqual(self.codes("#!/*\n" + self.BAD), ["RN002"])
        self.assertEqual(self.codes('#!/*\nconst P: &str = "/dev/urandom";\n'), ["RN003"])

    def test_prefix_r_inside_another_token(self):
        for before in ("'r", '"a"r', "r#r#"):
            source = f"m!{{{before}" + r'''"x\"/*"}''' + "\n" + self.BAD
            self.assertEqual(self.codes(source), ["RN002"], before)

    def test_test_declaration_does_not_exempt_a_binary(self):
        main = {"src/main.rs": "fn main() { thread_rng(); }\n"}
        self.assertEqual(self.codes("#[cfg(test)]\nmod main;\n", main), ["RN002"])
        tool = {"src/bin.rs": "", "src/bin/tool.rs": "fn main() { thread_rng(); }\n"}
        self.assertEqual(self.codes("#[cfg(test)]\nmod bin;\n", tool), ["RN002"])
        child = {"src/bin.rs": "", "src/bin/tool/main.rs": "mod h;\nfn main() {}\n", "src/bin/tool/h.rs": self.BAD}
        self.assertEqual(self.codes("#[cfg(test)]\nmod bin;\n", child), ["RN002"])

    def test_raw_identifier_redirect_is_followed(self):
        for attr in ('r#path = "../tests/h.rs"', 'r#cfg_attr(unix, path = "../tests/h.rs")',
                     'cfg_attr(unix, r#path = "../tests/h.rs")'):
            self.assertEqual(self.codes(f"#[{attr}]\nmod h;\n", {"tests/h.rs": self.BAD}), ["RN002"], attr)

    def test_direction_marks_do_not_hide_a_redirect(self):
        files = {"tests/h.rs": self.BAD}
        for attr in ('#\u200e[path = "../tests/h.rs"]', '#[path\u200f= "../tests/h.rs"]'):
            self.assertEqual(self.codes(f"{attr}\nmod h;\n", files), ["RN002"], ascii(attr))
        with self.assertRaises(rng_lint.CannotCheck):
            self.codes('include\u200e!("../tests/h.rs");\n', files)

    def test_attribute_on_a_macro_argument(self):
        source = (
            "macro_rules! keep { (#[$a:meta] $i:item) => { $i } }\n"
            "keep! { #[cfg(test)] fn live() { thread_rng(); } }\n"
        )
        self.assertEqual(self.codes(source), ["RN002"])


if __name__ == "__main__":
    unittest.main()
