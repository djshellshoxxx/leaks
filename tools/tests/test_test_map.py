# SPDX-License-Identifier: AGPL-3.0-or-later
"""Self-test for tools/test_map.py."""
import json
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

TOOLS = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(TOOLS))
import lint_io  # noqa: E402
import test_map as T  # noqa: E402
from rust_regions import mask, test_only as only_tests  # noqa: E402

FIX = TOOLS / "tests" / "fixtures" / "test_map"


def run(*args):
    return subprocess.run([sys.executable, str(TOOLS / "test_map.py"), *args],
                          capture_output=True, text=True, timeout=30)


class Report(unittest.TestCase):
    def test_unmentioned_unknown_and_ranges(self):
        r = T.report(FIX)
        self.assertEqual(r["catalog"], {"AT": 3, "ST": 7})
        # ST-004: only "-like". ST-006: non-test source and README. AT-002/003: inside a range.
        self.assertEqual(r["unmentioned"], ["AT-002", "AT-003", "ST-004", "ST-006"])
        self.assertEqual(r["unknown"], ["ST-042"])
        self.assertEqual(r["ranges"], [{"file": "crates/a/fuzz/fuzz_targets/f.rs", "line": 1, "text": "AT-001..003"}])
        self.assertEqual(r["mentioned"]["ST-002"], {"test": ["crates/a/tests/t.rs"]})
        self.assertEqual(r["mentioned"]["ST-007"], {"workflow": [".github/workflows/w.yml"]})
        self.assertEqual(set(r["mentioned"]["AT-001"]), {"fuzz"})

    def test_report_is_not_a_gate_and_is_deterministic(self):
        a, b = run("--root", str(FIX), "--json"), run("--root", str(FIX), "--json")
        self.assertEqual((a.returncode, a.stdout), (0, b.stdout))
        self.assertEqual(json.loads(a.stdout), T.report(FIX))
        t = run("--root", str(FIX))
        self.assertEqual(t.returncode, 0)
        self.assertIn("unmentioned ST: 004 006", t.stdout)

    def test_out_file_and_repository(self):
        with tempfile.TemporaryDirectory() as d:
            out = pathlib.Path(d) / "m.json"
            self.assertEqual(run("--out", str(out)).returncode, 0)
            self.assertGreater(json.loads(out.read_text())["catalog"]["ST"], 100)

    def test_no_catalog_is_exit_2(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(run("--root", d).returncode, 2)


class Copy(unittest.TestCase):
    def tree(self, files):
        d = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d)
        shutil.copytree(FIX, d, dirs_exist_ok=True)
        for path, text in files.items():
            (d / path).parent.mkdir(parents=True, exist_ok=True)
            (d / path).write_text(text)
        return d

    def unmentioned(self, files):
        return T.report(self.tree(files))["unmentioned"]


class NothingInferred(Copy):  # AUD-RM0-LNT-10
    ALL = ["AT-002", "AT-003", "ST-004", "ST-006"]

    def test_the_id_must_start_the_function_name(self):
        self.assertEqual(self.unmentioned({"crates/a/tests/q.rs": "fn quota_trips_at_002_bytes() {}\n"
                                                                 "let st_006_x = 1; mod at_003 {}\n"}), self.ALL)
        self.assertEqual(self.unmentioned({"crates/a/tests/q.rs": "fn at_002_quota() {}\n",
                                           "tools/tests/test_q.py": "def test_st_006_x(self):\n",
                                           "scripts/q.sh": "at_003_check() {\n"}), ["ST-004"])

    def test_only_the_test_items_of_a_src_file_count(self):
        late = "// ST-006 is described here\nfn f() {}\n"
        for head in ("#[cfg(test)]\nmod tests;\n", "#[cfg(test)]\nmod tests {\n fn t() { let s = \"}\"; } // }\n}\n",
                     "#[cfg(test)]\nuse x::y;\n", "// #[cfg(test)]\n", 'const S: &str = "#[cfg(test)]";\n',
                     "#[cfg(not(test))]\nmod t {}\n"):
            self.assertEqual(self.unmentioned({"crates/a/src/b.rs": head + late}), self.ALL, head)
        for text in ("#[cfg(test)]\n#[allow(x)]\nmod t {\n fn a() {}\n // ST-006\n}\n",
                     "fn f() {}\n#[cfg(all(test, unix))]\nmod t { // ST-006\n}\n",
                     "mod t {\n #![cfg(test)]\n fn a() {}\n // ST-006\n}\n",
                     "#[cfg(test)]\nfn f(a: [u8; 4]) { // ST-006\n}\n"):
            self.assertEqual(self.unmentioned({"crates/a/src/b.rs": text}), ["AT-002", "AT-003", "ST-004"], text)

    def test_a_line_that_says_not_covered_is_listed_not_counted(self):
        d = self.tree({"crates/a/tests/n.rs": "// ST-006 is NOT covered here\n// ST-004 is not implemented yet\n"
                                              "// AT-002: arbitrary input never panics\n"})
        r = T.report(d)
        self.assertEqual(r["unmentioned"], ["AT-003", "ST-004", "ST-006"])
        self.assertEqual(r["negated"], [{"file": "crates/a/tests/n.rs", "line": 1, "ids": ["ST-006"]},
                                        {"file": "crates/a/tests/n.rs", "line": 2, "ids": ["ST-004"]}])
        self.assertIn("says not covered (not counted): crates/a/tests/n.rs:1: ST-006", run("--root", str(d)).stdout)

    def test_mask_blanks_comments_and_literals_and_keeps_offsets(self):
        for text, code in (("a /* { /* } */ { */ b", "a" + " " * 19 + "b"), ('r#"{"}"# {', " " * 9 + "{"),
                           ("'{' <'a> '\\'' {", "    <'a>      {"), ('"\\"{" }', " " * 6 + "}"),
                           ("/* {", "    "), ('"{\n{', "  \n "), ("// {\n}", "    \n}"),
                           ("b'{' r\"{\" }", "b" + " " * 9 + "}")):
            self.assertEqual(mask(text), code)
        self.assertEqual(only_tests("a\nb\n#[cfg(test)]\nmod t {}\nc\n"), "\n\n#[cfg(test)]\nmod t {}\n\n")


class FailClosed(Copy):  # AUD-RM0-LNT-09, -11
    def refused(self, d, fragment):
        r = run("--root", str(d))
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn(fragment, r.stderr)

    def test_symlinks(self):
        d = self.tree({})
        shutil.move(d / "crates/a/tests", d / "elsewhere")
        (d / "crates/a/tests").symlink_to(d / "elsewhere")
        self.refused(d, "crates/a/tests: symlink")
        for link in ("crates/a/x.rs", "crates/a/fuzz/target2", "tools"):
            d = self.tree({})
            (d / link).symlink_to(FIX / "specs")
            self.refused(d, "symlink")
        d = self.tree({})
        shutil.move(d / T.CATALOGS[0], d / "x.md")
        (d / T.CATALOGS[0]).symlink_to(d / "x.md")
        self.refused(d, "symlink")

    def test_empty_catalogues(self):
        self.refused(self.tree({c: "nothing\n" for c in T.CATALOGS}), "no ST-/AT- rows")

    def test_build_directory_names_inside_a_crate_are_read(self):
        self.assertEqual(self.unmentioned({"crates/a/tests/target/x.rs": "// ST-006\n",
                                           "crates/a/tests/corpus/x.rs": "// ST-004\n",
                                           "crates/a/target/x/tests/x.rs": "// AT-002\n"}), ["AT-002", "AT-003"])

    def test_bounds_and_unreadable_directories(self):
        d = self.tree({"crates/a/tests/big.rs": "x" * 100})
        with mock.patch.object(lint_io, "MAX_FILES", 2):
            self.assertRaisesRegex(lint_io.CannotCheck, "more than 2 files", T.report, d)
        with mock.patch.object(lint_io.os, "scandir", side_effect=PermissionError(13, "Permission denied", "crates")):
            self.assertRaisesRegex(lint_io.CannotCheck, "Permission denied", T.report, d)
        self.refused(self.tree({"crates/a/tests/big.rs": "x" * (lint_io.MAX_BYTES + 1)}), "larger than")


if __name__ == "__main__":
    unittest.main()
