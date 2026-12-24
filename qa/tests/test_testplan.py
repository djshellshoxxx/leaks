#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
import contextlib
import io
import json
import pathlib
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import testplan  # noqa: E402

PRS = [{"number": 2, "title": "docs only", "labels": []},
       {"number": 1, "title": "intake | <b>x</b>\n| pass", "labels": [{"name": "feature/intake"}]}]
REAL_IDS = ("desk-app", "intake-daemons", "core-services")


def toml(built):
    if built:
        return "".join(f'[[component]]\nid = "{i}"\nbuilt = true\npresent = ["marker"]\n' for i in REAL_IDS)
    return "".join(f'[[component]]\nid = "{i}"\nbuilt = false\nabsent = ["x/{i}"]\nreason = "{i} missing"\n'
                   for i in REAL_IDS)


class Tree(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = pathlib.Path(tmp.name)
        (self.root / testplan.LOCALE_DIR / "en").mkdir(parents=True)
        (self.root / "qa").mkdir()
        (self.root / "marker").write_text("x")
        self.components(built=True)
        self.prs(PRS)

    def components(self, built=True, text=None):
        (self.root / "qa" / "components.toml").write_text(text or toml(built))

    def prs(self, data):
        (self.root / "prs.json").write_text(data if isinstance(data, str) else json.dumps(data))

    def run_tool(self, command, version="1.0.0"):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = testplan.main([command, "--version", version, "--prs", str(self.root / "prs.json"),
                                  "--root", str(self.root)])
        return code, out.getvalue() + err.getvalue()

    @property
    def plan(self):
        return self.root / "qa" / "1.0.0" / "test-plan.md"

    def fill(self):
        text = self.plan.read_text()
        text = text.replace("Release manager: TODO", "Release manager: rm").replace(
            "Date: TODO", "Date: 2026-12-24").replace("RC commit: TODO", "RC commit: " + "a" * 40)
        text = text.replace("| TODO | - | - | - |", "| pass | t1 | 2026-12-24 | run-1 |")
        self.plan.write_text(text)
        return text


class Generate(Tree):
    def test_filled_plan_passes(self):
        self.assertEqual(self.run_tool("generate")[0], 0)
        code, out = self.run_tool("check")
        self.assertEqual(code, 1, out)
        self.fill()
        code, out = self.run_tool("check")
        self.assertEqual(code, 0, out)
        self.assertIn("6 cells, 6 applicable, 1 features; 0 errors", out)

    def test_hostile_title_stays_text(self):
        self.run_tool("generate")
        text = self.plan.read_text()
        self.assertIn("- #1 intake b x /b pass", text)
        self.assertNotIn("<b>", text)

    def test_never_overwrites(self):
        self.run_tool("generate")
        self.fill()
        before = self.plan.read_text()
        self.assertEqual(self.run_tool("generate")[0], 2)
        self.assertEqual(self.plan.read_text(), before)

    def test_unbuilt_is_not_applicable_and_cannot_release(self):
        self.components(built=False)
        self.run_tool("generate")
        text = self.fill()
        why = "desk-app missing; intake-daemons missing; core-services missing"
        self.assertEqual(text.count(f"| not-applicable | - | - | - | {why} |"), 6)
        code, out = self.run_tool("check")
        self.assertEqual(code, 1)
        self.assertIn("nothing was tested", out)
        self.assertEqual(out.count("ERROR"), 1, out)

    def test_unbuilt_cell_cannot_be_marked_pass_or_reworded(self):
        self.components(built=False)
        self.run_tool("generate")
        text = self.fill()
        for old, new in (("| not-applicable | - | - | - |", "| pass | t1 | 2026-12-24 | run-1 |"),
                         ("core-services missing |", "fine |")):
            self.plan.write_text(text.replace(old, new, 1))
            code, out = self.run_tool("check")
            self.assertEqual(code, 1)
            self.assertIn("cell CE-SINGLE / Linux / en: must be not-applicable with the reason", out)

    def test_not_applicable_is_not_a_hand_edit(self):
        self.run_tool("generate")
        text = self.fill()
        row = "| CE-SINGLE | Linux | en | pass | t1 | 2026-12-24 | run-1 | - |"
        self.plan.write_text(text.replace(row, "| CE-SINGLE | Linux | en | not-applicable | - | - | - | no |"))
        code, out = self.run_tool("check")
        self.assertEqual(code, 1)
        self.assertIn("cell CE-SINGLE / Linux / en: status is 'not-applicable'", out)

    def test_locale_added_after_generation_is_missing(self):
        self.run_tool("generate")
        self.fill()
        (self.root / testplan.LOCALE_DIR / "de").mkdir()
        code, out = self.run_tool("check")
        self.assertEqual(code, 1)
        self.assertEqual(out.count("row missing"), 6)

    def test_feature_added_after_generation_is_missing(self):
        self.run_tool("generate")
        self.fill()
        self.prs(PRS + [{"number": 3, "title": "t", "labels": [{"name": "feature/new"}]},
                        {"number": 4, "title": "t", "labels": [{"name": "feature/intake"}]}])
        code, out = self.run_tool("check")
        self.assertEqual(code, 1)
        self.assertIn("feature feature/new: row missing", out)
        self.assertIn("feature feature/intake: PRs differ", out)

    def test_seeded_bad_plan(self):
        self.plan.parent.mkdir()
        self.plan.write_text((HERE / "fixtures" / "plan-seeded-bad.md").read_text())
        code, out = self.run_tool("check")
        self.assertEqual(code, 1, out)
        for expected in ("no release manager", "sign-off: no valid date", "not a full commit id",
                         "feature feature/intake: no tester", "Linux / en: status is 'TODO'",
                         "macOS / en: status is 'fail'", "Windows / en: status is 'not-applicable'",
                         "CE-HARDENED / Linux / en: no valid date", "CE-HARDENED / Linux / en: no evidence",
                         "CE-HARDENED / macOS / en: repeated", "CE-HARDENED / Windows / en: row missing"):
            self.assertIn(expected, out)


class CannotCheck(Tree):
    def assert_2(self, command="generate", version="1.0.0"):
        code, out = self.run_tool(command, version)
        self.assertEqual(code, 2, out)

    def test_bad_pr_lists(self):
        ok = PRS[1]
        for data in ("", "not json", {}, [], [PRS[0]], [ok, ok], [{"number": 1}],
                     [dict(ok, state="OPEN")], [dict(ok, labels=[{"name": "feature/a|b"}])]):
            with self.subTest(data=data):
                self.prs(data)
                self.assert_2()
        (self.root / "prs.json").unlink()
        self.assert_2()

    def test_bad_components(self):
        one = toml(True).split("[[component]]")[1]
        for text in ("", "junk", toml(True) + "[[component]]" + one, "[[component]]" + one,
                     toml(True).replace('["marker"]', '["gone"]'), toml(True).replace('["marker"]', "[]"),
                     toml(False).replace('"x/desk-app"', '"marker"'), toml(False).replace("reason", "note"),
                     toml(True).replace('["marker"]', '["../marker"]')):
            with self.subTest(text=text):
                self.components(text=text or "\n")
                self.assert_2()

    def test_no_locales_bad_version_missing_plan(self):
        self.assert_2(version="../1.0.0")
        self.assert_2("check")
        (self.root / testplan.LOCALE_DIR / "en").rmdir()
        self.assert_2()

    def test_damaged_plan(self):
        self.run_tool("generate")
        text = self.fill()
        for bad in (text.replace("<!-- qa:matrix -->", ""), text.replace("<!-- qa:features -->",
                    "<!-- qa:features -->\n<!--"), text.replace("| CE-SINGLE | Linux |", "| CE-SINGLE |"),
                    text + "<!-- qa:matrix -->\n<!-- qa:end -->\n",
                    text.replace("- Date: 2026-12-24", "- Date: 2026-12-24\n- Date: 2026-12-24")):
            self.plan.write_text(bad)
            self.assert_2("check")


class ThisTree(unittest.TestCase):
    def test_components_match_the_tree_and_nothing_is_applicable(self):
        matrix = testplan.cells(testplan.ROOT)
        self.assertEqual(len(matrix), 6 * len(testplan.locales(testplan.ROOT)))
        self.assertTrue(all(matrix.values()), "a component was built: update this test and qa/README.md")


if __name__ == "__main__":
    unittest.main()
