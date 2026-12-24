# SPDX-License-Identifier: AGPL-3.0-or-later
"""Self-test for tools/claims_lint.py."""
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

TOOLS = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(TOOLS))
import claims_lint as L  # noqa: E402

FIX = TOOLS / "tests" / "fixtures" / "claims"


def run(*args):
    return subprocess.run([sys.executable, str(TOOLS / "claims_lint.py"), *args],
                          capture_output=True, text=True, timeout=30)


def hits(root, allow=()):
    return {(h.file, h.line, h.rule) for h in L.run_lint(root, allow).errors}


UI = "crates/candor-source-ui"
FTL2, HTML2, RS = f"{UI}/locales/en/wrapped.ftl", f"{UI}/templates/attrs.html", f"{UI}/src/lib.rs"
ASSURANCE = {  # docs/assurance.md: AUD-RM0-LNT-01 and its variants
    1: ["audited"], 3: ["audit passed", "independent audit"], 5: ["audit passed", "independent audit"],
    7: ["audited", "certified"], 9: ["certified"], 11: ["audit passed"],
    13: ["audit passed", "independent audit"], 15: ["certified"], 17: ["audit passed", "external audit"],
    19: ["audited"], 21: ["audited"], 23: ["audited"], 25: ["independent audit"],
    27: ["independent audit"], 29: ["audited"], 31: ["audit passed"], 33: ["external audit"],
    35: ["audited"],
    37: ["independent audit"], 39: ["independent audit"], 41: ["independent audit"],
    43: ["independent audit"], 45: ["independent audit"], 47: ["independent audit"], 49: ["independent audit"],
}
POC_HITS = {("docs/assurance.md", n, rule) for n, rules in ASSURANCE.items() for rule in rules} | {
    # work logs and the runbook are not exempt
    ("docs/handoffs/x.md", 1, "audit passed"), ("docs/handoffs/x.md", 1, "certified"),
    ("docs/handoffs/x.md", 1, "external audit"), ("docs/handoffs/x.md", 1, "independent audit"),
    ("docs/audits/x.md", 1, "audited"), ("docs/CI-QUALIFICATION-RUNBOOK.md", 1, "audited"),
    # AUD-RM0-LNT-12: manifest description, SECURITY.md
    ("crates/x/Cargo.toml", 3, "audited"), ("SECURITY.md", 1, "certified"),
    # AUD-RM0-LNT-05: wrapped, split or hidden wording
    (FTL2, 1, "perfectly anonymous"), (FTL2, 3, "100% secure"), (FTL2, 5, "100% secure"),
    (FTL2, 9, "100% secure"), (FTL2, 11, "100% secure"), (FTL2, 12, "unhackable"), (FTL2, 13, "airtight"),
    (HTML2, 1, "100% secure"), (HTML2, 3, "unhackable"), (HTML2, 4, "unhackable"), (HTML2, 5, "unhackable"),
    (HTML2, 6, "unhackable"), (HTML2, 7, "unhackable"), (HTML2, 8, "unhackable"), (HTML2, 9, "100% secure"),
    (HTML2, 10, "100% secure"), (HTML2, 11, "100% secure"),
    (RS, 1, "100% secure"), (RS, 3, "unhackable"), (RS, 5, "100% secure"), (RS, 7, "unhackable"),
    (RS, 8, "100% secure"), (RS, 9, "perfectly anonymous"),
    ("docs/hidden.md", 1, "unhackable"), ("docs/hidden.md", 3, "unhackable"),
    ("docs/hidden.md", 5, "perfectly anonymous"), ("docs/hidden.md", 8, "100% secure"),
    ("docs/hidden.md", 10, "100% secure"), ("docs/hidden.md", 12, "perfectly anonymous"),
    ("docs/logo.svg", 1, "unhackable"),
}


class Seeded(unittest.TestCase):
    def test_every_seeded_violation_is_found(self):
        ftl = "crates/candor-source-ui/locales/en/a.ftl"
        html = "crates/candor-source-ui/templates/a.html"
        self.assertEqual(hits(FIX / "bad"), POC_HITS | {
            ("README.md", 2, "100% secure"),
            ("README.md", 5, "perfectly anonymous"),
            ("README.md", 8, "audit passed"),
            ("README.md", 10, "audited"),
            ("docs/wiki/Home.md", 3, "certified"),
            ("docs/wiki/Home.md", 5, "untraceable"),
            ("docs/index.html", 1, "military-grade"),
            ("docs/index.html", 1, "guaranteed anonymity"),
            ("docs/index.html", 3, "audited"),
            ("docs/index.html", 4, "audited"),
            ("docs/index.html", 5, "independent audit"),
            ("README.md", 8, "independent audit"),
            ("crates/x/README.md", 1, "unhackable"),
            (ftl, 1, "unhackable"),
            (html, 1, "100% secure"),
            (html, 1, "untraceable"),
        })
        self.assertEqual(run("--root", str(FIX / "bad")).returncode, 1)

    def test_negation_alone_does_not_excuse_an_absolute_claim(self):
        # "Candor is not only unhackable" must not pass: absolutes need an explicit allow entry.
        d = tree(self, "Candor is not only unhackable.\n")
        self.assertEqual(hits(d), {("README.md", 1, "unhackable")})

    def test_unrelated_negation_does_not_qualify_audited(self):
        d = tree(self, "Candor was audited, so there is no need to worry.\n")
        self.assertEqual(hits(d), {("README.md", 1, "audited")})


def tree(case, readme):
    """A copy of the clean fixture (every scanned area present) with another README.md."""
    d = pathlib.Path(tempfile.mkdtemp())
    case.addCleanup(shutil.rmtree, d)
    shutil.copytree(FIX / "good", d, dirs_exist_ok=True)
    (d / "README.md").write_text(readme)
    return d


class Allow(unittest.TestCase):
    def test_allow_is_per_file_and_per_sentence(self):
        s = 'Candor is not "unhackable".'
        d = tree(self, s + " It is unhackable.\n")
        self.assertEqual(hits(d, [("README.md", s, "negates")]), {("README.md", 1, "unhackable")})
        self.assertEqual(len(L.run_lint(d, [("docs/none.md", s, "negates")]).errors), 2)
        self.assertEqual(len(L.run_lint(d, [("docs/a.md", s, "negates")]).errors), 3)  # + stale entry

    def test_stale_allow_entry_is_an_error(self):
        d = tree(self, "Nothing to see.\n")
        res = L.run_lint(d, [("README.md", "Gone sentence.", "x")])
        self.assertEqual([h.rule for h in res.errors], ["stale allow entry"])

    def test_debt_is_reported_and_a_fixed_entry_is_a_warning(self):
        d = tree(self, "Candor was audited.\n")
        entry = [("README.md", "Candor was audited.", "2026-12-24: owner asked")]
        res = L.run_lint(d, (), entry)
        self.assertEqual((res.errors, [h.rule for h in res.debt], res.warnings), ([], ["audited"], []))
        (d / "README.md").write_text("Fine.\n")
        res = L.run_lint(d, (), entry)
        self.assertEqual((res.errors, res.debt, len(res.warnings)), ([], [], 1))


class Clean(unittest.TestCase):
    def test_qualified_wording_passes(self):
        self.assertEqual(hits(FIX / "good"), set())

    def test_repository_passes(self):
        r = run()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)


class FailClosed(unittest.TestCase):
    def test_exit_2(self):
        d = tree(self, "x" * (L.MAX_BYTES + 1))
        self.assertEqual(run("--root", str(d)).returncode, 2)
        self.assertEqual(run("--root", str(d / "nope")).returncode, 2)

    def refused(self, d, fragment):
        r = run("--root", str(d))
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn(fragment, r.stderr)

    def test_an_area_without_files_is_refused(self):
        empty = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, empty)
        self.refused(empty, "nothing to scan for: README.md, SECURITY.md")
        for gone, area in (("README.md", "README.md"), ("docs", "docs/"), ("crates/x/README.md", "crate READMEs"),
                           (f"{UI}/locales", "UI catalogue"), (f"{UI}/templates", "UI templates"),
                           (f"{UI}/src", "UI sources")):
            d = tree(self, "x\n")
            shutil.rmtree(d / gone) if (d / gone).is_dir() else (d / gone).unlink()
            self.refused(d, f"nothing to scan for: {area}")

    def test_symlinks_are_refused(self):
        for link in ("docs/wiki", "docs/b.md", "docs/logo.png", f"{UI}/locales/de", "crates/y"):
            d = tree(self, "x\n")
            target = FIX / "bad" / "docs" / ("wiki" if "." not in link else "index.html")
            (d / link).symlink_to(target, target_is_directory=target.is_dir())
            self.refused(d, "symlink")
        d = tree(self, "x\n")
        shutil.rmtree(d / "docs")
        (d / "docs").symlink_to(FIX / "bad" / "docs")
        self.refused(d, "symlink")

    def test_unknown_file_types_are_refused_not_skipped(self):
        d = tree(self, "x\n")
        (d / "docs/claim.rtf").write_text("unhackable")
        self.refused(d, "unknown file type")
        (d / "docs/claim.rtf").unlink()
        (d / "docs/logo.png").write_bytes(b"\x89PNG")
        self.assertEqual(hits(d), set())

    def test_not_utf8_is_refused(self):
        d = tree(self, "x\n")
        (d / "docs/a.md").write_bytes(b"\xff\xfe")
        self.refused(d, "not UTF-8")

    def test_claim_words_in_one_sentence_are_bounded(self):
        self.assertRaises(L.CannotCheck, L.find, "audited, " * 201)
        self.assertEqual(len(L.find("audited, " * 200)), 200)

    def test_count_bounds(self):
        d = tree(self, "One. Two. Three. It is unhackable. It is unhackable.\n")
        for name in ("MAX_FILES", "MAX_TOTAL", "MAX_SENTENCES", "MAX_HITS"):
            with self.subTest(name), mock.patch.object(L, name, 1):
                self.assertRaises(L.CannotCheck, L.run_lint, d, ())


class Hostile(unittest.TestCase):
    """AUD-RM0-LNT-06: a small file must not stall the job. The old lint took minutes."""

    def test_quadratic_inputs_finish(self):
        size = 256 * 1024
        for name, unit, codes in (
                ("comment openers", "<!--", {0}), ("empty comments", "<!---->", {0}),
                ("claims in one sentence", "audited, ", {2}), ("one claim per line", "audited x\n", {2}),
                ("one claim per paragraph", "audited x\n\n", {2}),
                ("bound claims", "not audited x\n\n", {0}), ("pass and audit", "passed audit ", {2}),
                ("unclosed tags", "<a", {0}), ("one long tag name", "a", {0}), ("braces", '{"', {0}),
                ("links", "](", {0}), ("quotes", "> ", {0}), ("sentences", ". ", {0}),
                ("hyphens", "un-", {0}), ("spaces", " ", {0}), ("line ends", "\n", {0})):
            with self.subTest(name):
                d = tree(self, "<" * (name == "one long tag name") + unit * (size // len(unit)))
                r = subprocess.run([sys.executable, "-c", CPU, str(TOOLS), str(d)],
                                   capture_output=True, text=True, timeout=60)
                code, cpu = r.stdout.split()
                self.assertIn(int(code), codes, r.stderr)
                self.assertLess(float(cpu), 5.0, name)


CPU = """
import sys, time
sys.path.insert(0, sys.argv[1])
import claims_lint as L
try:
    code = 1 if L.run_lint(sys.argv[2], ()).errors else 0
except L.CannotCheck:
    code = 2
print(code, time.process_time())
"""


if __name__ == "__main__":
    unittest.main()
