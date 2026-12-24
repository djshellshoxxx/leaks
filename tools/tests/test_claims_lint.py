# SPDX-License-Identifier: AGPL-3.0-or-later
"""Self-test for tools/claims_lint.py."""
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

TOOLS = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(TOOLS))
import claims_lint as L  # noqa: E402

FIX = TOOLS / "tests" / "fixtures" / "claims"


def run(*args):
    return subprocess.run([sys.executable, str(TOOLS / "claims_lint.py"), *args],
                          capture_output=True, text=True, timeout=30)


def hits(root, allow=()):
    return {(h.file, h.line, h.rule) for h in L.run_lint(root, allow).errors}


class Seeded(unittest.TestCase):
    def test_every_seeded_violation_is_found(self):
        ftl = "crates/candor-source-ui/locales/en/a.ftl"
        html = "crates/candor-source-ui/templates/a.html"
        self.assertEqual(hits(FIX / "bad"), {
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
    d = pathlib.Path(tempfile.mkdtemp())
    case.addCleanup(shutil.rmtree, d)
    (d / "README.md").write_text(readme)
    return d


class Allow(unittest.TestCase):
    def test_allow_is_per_file_and_per_sentence(self):
        s = 'Candor is not "unhackable".'
        d = tree(self, s + " It is unhackable.\n")
        self.assertEqual(hits(d, [("README.md", s, "negates")]), {("README.md", 1, "unhackable")})
        self.assertEqual(len(L.run_lint(d, [("docs/a.md", s, "negates")]).errors), 2)

    def test_stale_allow_entry_is_an_error(self):
        d = tree(self, "Nothing to see.\n")
        res = L.run_lint(d, [("README.md", "Gone sentence.", "x")])
        self.assertEqual([h.rule for h in res.errors], ["stale allow entry"])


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


if __name__ == "__main__":
    unittest.main()
