# SPDX-License-Identifier: AGPL-3.0-or-later
"""Self-test for tools/license_boundary_lint.py (specs/24 BIZ-001/002, ADR-031)."""
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

TOOLS = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(TOOLS))
import license_boundary_lint as L  # noqa: E402

FIX = TOOLS / "tests" / "fixtures" / "license_boundary"


def run(*args):
    return subprocess.run([sys.executable, str(TOOLS / "license_boundary_lint.py"), *args],
                          capture_output=True, text=True, timeout=30)


class Seeded(unittest.TestCase):
    def setUp(self):
        self.errors = [f"{where}: {msg}" for where, msg in L.run_lint(FIX / "bad").errors]

    def has(self, where, fragment):
        self.assertTrue(any(e.startswith(where) and fragment in e for e in self.errors),
                        f"no error at {where!r} containing {fragment!r} in {self.errors}")

    def test_licences(self):
        self.has("crates/candor-core/Cargo.toml", "requires 'Apache-2.0 OR MIT'")
        self.has("crates/candor-web/Cargo.toml", "requires 'AGPL-3.0-or-later'")
        self.has("crates/candor-notify/Cargo.toml", "no `license`")

    def test_headers(self):
        self.has("crates/candor-relay/src/lib.rs", "SPDX 'MIT'")
        self.has("crates/candor-relay/src/nohdr.rs", "missing SPDX")
        self.has("tools/x.py", "missing SPDX")

    def test_dependencies(self):
        self.has("crates/candor-case/Cargo.toml", "'candor-ee'")
        self.has("crates/candor-case/Cargo.toml", "'siem'")
        self.has("crates/candor-case/Cargo.toml", "'fleet'")
        self.has("crates/candor-safefs/Cargo.toml", "permissive crate depends on")

    def test_deny_toml(self):
        self.has("deny.toml", "BUSL-1.1")

    def test_exit_code(self):
        r = run("--root", str(FIX / "bad"))
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)


class Clean(unittest.TestCase):
    def test_good_tree_reports_deviation_and_passes(self):
        res = L.run_lint(FIX / "good")
        self.assertEqual(res.errors, [])
        self.assertTrue(any("candor-safe-read" in d and "awaiting the owner" in d for d in res.deviations))
        r = run("--root", str(FIX / "good"))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("DEVIATION", r.stdout)

    def test_repository_passes(self):
        r = run()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)


class FailClosed(unittest.TestCase):
    def copy(self):
        d = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d)
        shutil.copytree(FIX / "good", d, dirs_exist_ok=True)
        return d

    def test_stale_deviation_is_an_error(self):
        d = self.copy()
        for p in (d / "crates/candor-safe-read").rglob("*"):
            if p.is_file():
                p.write_text(p.read_text().replace("Apache-2.0 OR MIT", "AGPL-3.0-or-later"))
        self.assertTrue(any("stale" in m for _, m in L.run_lint(d).errors))

    def test_patch_section_is_an_error(self):
        d = self.copy()
        with (d / "Cargo.toml").open("a") as f:
            f.write('[patch.crates-io]\nserde = { git = "https://example.invalid/s" }\n')
        self.assertTrue(any("[patch]" in m for _, m in L.run_lint(d).errors))

    def test_cannot_run_is_exit_2(self):
        d = self.copy()
        (d / "crates/candor-web/Cargo.toml").write_text("not = [toml")
        self.assertEqual(run("--root", str(d)).returncode, 2)
        self.assertEqual(run("--root", str(d / "nope")).returncode, 2)

    def test_oversized_and_symlinked_files_are_refused(self):
        d = self.copy()
        (d / "tools/big.py").write_bytes(b"#" * (L.MAX_BYTES + 1))
        self.assertEqual(run("--root", str(d)).returncode, 2)
        (d / "tools/big.py").unlink()
        (d / "tools/link.py").symlink_to(d / "tools/x.py")
        self.assertEqual(run("--root", str(d)).returncode, 2)


if __name__ == "__main__":
    unittest.main()
