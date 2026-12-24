#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""ST-007 on the checked-in configuration, and on seeded weakenings of it.

Needs cargo and the pinned clippy; without them these tests fail, they are not skipped.
"""
import os
import pathlib
import shutil
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import lint_fixtures  # noqa: E402
from archlib import CannotCheck, ROOT  # noqa: E402

FILES = ("Cargo.toml", "clippy.toml", "rust-toolchain.toml")


class LintFixtures(unittest.TestCase):
    def run_with(self, edits):
        """Findings for a copy of the configuration with `edits`: (file, old, new)."""
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp).resolve()
            for name in FILES:
                shutil.copyfile(ROOT / name, root / name)
            for name, old, new in edits:
                text = (root / name).read_text(encoding="utf-8")
                self.assertEqual(text.count(old), 1, old)
                (root / name).write_text(text.replace(old, new), encoding="utf-8")
            errors, _, _ = lint_fixtures.check(root)
            return errors

    def test_repository_config_denies_everything_listed(self):
        with mock.patch.dict(os.environ, {"RUSTFLAGS": "--cap-lints=allow"}):  # must be ignored
            errors, notes, _ = lint_fixtures.check(ROOT)
        self.assertEqual(errors, [])
        self.assertIn("NOT PROVEN", "\n".join(notes))

    def test_weakened_levels_and_removed_ban_are_reported(self):
        errors = self.run_with([
            ("Cargo.toml", 'unsafe_code = "forbid"', 'unsafe_code = "warn"'),
            ("Cargo.toml", 'unwrap_used = "deny"', 'unwrap_used = "allow"'),
            ("Cargo.toml", 'expect_used = "deny"', 'expect_used = "warn"'),
            ("Cargo.toml", 'panic = "deny"\n', ""),
            ("Cargo.toml", 'indexing_slicing = "warn"', 'indexing_slicing = "allow"'),
            ("clippy.toml", '    { path = "std::fs::write", reason = "ADR-027: use candor-safefs" },\n', ""),
        ])
        self.assertEqual({code for code, _ in errors}, {"LF001"})
        failed = {message.split(":")[0] for _, message in errors}
        self.assertEqual(failed, {"unsafe_code", "unsafe_code_override", "unwrap_used", "expect_used", "panic",
                                  "indexing_slicing", "ban on std"})

    def test_ambient_rustflags_cannot_restore_a_weakened_lint(self):
        weakened = [("Cargo.toml", 'unwrap_used = "deny"', 'unwrap_used = "allow"')]
        with tempfile.TemporaryDirectory() as home:
            (pathlib.Path(home) / "config.toml").write_text(
                '[build]\nrustflags = ["-Dclippy::unwrap_used"]\n', encoding="utf-8")
            host = "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS"
            for env in ({host: "-Dclippy::unwrap_used"}, {"CARGO_HOME": home}):
                with mock.patch.dict(os.environ, env):
                    errors = self.run_with(weakened)
                self.assertEqual([m.split(":")[0] for _, m in errors], ["unwrap_used"], env)

    def test_cargo_config_above_the_scratch_tree_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            tree = pathlib.Path(tmp).resolve() / "tree"
            (tree.parent / ".cargo").mkdir()
            (tree.parent / ".cargo" / "config.toml").write_text("", encoding="utf-8")
            with self.assertRaises(CannotCheck):
                lint_fixtures.clean_env(tree, "target")

    def test_new_lint_or_ban_without_a_fixture(self):
        errors = self.run_with([
            ("Cargo.toml", 'panic = "deny"\n', 'panic = "deny"\ntodo = "deny"\n'),
            ("clippy.toml", "disallowed-methods = [\n",
             'disallowed-methods = [\n    { path = "std::env::var", reason = "x" },\n'),
        ])
        self.assertEqual({code for code, _ in errors}, {"LF002"})
        self.assertEqual(len(errors), 2)

    def test_dirty_control_crate_is_reported(self):
        noisy = {"fx_control": [{"level": "warning", "message": "seeded"}]}
        for diagnostics, built in ((noisy, {"fx_control"}), ({}, set())):
            errors = lint_fixtures.judge("deny", [], [], {}, diagnostics, built)
            self.assertEqual([code for code, _ in errors], ["LF003"])

    def test_cannot_check(self):
        with self.assertRaises(CannotCheck):
            lint_fixtures.check(ROOT, cargo="/nonexistent/cargo")
        with self.assertRaises(CannotCheck):
            lint_fixtures.check(ROOT, cargo=shutil.which("false"))


if __name__ == "__main__":
    unittest.main()
