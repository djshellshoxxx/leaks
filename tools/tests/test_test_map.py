# SPDX-License-Identifier: AGPL-3.0-or-later
"""Self-test for tools/test_map.py."""
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

TOOLS = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(TOOLS))
import test_map as T  # noqa: E402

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


if __name__ == "__main__":
    unittest.main()
