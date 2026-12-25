#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Finding-to-regression-test report tests."""
import json
import unittest

from context import ROOT, fixture, quietly, tree
import audit_findings
import regression_map

A = "AUD-RM9-ZZZ-"
FILES = {
    "process/audits/AUDIT-SEED.md": fixture("AUDIT-SEED.md"),
    "crates/x/tests/a.rs": "#[test]\nfn something() { /* AUD-RM9-ZZZ-01 */ }\n",
    "crates/x/src/lib.rs": "// AUD-RM9-ZZZ-02 in product code is not a test\n"
                           "pub fn serve_connection() {}\n#[cfg(test)]\nmod checks;\n",
    "crates/x/src/checks.rs": "#[test]\nfn refused_write_is_dropped() {}\n",
    "scripts/check-thing.sh": "# guards ZZZ-04\n",
}


def states(files):
    with tree(files) as root:
        return {f["id"].removeprefix(A): f for f in regression_map.report(root)["findings"]}


class Parsing(unittest.TestCase):
    def test_states(self):
        findings, foreign = audit_findings.parse_report("AUDIT-SEED.md", fixture("AUDIT-SEED.md"))
        self.assertEqual({i.removeprefix(A): f.state for i, f in findings.items()},
                         {"01": "closed", "02": "closed", "03": "closed", "04": "closed", "05": "none",
                          "06": "accepted", "07": "accepted"})
        self.assertEqual(foreign, [])

    def test_classify(self):
        for status, state in (("", "none"), ("**Fixed** (x)", "closed"), ("(a) Fixed", "closed"),
                              ("Fixed for one; variant open", "open"), ("Partially fixed", "open"),
                              ("Not fixed", "open"), ("Open (Info)", "open"), ("Accepted-pending", "accepted"),
                              ("Ruling: residual acceptable", "accepted"), ("Info", "unclear")):
            self.assertEqual(audit_findings.classify(status), state, status)

    def test_inline_statement_closes(self):
        text = "**AUD-RM9-ZZZ-01 — a (Low).**\n\nZZZ-01: **Fixed.**\n"
        self.assertEqual(audit_findings.parse_report("r", text)[0][A + "01"].state, "closed")


class Mapping(unittest.TestCase):
    def test_each_kind(self):
        f = states(FILES)
        self.assertEqual({k: v["mapping"] for k, v in f.items() if v["state"] == "closed"},
                         {"01": "test", "02": "none", "03": "test", "04": "rule"})
        self.assertEqual(f["03"]["cited_but_missing"], ["gone_test_name"])

    def test_function_name_carries_the_id(self):
        f = states({**FILES, "crates/x/tests/b.rs": "#[test]\nfn zzz02_is_refused() {}\n"})
        self.assertEqual(f["02"]["mapping"], "test")

    def test_short_id_used_by_two_areas_proves_nothing(self):
        other = "### AUD-RM8-ZZZ-04 — other area\n- Status: Fixed\n"
        f = states({**FILES, "process/audits/AUDIT-OTHER.md": other})
        self.assertEqual(f["04"]["mapping"], "none")

    def test_the_seeded_gap_fails_the_gate(self):
        with tree(FILES) as root:
            code, out = quietly(regression_map.main, ["--root", str(root)])
            self.assertEqual(code, 1)
            self.assertIn(f"UNMAPPED {A}02", out)
            self.assertIn(f"NO READABLE STATUS {A}05", out)
            code, out = quietly(regression_map.main, ["--root", str(root), "--json", "--report-only"])
            self.assertEqual((code, json.loads(out)["duplicate_ids"]), (0, {}))

    def test_nothing_to_read_is_cannot_check(self):
        for files in ({}, {"process/audits/AUDIT-X.md": "# empty\n"}):
            with tree(files) as root:
                self.assertEqual(quietly(regression_map.main, ["--root", str(root)])[0], 2)


class NotEvidence(unittest.TestCase):
    def mapping(self, extra, ident="02"):
        return states({**FILES, **extra})[ident]["mapping"]

    def test_text_that_denies_coverage(self):
        for rel, text in (
                ("crates/x/tests/b.rs", "// AUD-RM9-ZZZ-02 is not tested yet (TODO)\n"),
                ("crates/x/tests/b.rs", "// ZZZ-02: no test covers this yet\n"),
                ("scripts/s.sh", "# TODO: AUD-RM9-ZZZ-02 has no check yet\n")):
            with tree({**FILES, rel: text}) as root:
                r = regression_map.report(root)
                self.assertEqual(r["findings"][1]["mapping"], "none", text)
                self.assertEqual(r["not_counted"][0]["file"], rel)

    def test_more_phrasings_that_deny_a_test(self):
        for line in ("this does not cover ZZZ-02", "it doesn't yet exercise ZZZ-02", "no coverage for ZZZ-02",
                     "FIXME ZZZ-02: write a test", "ZZZ-02 still needs a test", "ZZZ-02 lacks a test",
                     "this fails to cover ZZZ-02", "this is not testing ZZZ-02", "ZZZ-02 cannot test this"):
            self.assertEqual(self.mapping({"crates/x/tests/b.rs": f"// {line}\n"}), "none", line)

    def test_negations_fail_closed(self):
        for line in (
                "ZZZ-02 is not verified", "ZZZ-02 is not checked here", "ZZZ-02: deferred", "ZZZ-02 is skipped",
                "ZZZ-02 (pending)", "ZZZ-02: not done", "ZZZ-02: not written", "ZZZ-02: none", "ZZZ-02: n/a",
                "ZZZ-02: unverified", "ZZZ-02 doesn\u2019t cover this", "ZZZ-02 isn\u2019t tested",
                "ZZZ-02 is not regression-tested", "ZZZ-02: not-tested", "ZZZ-02: NOT_TESTED",
                "no unit-test for ZZZ-02", "no end-to-end test for ZZZ-02", "ZZZ-02 test: missing",
                "ZZZ-02 tests: absent", "ZZZ-02: missing a test", "ZZZ-02: missing regression test",
                "ZZZ-02 missing coverage", "ZZZ-02 is untestable", "unable to test ZZZ-02",
                "impossible to reproduce ZZZ-02 in a test", "ZZZ-02 needs testing", "ZZZ-02 test to be written",
                "will add a test for ZZZ-02 later", "the test for ZZZ-02 was removed", "ZZZ-02 test disabled",
                "zero tests for ZZZ-02", "nothing tests ZZZ-02", "neither test exercises ZZZ-02",
                "none of the tests cover ZZZ-02", "nobody has verified ZZZ-02", "ZZZ-02: no assertion checks it",
                "ZZZ-02 has no regression", "ZZZ-02 is not actually asserted by any test",
                "ZZZ-02: the suite never really gets as far as testing this", "test coverage of ZZZ-02: none",
                "Tests for ZZZ-02 - none", "ZZZ-02 regression: TBA", "ZZZ-02 test: XXX",
                "ZZZ-02: no way to verify the fix"):
            self.assertEqual(self.mapping({"crates/x/tests/b.rs": f"// {line}\n"}), "none", line)

    def assert_maps(self, lines, expected):
        for line in lines:
            with self.subTest(line=line):
                self.assertEqual(self.mapping({"crates/x/tests/b.rs": f"// {line}\n"}), expected)

    def test_a_regression_that_was_not_written(self):
        self.assert_maps((
            "ZZZ-02 regression: not written", "ZZZ-02 regression: deferred", "ZZZ-02 regression is pending",
            "ZZZ-02 regression: none", "Regression for ZZZ-02 was never written",
            "ZZZ-02 regression test: deferred - see RM-3", "The ZZZ-02 regression has not been added yet"),
            "none")

    def test_a_status_given_to_the_id(self):
        self.assert_maps((
            "`ZZZ-02`: deferred", "| ZZZ-02 | deferred |", "ZZZ-02 deferred", "ZZZ-02 -- deferred",
            "ZZZ-02: deferred - see RM-3", "ZZZ-02: deferred: needs hardware", "ZZZ-02: skipped for now",
            "ZZZ-02: Deferred (no fixture)", "ZZZ-02, ZZZ-03 are deferred", "ZZZ-02 and ZZZ-03: pending",
            "AUD-RM9-ZZZ-02, AUD-RM9-ZZZ-03: **deferred**", "ZZZ-02: not_tested", "ZZZ-02: not yet"), "none")

    def test_further_plain_denials(self):
        self.assert_maps((
            "ZZZ-02: test doesnt cover this", "ZZZ-02 test isnt written", "ZZZ-02 is un-tested",
            "ZZZ-02: non-existent test", "ZZZ-02 to be tested", "ZZZ-02 yet to be tested", "ZZZ-02 test omitted",
            "ZZZ-02 test outstanding", "ZZZ-02 test still to do", "ZZZ-02 test needed",
            "ZZZ-02 only partially tested", "ZZZ-02: the test was commented out"), "none")

    def test_a_status_before_any_closer_or_mark(self):
        for text in ("/* ZZZ-02: deferred */", '"""ZZZ-02: deferred"""', "// ZZZ-02 has been deferred",
                     "// ZZZ-02: deferred!", "// ZZZ-02: pending?", '// "ZZZ-02: not yet"',
                     "/* ZZZ-02 regression: not written */", "// <ZZZ-02: skipped>"):
            with self.subTest(text=text):
                self.assertEqual(self.mapping({"crates/x/tests/b.rs": f"{text}\n"}), "none")

    def test_a_status_behind_an_annotation_or_another_separator(self):
        self.assert_maps((
            "(ZZZ-02): deferred", "ZZZ-02 (High) deferred", "[ZZZ-02] deferred", "ZZZ-02 [deferred]",
            "ZZZ-02 -> deferred", "ZZZ-02 => deferred", "ZZZ-02 status: pending", "ZZZ-02 is now pending",
            "Regression (ZZZ-02): deferred", "ZZZ-02 (High) [core], ZZZ-03: deferred",
            "ZZZ-02 regression status: (still) not written"), "none")

    def test_words_near_a_status_still_describe_behaviour(self):
        self.assert_maps((
            "ZZZ-02 regression: deferred deletions are retried", "ZZZ-02 regression: pending writes survive",
            "ZZZ-02: not written to disk", "ZZZ-02 skipped-entry handling",
            "`ZZZ-02`: deferred deletions are retried", "ZZZ-02, ZZZ-03: skipped entries are kept",
            "| ZZZ-02 | missing header is refused |"), "test")

    def test_negated_behaviour_is_still_evidence(self):
        for line in (
                "ZZZ-02 regression: a rollback that cannot remove a stored object",
                "ZZZ-02: a peer that sends nothing cannot hold the receiver",
                "ZZZ-02: an unverified signature is refused", "ZZZ-02: deferred deletions are retried",
                "ZZZ-02: not executable, and it cannot be made executable", "ZZZ-02: never log the id",
                "ZZZ-02: None is returned for an unknown id", "test `does_not_accept_a_bad_entry` for ZZZ-02",
                "ZZZ-02: refuses_without_check covers it", "ZZZ-02 test: a bad write fails closed",
                "ZZZ-02: a dropped connection is tested", "ZZZ-02: the zero-length case is tested",
                "Verify item / AUD-RM9-ZZZ-02 deferral: no inode is created"):
            self.assertEqual(self.mapping({"crates/x/tests/b.rs": f"// {line}\n"}), "test", line)

    def test_behaviour_that_sounds_like_a_denial_still_counts(self):
        text = "// AUD-RM9-ZZZ-02: while restore-pending, the entry is skipped and not written\n"
        self.assertEqual(self.mapping({"crates/x/tests/b.rs": text}), "test")

    def test_commented_out_ignored_and_skipped_tests(self):
        for rel, text in (
                ("crates/x/tests/b.rs", "/* #[test] fn zzz02_commented_out() {} */\n"),
                ("crates/x/tests/b.rs", "// #[test]\n// fn zzz02_commented_out() {}\n"),
                ("crates/x/tests/b.rs", "/* fn zzz02_commented_out() {} */\n"),
                ("crates/x/tests/b.rs", "#[test]\n#[ignore]\nfn zzz02_ignored() {}\n"),
                ("crates/x/tests/b.rs", "/// AUD-RM9-ZZZ-02\n#[ignore = \"later\"]\n#[tokio::test]\n"
                                        "async fn a() { /* ZZZ-02 */ }\n"),
                ("scripts/tests/t.py", "# def test_zzz02_commented_out():\n"),
                ("scripts/tests/t.py", "@unittest.skip('later')\ndef test_zzz02_skipped():\n    pass\n")):
            self.assertEqual(self.mapping({rel: text}), "none", text)

    def test_the_test_after_an_ignored_one_counts(self):
        text = ("#[test]\n#[ignore]\nfn a() {}\n#[test]\nfn zzz02_live() {}\n")
        self.assertEqual(self.mapping({"crates/x/tests/b.rs": text}), "test")

    def test_behaviour_of_a_cited_name_keeps_it(self):
        for note in ("Test `refused_write_is_dropped` covers it.",
                     "`refused_write_is_dropped` is skipped by nothing and passes"):
            report = fixture("AUDIT-SEED.md").replace(
                "| ZZZ-02 | Medium | **Fixed** (`serve_connection`) | |\n",
                f"| ZZZ-02 | Medium | **Fixed** | {note} |\n")
            f = states({**FILES, "process/audits/AUDIT-SEED.md": report})["02"]
            self.assertIn("refused_write_is_dropped", f["tests_cited"], note)

    def test_something_else_said_to_be_gone_keeps_the_test_cited_after_it(self):
        for note in ("The `unwrap` is removed (test `refused_write_is_dropped`).",
                     "`unchecked_len` was removed, covered by test `refused_write_is_dropped`."):
            report = fixture("AUDIT-SEED.md").replace(
                "| ZZZ-02 | Medium | **Fixed** (`serve_connection`) | |\n",
                f"| ZZZ-02 | Medium | **Fixed** | {note} |\n")
            f = states({**FILES, "process/audits/AUDIT-SEED.md": report})["02"]
            self.assertIn("refused_write_is_dropped", f["tests_cited"], note)

    def test_a_pointer_after_a_denial_cites_nothing(self):
        for note, kept in (("No regression test. See `refused_write_is_dropped`.", False),
                           ("No unit test. Test `refused_write_is_dropped` covers it.", True),
                           ("See `refused_write_is_dropped`.", True)):
            report = fixture("AUDIT-SEED.md").replace(
                "| ZZZ-02 | Medium | **Fixed** (`serve_connection`) | |\n",
                f"| ZZZ-02 | Medium | **Fixed** | {note} |\n")
            f = states({**FILES, "process/audits/AUDIT-SEED.md": report})["02"]
            self.assertEqual("refused_write_is_dropped" in f["tests_cited"], kept, note)

    def test_audit_text_that_denies_a_test_cites_nothing(self):
        row = "| ZZZ-02 | Medium | **Fixed** | |\n"
        for note in ("Regression test: none; test `refused_write_is_dropped` does not cover this",
                     "Fixed. No test for it; `refused_write_is_dropped` is not tested here",
                     "The test `refused_write_is_dropped` was removed",
                     "Test `refused_write_is_dropped` doesn\u2019t reach it",
                     "Test `refused_write_is_dropped`: unable to verify the fix",
                     "The `refused_write_is_dropped` regression was never written",
                     "Test `refused_write_is_dropped` is missing", "`refused_write_is_dropped` was deleted",
                     "`refused_write_is_dropped` is skipped.", "`refused_write_is_dropped` never written",
                     "`refused_write_is_dropped` (planned for RM-3) not added yet",
                     "Tests `refused_write_is_dropped`, `other_name_here` were removed",
                     "Test `refused_write_is_dropped` in `tests/a.rs` was deleted!",
                     "`refused_write_is_dropped` was removed?"):
            report = fixture("AUDIT-SEED.md").replace(
                "| ZZZ-02 | Medium | **Fixed** (`serve_connection`) | |\n", row.replace("| |", f"| {note} |"))
            f = states({**FILES, "process/audits/AUDIT-SEED.md": report})["02"]
            self.assertEqual((f["mapping"], f["tests_cited"]), ("none", {}), note)


class NothingVanishes(unittest.TestCase):
    def check(self, name, text, expected):
        files = {**FILES, f"process/audits/{name}": text}
        with tree(files) as root:
            code, out = quietly(regression_map.main, ["--root", str(root)])
            self.assertEqual(code, 1)
            self.assertIn(expected, out)

    def test_row_for_an_undefined_id_without_a_status_column(self):
        self.check("AUDIT-T.md", "| ID | Title | Sev |\n|---|---|---|\n| ABC-02 | x | High |\n",
                   "UNDEFINED ID ABC-02 in process/audits/AUDIT-T.md")

    def test_report_in_an_unknown_format(self):
        self.check("AUDIT-NEW.md", "## Finding ABC-1: bad (High)\n",
                   "NO FINDINGS PARSED process/audits/AUDIT-NEW.md")


class Repository(unittest.TestCase):
    def test_reads_the_audit_reports(self):
        r = regression_map.report(ROOT)
        self.assertGreater(len(r["findings"]), 200)
        self.assertEqual([f["id"] for f in r["findings"] if f["id"].startswith("AUD-UNKNOWN")], [])


if __name__ == "__main__":
    unittest.main()
