#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Wordlist admission checker tests."""
import contextlib
import datetime
import io
import itertools
import json
import unittest

from context import FIXTURES, ROOT, quietly, tree
import wordlist_admission as admission
import wordlist_rules as rules

TODAY = datetime.date(2026, 6, 1)
ADMIT = ["--locale", "xx", "--record"]


def good_words(n=2048):
    letters = "abcdefghijklmnopqrstuvwxyz"
    return ["".join(w) for w in itertools.islice(itertools.product(letters, repeat=4), n)]


def record(text, words=12, **over):
    out = {"locale": "xx", "word_count": words, "date": "2026-05-01",
           "list_sha256": admission.hashlib.sha256(text.encode()).hexdigest(),
           "reviewers": [{"name": "reviewer one", "organisation": "org one", "native_speaker": True},
                         {"name": "reviewer two", "organisation": "org two", "native_speaker": True}],
           "attestations": dict.fromkeys(admission.ATTESTATIONS, True)}
    out.update(over)
    return out


def judge(text, rec):
    with tree({"list.txt": text, "record.json": json.dumps(rec)}) as root:
        return admission.evaluate(root / "list.txt", "xx", root / "record.json", TODAY)["errors"]


class Normalization(unittest.TestCase):
    def test_matches_the_candor_core_vectors(self):
        # same inputs and outputs as the unit tests in crates/candor-core/src/passphrase.rs
        self.assertEqual(rules.normalize("  Abacus\t\u2014ZOOM,, ,kiwi- "), "abacus zoom kiwi")
        self.assertEqual(rules.normalize("\uff21bacus \ufb01ve"), "abacus five")
        self.assertEqual(rules.normalize("\u0130"), "i\u0307")
        self.assertEqual(rules.normalize(" - , "), "")

    def test_file_separator_is_not_white_space(self):
        self.assertEqual(rules.normalize("a\x1cb"), "a\x1cb")


class WordCount(unittest.TestCase):
    def test_ceil_128_over_log2(self):
        for n, words in ((2048, 12), (4096, 11), (7772, 10), (7776, 10), (1 << 16, 8), (2, 128)):
            self.assertEqual(rules.words_for_128_bits(n), words, n)
        with self.assertRaises(ValueError):
            rules.words_for_128_bits(1)


class Rules(unittest.TestCase):
    def errors(self, *extra):
        return "\n".join(rules.check(list(enumerate(good_words() + list(extra), 1)))[0])

    def test_clean_list_passes(self):
        self.assertEqual(self.errors(), "")

    def test_each_seeded_word_is_rejected(self):
        for word, message in (
                ("drop-down", "separator"), ("two words", "separator"), ("Zebra", "changes under normalization"),
                ("\uff5a\uff45\uff42\uff52\uff41", "changes under normalization"), ("zzzz9", "not a letter"),
                ("zz\u200bzz", "not a letter"), ("z\u043ebra", "mixes look-alike"), ("zz", "length is not"),
                ("zzzzzzzzzz", "length is not"), ("", "empty entry"), ("aaaa", "duplicate"),
                ("aaa\u00e0", "only by diacritics"), ("\u05d0\u05d1\u05d2" * 6, "bytes")):
            self.assertIn(message, self.errors(word), repr(word))

    def test_invisible_characters_are_rejected(self):
        for c in ("\ufe0f", "\u115f", "\u034f", "\u17b4", "\u180b", "\U000e0100"):
            self.assertIn("invisible character", self.errors("zorro", f"zorr{c}o"), ascii(c))

    def test_stroke_letters_collide(self):
        self.assertIn("diacritics", self.errors("zorro", "z\u00f8rro"))

    def test_marks_that_change_the_word_do_not_collide(self):
        self.assertNotIn("diacritics", self.errors("\u304b\u304b\u304b", "\u304c\u304b\u304b"))

    def test_too_small(self):
        self.assertIn("at least 2048", "\n".join(rules.check(list(enumerate(good_words(2047), 1)))[0]))

    def test_shared_prefix_is_a_warning(self):
        errors, warnings = rules.check(list(enumerate(good_words(), 1)))
        self.assertEqual(errors, [])
        self.assertIn("3-letter prefix", warnings[0])

    def test_eff_list_fails_only_on_its_hyphens(self):
        text = (ROOT / "crates/candor-core/data/eff_large_wordlist.txt").read_text(encoding="utf-8")
        entries = admission.parse_list(text)
        errors, _ = rules.check(entries)
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("separator", errors[0])
        kept = [e for e in entries if "-" not in e[1]]
        self.assertEqual((len(kept), rules.check(kept)[0]), (7772, []))


class Admission(unittest.TestCase):
    text = "# seeded\n" + "\n".join(good_words()) + "\n"

    def test_reviewed_list_is_admitted(self):
        self.assertEqual(judge(self.text, record(self.text)), [])

    def test_record_problems(self):
        one = [{"name": "A", "native_speaker": True}, {"name": "a ", "native_speaker": True},
               {"name": "b", "native_speaker": False}, {"name": "TODO", "native_speaker": True}]
        for over, message in (
                ({"list_sha256": "0" * 64}, "does not match"), ({"word_count": 10}, "word_count must be 12"),
                ({"word_count": "12"}, "word_count"), ({"locale": "yy"}, "locale"),
                ({"date": "2027-01-01"}, "future"), ({"date": None}, "YYYY-MM-DD"),
                ({"reviewers": one}, "has 1"), ({"reviewers": "A, B"}, "has 0"),
                ({"attestations": {"no_homophones": True}}, "no_offensive_words")):
            self.assertIn(message, "\n".join(judge(self.text, record(self.text, **over))), str(over))
        self.assertIn("not a JSON object", "\n".join(judge(self.text, [])))

    def test_reviewers_must_not_share_an_employer(self):
        def pair(*rows):
            return "\n".join(judge(self.text, record(self.text, reviewers=[
                {"name": n, "organisation": o, "native_speaker": True} for n, o in rows])))

        for rows in ((("J Doe", "Acme"), ("R Roe", "Acme")), (("J Doe", "Acme"), ("R Roe", " ACME\u200b ")),
                     (("J Doe", "Acme"), ("R Roe", None)), (("J Doe", "Acme"), ("R Roe", "TODO"))):
            self.assertIn("different 'organisation'", pair(*rows), rows)
        for twin in ("J  Doe", "j\tdoe", "J\u200b Doe", "J\u00a0Doe"):
            self.assertIn("has 1", pair(("J Doe", "Acme"), (twin, "Other")), ascii(twin))
        self.assertEqual(pair(("J Doe", "Acme"), ("R Roe", "Acme"), ("P Poe", "Other")), "")

    def test_only_the_placeholder_token_is_refused(self):
        def problems(name, organisation):
            return judge(self.text, record(self.text, reviewers=[
                {"name": n, "organisation": o, "native_speaker": True}
                for n, o in (("J Doe", "Acme"), (name, organisation))]))

        self.assertEqual(problems("M Todorova", "Todos Ltd"), [])
        for placeholder in ("TODO", "todo: name", "TODO-X", "TODO_1", "<TODO>", "TO\u200bDO"):
            self.assertTrue(problems(placeholder, "Other"), ascii(placeholder))
            self.assertTrue(problems("R Roe", placeholder), ascii(placeholder))

    def test_mechanical_only_cannot_admit(self):
        with tree({"l.txt": self.text, "r.json": json.dumps(record(self.text))}) as root:
            out = io.StringIO()
            with contextlib.redirect_stderr(out), self.assertRaises(SystemExit) as stop:
                admission.main([str(root / "l.txt"), "--mechanical-only", *ADMIT, str(root / "r.json")])
            self.assertEqual(stop.exception.code, 2)
            self.assertNotIn("ADMITTED", out.getvalue())
            code, text = quietly(admission.main, [str(root / "l.txt"), *ADMIT, str(root / "r.json")])
            self.assertEqual(code, 0)
            self.assertIn("signature and reviewer independence NOT verified", text)

    def test_command_line(self):
        with tree({"l.txt": self.text, "r.json": json.dumps(record(self.text)), "bad.json": "{"}) as root:
            words = str(root / "l.txt")
            self.assertEqual(quietly(admission.main, [words, *ADMIT, str(root / "r.json")])[0], 0)
            code, out = quietly(admission.main, [words])
            self.assertEqual(code, 1)
            self.assertIn("no review record", out)
            code, out = quietly(admission.main, [words, "--mechanical-only"])
            self.assertEqual(code, 0)
            self.assertIn("NOT ADMITTED", out)
            self.assertEqual(quietly(admission.main, [words, *ADMIT, str(root / "bad.json")])[0], 2)
            self.assertEqual(quietly(admission.main, [str(root / "none"), "--mechanical-only"])[0], 2)

    def test_seeded_bad_list(self):
        code, out = quietly(admission.main, [str(FIXTURES / "bad_wordlist.txt"), "--mechanical-only"])
        self.assertEqual(code, 1)
        for message in ("separator", "changes under normalization", "diacritics", "duplicate", "at least 2048"):
            self.assertIn(message, out)


if __name__ == "__main__":
    unittest.main()
