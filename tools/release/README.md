<!-- SPDX-License-Identifier: CC-BY-SA-4.0 -->
# tools/release: release checks

Small stdlib-only Python checks for the release-candidate and GA milestones. All of them
only read the repository. None is wired into CI or the Makefile yet.

Exit codes are the same everywhere: `0` pass, `1` violations, `2` could not check.
`--report-only` (gate map, regression map) turns `1` into `0`.

| Tool | Requirement | What it checks |
|---|---|---|
| `wordlist_admission.py LIST --locale LL --record R.json` | ADR-047(6), 26 §12.7, I18N-017 | size >= 2048, words per passphrase for 128 bits, NFKC/lowercase fixed point, separators, duplicates, diacritic collisions, 3 to 9 characters, invisible characters, mixed Latin/Cyrillic/Greek, list SHA-256, review record with two reviewers from different organisations. Shared 3-letter prefixes are a warning. |
| `regression_map.py` | SG-21, IMP-RM6-012 | each closed finding in `process/audits/AUDIT-*.md` has a test (or at least a check script) that names it, or a test the report cites. Text that denies coverage, commented-out tests and ignored or skipped tests do not count. A report or table row it cannot read is an error. |
| `contrast_check.py` | 26 §8 and §13.1, A11Y-005, A11Y-009 (focus colour contrast only) | WCAG contrast of the token pairs in the source UI stylesheet, light and dark; known ways around the tokens. A removed or thin focus outline is a warning. |
| `advisory_lint.py ADVISORY.md` / `--template` | 37 §7, SAP-023, SAP-024 | mandatory sections and fields, CVSS 4.0 base metrics, AIR severity floor, source-facing notice, banned claims |
| `securitytxt_lint.py FILE` / `--templates` | RFC 9116, 37 §6.1 | required fields, URI schemes, expiry; templates hold TODO values only |
| `gate_map.py` | RM-0 step 0.10, SDL-063 | every id of specs/29 and specs/30 is named by a gate in 27 §13.1 |

Templates: `templates/advisory.md`, `templates/security.txt.template`,
`templates/security.txt.operator.template`. Every contact in them is `TODO`. Only the
Security Lead supplies real addresses and keys.

Self-tests (seeded failing inputs are in `tests/`):

```
python3 -m unittest discover -s tools/release/tests -t tools/release/tests
```

## Wordlist review record

Passing the mechanical rules admits nothing. Homophones, offensive words and vocabulary
level need people. The record says they looked:

```json
{"locale": "de", "list_sha256": "<printed by the tool>", "word_count": 12,
 "date": "2027-01-31",
 "reviewers": [{"name": "...", "organisation": "...", "native_speaker": true},
               {"name": "...", "organisation": "...", "native_speaker": true}],
 "attestations": {"no_homophones": true, "no_offensive_words": true, "common_vocabulary": true}}
```

The two reviewers must not be employed by the same organisation (36 §15.6); a reviewer with no
employer writes their own name. The tool does not verify who wrote the record, any signature on
it, or that the employers are true or really independent. The list file is one
word per line, or the dice format `11111<TAB>word`; `#` starts a comment line.

## Limits

- The regression map and the gate map match text. They run no test, and they cannot show
  that a test failed before its fix. An empty test body counts.
- Denials of coverage fail closed within limits (`evidence.py`): a clause that has both a
  negation and a word about testing is not evidence, even when it describes behaviour
  ("a test can prove that no error is written"), so reword such a line if a finding needs it.
  A status given to the id or to "regression" (`ID: deferred`, `ID (High) [deferred]`,
  `ID -> pending`, `| ID | pending |`, `regression: not written`) does not count either. A status
  word is a description only when another word follows it (`ID: deferred deletions are retried`)
  or is joined to it (`skipped-entry`); `yet`, `here`, `so far`, `for now` (also `to` or `until`,
  except after "not ...") do not make it one. So `ID: deferred because ...` counts when it has no
  word about testing, and `ID: none, one or many` does not count. In an audit line, a backticked
  name said to be gone (`` `x` was deleted ``) cites nothing, nor does anything before it in the
  clause. Still counted: non-English text, a denial without one of the listed words, one in
  another sentence with no status word after the id, one on another line, and a status behind an
  unbracketed note (`ID High deferred`).
- The regression map reads audit reports as written. A finding whose status it cannot read
  is reported, not assumed closed.
- The contrast pair table is written by hand. A new colour token with no pair is an error,
  but a new combination of two existing tokens is not noticed. Forced-colors mode and
  rendering are not checked, and the list of ways around the tokens is not complete (images
  and `all:unset` are two that pass).
- `normalize` in `wordlist_rules.py` copies candor-core's rule for checking only. Python
  and Rust may ship different Unicode versions, so a list also has to load in
  `Wordlist::from_words` before it is enabled.
- The advisory lint checks form, not truth, and does not compute a CVSS score.
