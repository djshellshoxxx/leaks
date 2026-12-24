# AUDIT-RM0-repo-lints: licence boundary lint, claims lint, ST/AT mention report

Independent AI-assisted internal review (separate agent context, same model family as the builder). Not a human or external audit.

- Step: RM0-repo-lints. Reviewed commit: `a4a94b59c4673999d505ac8e64592b1d47cdc43e`. Base: `67de812fd0004fe492a3ddf657a50fabea48b529`.
- Date: 2026-12-24. Tier: T1 (build and policy checks, 27 §4).
- Scope: `git diff 67de812..a4a94b5` (62 files): `tools/{license_boundary_lint,claims_lint,test_map}.py`, `tools/tests/**`, SPDX lines in three older tools, claim edits in `README.md`, `docs/index.html`, `docs/wiki/User-Guide.md` and three crate READMEs.
- Read against: 24 §4, BIZ-001/002, ADR-020, ADR-031, DECISIONS §0, 27 §4, IMPL-RM0 0.3/0.4/0.5, 29, 30, 36 §6.
- Tools: Python 3.13, cargo 1.94.1 (`cargo metadata` only; 1.97.0 for the minimal workspace in LNT-04). No Rust source or `Cargo.lock` change in the diff, so clippy, `cargo test`, deny, vet, geiger and fuzz were **not run**.
- Summary: **Critical 0, High 0, Medium 6, Low 6, Info 1.**

## 1. Commands run on the reviewed commit

| Command | Result |
|---|---|
| `python3 tools/license_boundary_lint.py` | rc 0; 24 crates, 450 files, 0 errors, 6 deviations; 0.11 s |
| `python3 tools/claims_lint.py` | rc 0; 243 files, 0 errors, 12 allow-listed; 0.98 s |
| `python3 tools/test_map.py` | rc 0; ST 46/145, AT 4/85 mentioned; 0.30 s |
| `--self-test` of each | 11, 8, 4 tests OK |
| `python3 -m unittest discover -s tools/tests` | 23 tests OK |
| `traceability.py`, `constants_lint.py` | 2434 requirements, 0 errors; 46 constants, 0 conflicts |
| `lint-safefs.sh`, `lint-logging.sh` | OK (147 files, 17 manifests); ok (156 files) |
| each lint three times | identical output |

## 2. Attacker goals

| # | Goal | Result |
|---|---|---|
| G1 | Put back a false audit claim and keep the gate green | Finding LNT-01, LNT-05 |
| G2 | Add a non-AGPL Trust Path crate unnoticed | Finding LNT-02 |
| G3 | Ship a source file with a BUSL header unnoticed | Finding LNT-02, LNT-03 |
| G4 | Substitute a dependency | Finding LNT-04. In the root manifest: refuted (test and PoC) |
| G5 | Trust Path crate depends by path, git or alternative registry on a commercial crate | Refuted: direct, `workspace = true` and target-specific forms rejected |
| G6 | Change the licence of candor-core, or relabel an AGPL crate as permissive | Refuted: declared licence and headers both flagged |
| G7 | Hide a deviation, or keep a stale one | Refuted: printed each run; a stale crate entry is an error |
| G8 | Stall the gate with a small file | Finding LNT-06 |
| G9 | Make the lint pass by scanning nothing | Finding LNT-09. Licence lint refuses an empty tree |
| G10 | Make the report show a test that does not exist | Finding LNT-10. No instance in the current tree |

## 3. Findings

All PoCs ran on `git archive` copies in a scratch directory, since removed.

### AUD-RM0-LNT-01: a loose qualifier in the same clause excuses a false assurance claim
- Severity: Medium
- Location: `tools/claims_lint.py:56-61` (`QUALIFIED`, `LOGS`), `:187-189`
- Category: fail-open check
- Description: any of `no`, `without`, `not`, `must`, `should`, `require*`, `internal` anywhere in the clause excuses the claim, whatever it refers to. "Internal case zone" is a normal Candor term. `docs/handoffs/`, `docs/audits/` and the CI runbook skip the assurance rules completely, although `docs/` is the planned Pages source.
- PoC (each gives 0 errors):
  - `Candor was independently audited with no findings.`
  - `Candor passed an independent security audit with no open findings.`
  - `The internal case zone passed an independent security audit.`
  - `Candor is not only audited but certified.`
  - `Candor is certified and requires no trust.`
  - `docs/handoffs/x.md`: `Candor passed an independent external audit and is certified.`
  - Repository copy: the README sentence this diff removed, put back with the ending "with no open findings": rc 0.
- Exploit scenario: no attacker needed. A normal edit restores the false claim and a source or operator relies on it.
- Fix recommendation: bind the qualifier to the claim (`not/never/no ... audited`; `internal` or `AI-assisted` directly before `audit*`), drop bare `no/without/must/should/internal`, use exact `ALLOW` entries for the rest and for the exempt logs. Add every PoC line to `fixtures/claims/bad`.
- Spec: DECISIONS §0.
- Status: Open

### AUD-RM0-LNT-02: crates and compiled sources outside `crates/*` are not checked
- Severity: Medium
- Location: `tools/license_boundary_lint.py:113-132` (`inventory`), `:53` (`SCAN_DIRS`)
- Category: B11.1, fail-open check
- Description: the inventory is two fixed globs. `[workspace] members` and target paths (`[lib] path`, `[[bin]] path`) are never read.
- PoC:
  - `members = ["crates/*", "apps/desk"]` with `apps/desk` as `license = "MIT"` and a BUSL-1.1 header in `lib.rs`: `cargo metadata` lists `candor-desk` MIT; lint rc 0, "24 crates".
  - `ee/candor-ee` as a member with `LicenseRef-Candor-Enterprise`: rc 0.
  - `[lib] path = "../../ee/x/src/lib.rs"` in `candor-worker`, target file BUSL-1.1: rc 0.
- Exploit scenario: a new Trust Path crate is placed outside `crates/` with MIT. `deny.toml` allows MIT, so that check does not reject it either. BIZ-001 says the build SHALL fail.
- Fix recommendation: expand `members`, find every tracked `Cargo.toml` outside the fixtures, and make any manifest outside the inventory an error. Reject target paths that leave the crate directory.
- Spec: BIZ-001, BIZ-002, ADR-020, ADR-031.
- Status: Open

### AUD-RM0-LNT-03: header scan silently skips source files, although it claims "every source file"
- Severity: Medium
- Location: `tools/license_boundary_lint.py:8` (docstring), `:55-56` (`SUFFIXES`, `SKIP_DIRS`), `:101-105`
- Category: fail-open check, overclaim
- Description: `target`, `corpus`, `artifacts`, `coverage` are skipped at any depth, including `src/`. Files with a suffix outside the list are dropped without a message.
- PoC: `crates/candor-case/src/artifacts/mod.rs` with `BUSL-1.1` and `src/target/mod.rs` with no header: rc 0. `crates/candor-source-ui/a.js` with `BUSL-1.1`: rc 0. A second, conflicting SPDX line in one `.rs` file: rc 0. Present today: `deploy/tools/config-check.manifest` has no header and is not reported as debt.
- Fix recommendation: skip these names only at the crate or fuzz root; report every file that is neither checked nor on an explicit exempt list; reject conflicting SPDX lines; correct the docstring.
- Spec: BIZ-002; COMMON rule 9.
- Status: Open

### AUD-RM0-LNT-04: dependency substitution through `.cargo/config.toml` or a fuzz manifest is not seen
- Severity: Medium
- Location: `tools/license_boundary_lint.py:163-165`; docstring line 11 says "no [patch]/[replace]"
- Category: B11.1
- Description: only the root manifest is checked. Cargo also accepts `[patch]`, `[source]` replacement and `paths` in `.cargo/config.toml`. Each fuzz crate is its own workspace with its own `[patch]`. IMPL-RM0 0.4 requires a `.cargo/config.toml`, so the file is expected.
- PoC: minimal workspace, `subtle = "=2.6.1"`, config-level patch to `ee/foo`: `cargo metadata --offline` resolves `subtle` to the local crate with `LicenseRef-EE`. The same config patch in a repository copy: lint rc 0. `[patch.crates-io]` in `crates/candor-core/fuzz/Cargo.toml`: rc 0.
- Preconditions: `Cargo.lock` also changes; cargo-deny may catch a bad licence, but not an MIT-labelled substitute.
- Fix recommendation: parse every `.cargo/config{,.toml}` and every manifest; error on `patch`, `replace`, `source`, `paths`.
- Spec: BIZ-001; IMPL-RM0 0.5.
- Status: Open

### AUD-RM0-LNT-05: claims split over lines, or in some HTML attributes, are missed in UI strings
- Severity: Medium
- Location: `tools/claims_lint.py:117-131` (`per_line`), `:134-144` (`TAG`, `ATTR_TEXT`, line-by-line `clean`), `:182`
- Category: fail-open check
- Description: `.ftl` and `.rs` are read line by line, so a wrapped message is never joined. Tags are removed per physical line. Only double-quoted `content|alt|title|aria-label` values are read. The docstring says every occurrence is an error.
- PoC (each 0 errors): `.ftl` `a = Candor is perfectly` / `    anonymous.`; `.ftl` `This site is 100%` / `secure.`; Rust string continued with `\`; HTML `100% <b` / `class='x'>secure</b>`; `<img alt='Candor is unhackable'>`; `placeholder="unhackable"`; `un&shy;hackable` (in a README).
- Impact: this is the text sources read. No such string exists today; the English catalogue already has 8 continuation lines.
- Fix recommendation: join Fluent continuation lines and Rust string continuations; strip tags over the whole block; accept both quote styles and `placeholder`/`value`; drop soft hyphens and zero-width characters. Add fixtures.
- Spec: DECISIONS §0.
- Status: Open

### AUD-RM0-LNT-06: claims lint runtime is quadratic, far over the 5 s limit inside its own size bound
- Severity: Medium
- Location: `tools/claims_lint.py:135` (`<!--.*?-->`), `:164-169` (`clause`), `:147-161` (`line_of`)
- Category: unbounded work; COMMON rule 7
- Description: `MAX_BYTES` allows 2 MiB per file, but cost grows with the square of the input.
- PoC (one `README.md`):

  | Input | Size | Time |
  |---|---|---|
  | `<!--` repeated | 39 / 78 KiB | 2.8 / 10.3 s |
  | `audited, ` repeated | 35 / 70 KiB | 3.1 / 15.9 s |
  | `audited x` lines | 19 / 39 KiB | 10.0 / 36.5 s |
  | `<!--` repeated | 390 KiB | not finished; stopped after more than 3 min |

- Exploit scenario: a pull request with a small file stalls the job until its timeout. It fails closed; the impact is availability of CI.
- Fix recommendation: cap line, block and hit counts (over the cap: exit 2); replace the comment regex with a linear scan; compute clause and line offsets once per sentence. Add a timed test.
- Status: Open

### AUD-RM0-LNT-07: licence inheritance reads the wrong table
- Severity: Low
- Location: `tools/license_boundary_lint.py:122-123` (`ws.get("package")`)
- Description: `license.workspace = true` inherits from `[workspace.package]`, not `[package]`.
- PoC: `[workspace.package] license = "AGPL-3.0-or-later"` and inheritance in `candor-case`: `cargo metadata` says AGPL-3.0-or-later; lint reports "no `license`" (rc 1). Reverse: root `[package]` AGPL with `[workspace.package]` BUSL-1.1: lint rc 0.
- Impact: today a false error; the pass needs a root package, which does not exist.
- Fix recommendation: read `ws["workspace"]["package"]["license"]`; test both directions.
- Status: Open

### AUD-RM0-LNT-08: `deny.toml` check is five prefixes, not "no non-OSI licence"
- Severity: Low
- Location: `tools/license_boundary_lint.py:12`, `:51`, `:218-228`
- PoC: `PolyForm-Noncommercial-1.0.0`, `CC-BY-NC-4.0`, `busl-1.1` added to `allow`: rc 0. A `[[licenses.clarify]]` entry that relabels `candor-ee` as MIT: rc 0. `[licenses.private] ignore = true` and `Commons-Clause` were not reported either.
- Preconditions: `deny.toml` changes need Trust Path and Security approval (36 §6.1).
- Fix recommendation: compare `allow` and `exceptions` with an exact reviewed list; error on `clarify` and on `private.ignore = true`.
- Spec: BIZ-002.
- Status: Open

### AUD-RM0-LNT-09: claims lint passes when it scans nothing; linked directories are skipped
- Severity: Low
- Location: `tools/claims_lint.py:103-111`; `tools/test_map.py` `walk`
- Description: both docstrings say a symlink gives exit 2. That holds for files, not for directories below a scanned one.
- PoC: empty root: "0 files; 0 errors", rc 0. README, `docs/` and all crate READMEs deleted: rc 0. `docs/wiki` as a symlink to a directory with "unhackable": rc 0. `test_map.py` with `crates/a/tests` as a symlink: rc 0 and the ids inside shown as unmentioned.
- Fix recommendation: exit 2 when `README.md`, `docs/` or the UI catalogue yields no file; refuse symlinked directories as the licence lint does.
- Status: Open

### AUD-RM0-LNT-10: the mention report can credit an id to code that does not name it
- Severity: Low
- Location: `tools/test_map.py:36` (`SNAKE_RE`), `:72-81` (`test_region`)
- Description: "Nothing is inferred" is not fully true.
- PoC (fixture copy): `fn quota_trips_at_002_bytes()` counts as AT-002. `#[cfg(test)] mod tests;` at the top of `lib.rs` makes a later production comment `ST-006 is not implemented yet` a test mention. `// ST-006 is NOT covered here` counts as a mention.
- Current tree: all 50 mentioned ids checked; none comes from these cases.
- Fix recommendation: accept the snake form only at the start of a function name; limit the test region to the `#[cfg(test)]` module body; list lines with a negation separately.
- Status: Open

### AUD-RM0-LNT-11: 16 of 26 mutations survive the self-tests
- Severity: Low (lowered one level from B12.1 Medium: checks, not product code)
- Location: `tools/tests/*.py`
- Survivors, licence lint (10 of 14): fuzz manifests dropped from the inventory; dependency licence test; dev-dependency exemption; workspace path base; missing workspace dependency; `[replace]`; `exceptions`; all forbidden ids except `BUSL-`; "no crates found"; `MAX_FILES`.
- Survivors, claims lint (4 of 7): symlink refusal; `MAX_FILES`; the `src/**/*.rs` glob; the ` - ` clause break.
- Survivors, test map (2 of 5): symlink refusal; empty catalogue.
- Fix recommendation: one seeded fixture or test per rule and per bound.
- Status: Open

### AUD-RM0-LNT-12: the same false claim remains in crate metadata
- Severity: Low
- Location: `crates/candor-safefs/Cargo.toml:4`: `description = "Candor single audited safe-path, ..."`
- Description: the sentence was corrected in the crate README but not here; the lint does not read manifests. `crates/candor-relay/Cargo.toml:16` and the `candor-relay` and `candor-sealer` SPEC-NOTES also say "audited" without a qualifier. `SECURITY.md` says "not been audited yet" and is not scanned.
- Fix recommendation: scan `description` and `SECURITY.md`; raise the safefs text as a cross request to the crate owner.
- Status: Open

### AUD-RM0-LNT-13: observations
- Severity: Info
- A wrong TOML type (`path = 5`) gives a Python traceback and rc 1, not the documented rc 2. Still red.
- The builder reports 18 errors before the text fixes. The final lint reports 16 on the base commit.
- The three commits carry a different `Co-Authored-By` model name from the exact line in the common brief. The removal of the tracked `tools/__pycache__/*.pyc` is correct but not listed.
- The lints are not in the Makefile or CI. Until the cross requests land they gate nothing.
- Status: Open

## 4. Checked and found correct

- `candor-safe-read` is reported as a dated deviation; its licence is unchanged.
- `classification_lint.py` left out: correct. 27 §4 and IMPL-RM0 0.3 name the file and tiers but no keys, path syntax, precedence or default.
- Catalogue parsing: 145 ST and 85 AT rows match the specs (230 distinct ids).
- The rewritten claims match `process/STATUS.md` §1 and no longer say "passed" or "independent". No existing test was removed or weakened. No change to `specs/`, `Makefile`, `.github/`, `supply-chain/` or `Cargo.lock`.
- Performance on the real tree is within 5 s.

## 5. Gate

Six Medium findings are open (LNT-01 to LNT-06). The auditor may not accept them.

Gate: FAIL 2026-12-24 a4a94b59c4673999d505ac8e64592b1d47cdc43e (AUD-RM0-LNT-01, -02, -03, -04, -05, -06)

---

## Re-test round 1, 2026-12-24

Independent AI-assisted internal review (separate agent context, same model family as the builder and fixer; none of this code written by the re-tester). Not a human or external audit.

- Re-tested commit: `77a57f45949201d381546eb91a245930f072e24b` (fixes `ec9b692`, `8afc8e5`, `77a57f4`). Base: `67de812fd0004fe492a3ddf657a50fabea48b529`.
- Scope: every line changed since `a4a94b5` in `tools/`, `docs/CI-QUALIFICATION-RUNBOOK.md` and `crates/candor-log/README.md`. More than 30 % of the unit changed, so the attacker goals were re-run (checklist §G.7).
- Tools: Python 3.13.18, rustc/cargo 1.94.1. No Rust source, crate manifest, `Cargo.lock`, `deny.toml`, `.github/` or `supply-chain/` change since base (`git diff --name-only`), so clippy, `cargo test`, PG suites, deny, vet and geiger were **not run**.
- Summary: all six Mediums fixed. Open: **Critical 0, High 0, Medium 0, Low 7, Info 2.**

### R1. Commands on the re-tested commit

| Command | Result |
|---|---|
| `license_boundary_lint.py` | rc 0; 24 crates, 478 files, 0 errors, 9 deviations |
| `claims_lint.py` | rc 0; 275 files, 0 errors, 141 allow-listed, 1 debt |
| `test_map.py` | rc 0; mention lists identical to the `a4a94b5` tool on the same tree |
| `unittest discover -s tools/tests`; `--self-test` of each | 67 OK; 39, 16, 12 OK |
| `traceability.py`, `constants_lint.py` | 2434 requirements, 0 errors; 46 constants, 0 conflicts |
| `lint-safefs.sh`, `lint-logging.sh` | OK (147 files, 17 manifests); ok (156 files) |
| each lint three times | identical output |
| new claims lint on the base commit | rc 1; all false claims removed by this unit are reported |

### R2. Prior findings

Every PoC of section 3 was run again on a `git archive` copy.

| ID | Sev | Status | Evidence |
|---|---|---|---|
| LNT-01 | Medium | Fixed (`8afc8e5`) | 5 PoC lines, 3 exempt paths and the README sentence with "with no open findings": all rc 1. Residual wording gaps: LNT-14, LNT-15 |
| LNT-02 | Medium | Fixed (`ec9b692`) | `apps/desk` MIT, `ee/candor-ee`, `[lib] path` outside: rc 1. Variants rc 1: nested manifest, `members = ["."]`, build script (string and list), `[[bin]]` into another crate, manifest under `target/`. Residual: LNT-16 |
| LNT-03 | Medium | Fixed (`ec9b692`) | `src/artifacts`, `src/target`, `a.js`, second SPDX line: rc 1. `config-check.manifest` listed as debt |
| LNT-04 | Medium | Fixed (`ec9b692`) | `.cargo/config.toml` patch and fuzz patch: rc 1 |
| LNT-05 | Medium | Fixed (`8afc8e5`) | 7 PoC strings and about 60 further forms (entities, comments, attributes, quotes, `concat!`, escapes, zero-width, full-width) tried; the misses are run-time text, look-alike letters or constructed Markdown |
| LNT-06 | Medium | Fixed (`8afc8e5`) | 70 inputs of 510 KiB: slowest 1.98 s CPU |
| LNT-07 | Low | Fixed (`ec9b692`) | valid inheritance rc 0; reverse rc 1 |
| LNT-08 | Low | Fixed (`ec9b692`) | five ids, `clarify`, `private.ignore`: rc 1. See LNT-20 |
| LNT-09 | Low | Fixed (`8afc8e5`, `77a57f4`) | empty tree, deleted areas, linked directories: rc 2 |
| LNT-10 | Low | Fixed (`77a57f4`) | three PoCs: not credited |
| LNT-11 | Low | Fixed | the prior survivors re-created here are all killed. New survivors: LNT-18 |
| LNT-12 | Low | **Open** (text only) | descriptions and `SECURITY.md` are scanned. `crates/candor-safefs/Cargo.toml:4` still says "audited"; printed as DEBT; needs the crate owner |
| LNT-13 | Info | **Open** (wiring only) | wrong TOML types no longer give a traceback. Lints are still not in the Makefile or CI. Remaining tracebacks: LNT-19 |

Tests since base: none removed, no assertion weakened. One count changed 2 to 3 (stale entry now also reported, stricter). All 16 original seeded hits remain in the expected set.

### R3. New findings

#### AUD-RM0-LNT-14: some qualifiers and one ALLOW entry excuse a completed audit
- Severity: Low (checklist §E: overly broad lint allow; needs new wording that also passes review)
- Location: `tools/claims_rules.py:63-67` (`_NEEDS_BEFORE`, `_UNTIL_BEFORE`), `:73-75`, `:128-131`; `tools/claims_allow.py:31`
- PoC, each 0 errors: "Release was blocked until an independent audit was completed."; "Obtain independent audit reports from our website."; "Every release requires an independent security audit, which Candor passed in May."; "Every component requires an independent audit and has one.". The first two are **regressions**: the `a4a94b5` lint reported them. `docs/index.html` row "External cryptography review" with the next cell changed to "Passed, no findings": 0 errors, because the ALLOW reason depends on a cell that is not checked.
- Fix recommendation: accept `until` only with `is/are/has been`; accept `obtain` only as `obtain an`; reject `requires/needs` when `which`, `and has` or `passed` follows; tie the table label to the text of its row.
- Status: Open

#### AUD-RM0-LNT-15: ordinary forms of the listed assurance claims are not matched
- Severity: Low (same reason; no such false text in the tree today, checked with grep)
- Location: `tools/claims_rules.py:22`, `:26`, `:32-34`, `:59-60`; docstring of `tools/claims_lint.py`
- PoC, each 0 errors: "Built; security audit: passed" in the status table; "Security audit (passed)"; "All audits were passed."; "Candor underwent an independent, professional security audit."; "Every component is reviewed by independent experts."; "A 3rd-party audit found no issues."; "Your anonymity is guaranteed."; "Candor guarantees your complete anonymity.". `deploy/README.md` is not scanned and not named under "Not scanned".
- Fix recommendation: allow `[:(]` or a dash between `audit` and `pass*`; a comma after `independent`; `3rd`; `review* by independent/external`; both word orders for `anonymity ... guarantee*`. Add fixtures. Name `deploy/` in the docstring or scan it.
- Status: Open

#### AUD-RM0-LNT-16: `#[path]` and `include!` can still leave the crate
- Severity: Low (deliberate obfuscation; the target must sit in an exempt directory)
- Location: `tools/cargo_tree.py:31-33` (`PATH_ATTRIBUTE`, `INCLUDE`), `:127-140`
- PoC, all accepted by rustc 1.94.1, lint rc 0 with `docs/x.rs` under BUSL-1.1: `include !("...")`; `include!/**/("...")`; `#[path = /* */ "..."]`; `#[r#path = "..."]`; `#[cfg_attr(all(), doc = "]", path = "...")]`; `#[path = $p]` in a macro; inner `#![path = "..."]`; an included `a.inc` that holds the `#[path]`.
- Fix recommendation: blank comments first (`rust_regions.mask` finds them); report every `path =` attribute and `include` macro that is not a plain literal; read included files too. Or state the limit in the docstring.
- Status: Open

#### AUD-RM0-LNT-17: ALLOW accepts ten sentences that call internal audits "independent"
- Severity: Low
- Location: `tools/claims_allow_logs.py:41,44,48,53,61,74,88,107,113,117`
- Description: for example "Existing independent audit context: process/audits/AUDIT-RM1-safefs-log.md" and "The repository's independent security reviews remain binding". The same wording was corrected as false in the runbook and in `crates/candor-log/README.md`. Here it is accepted without notice, with the reason "no claim about Candor". `docs/` is the planned Pages source.
- Fix recommendation: correct the ten sentences, or move them to DEBT so that they are printed.
- Status: Open

#### AUD-RM0-LNT-18: 16 of 118 mutations survive
- Severity: Low
- Location: `tools/tests/`
- Description: 99 killed, 19 survived, 3 of them equivalent. The fixer's "one test per rule and bound" is not met. Survivors: `.deny.toml`; `TypeError`/`ValueError` mapping to exit 2; `HEADER_LINES`; stale `HEADER_DEBT` warning; NFKC; combining characters; link targets; Rust continuation inside a word; `SPACED_TAGS`; unclosed comment followed by another kind; `outside`; `audit/`; the negation count for `no ... audit`; `SKIP_DIRS`; `SELF`; start of a `#![cfg(test)]` region. All of these work today.
- Fix recommendation: one test each.
- Status: Open

#### AUD-RM0-LNT-19: one quadratic scan and three tracebacks remain
- Severity: Low (fails closed; `test_map.py` is a report)
- Location: `tools/rust_regions.py:76-82` (`_block_end` copies the rest of the file each time); `tools/claims_text.py:134`; `tools/lint_io.py` callers
- PoC: `#![cfg(test)]}` repeated to 2 MiB: 14.4 s, though the docstring says "Linear in the input". `&#` with 5000 digits in a document: `ValueError`, rc 1. 20000 nested TOML arrays in a manifest: `RecursionError`, rc 1. Documented: rc 2.
- Fix recommendation: use `finditer(code, pos)` of a compiled pattern; map `ValueError` and `RecursionError` to `CannotCheck`.
- Status: Open

#### AUD-RM0-LNT-20: observations
- Severity: Info
- `deny.toml` `[graph]`: `all-features = false`, a shorter `targets` list and `exclude-dev` are not reported. They can hide dependencies from cargo-deny.
- `.cargo/config.toml` `build.rustc-wrapper` and `rustflags = ["--extern", ...]` are not reported and do not change `Cargo.lock`.
- A second SPDX line after a word or after more than 8 punctuation characters is not seen. Files in exempt directories (`docs/`, `process/`, `skills/`) are not checked for a conflicting header.
- Status: Open

### R4. Attacker goals

| Goal | Result |
|---|---|
| G1 false audit claim back | Reported sentences and near edits refuted; other wording: LNT-14, LNT-15 |
| G2 non-AGPL crate unnoticed | Refuted |
| G3 BUSL source unnoticed | Refuted except by obfuscation: LNT-16 |
| G4 substitute a dependency | Refuted for patch, replace, source, paths and lock entries; LNT-20 |
| G5 to G7 | Refuted, as before |
| G8 stall the gate | Refuted for both gates; report tool: LNT-19 |
| G9 pass by scanning nothing | Refuted |
| G10 false test credit | Refuted for the reported cases |

### R5. Gate

No Critical, High or Medium finding is open. LNT-14 to LNT-19 should be closed before the lints become a required CI check.

Gate: PASS 2026-12-24 77a57f45949201d381546eb91a245930f072e24b
