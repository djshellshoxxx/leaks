<!-- SPDX-License-Identifier: CC-BY-SA-4.0 -->
# security/

Machine-readable security policy and draft threat models (specs/27, IMPL-RM0
step 0.3, IMPL-00). Everything here is an engineering draft. Nothing has a
Security Lead, Anonymity Reviewer or Crypto Reviewer sign-off, because those
roles are not staffed, and none of it is an independent audit.

| File | What it is |
|---|---|
| `classification.toml` | tier (T0, T1, T2) for every path |
| `unsafe-allowlist.toml` | crates that may use `unsafe` |
| `rule-of-2.toml` | per component: untrusted input, unsafe language, high privilege |
| `memory-unsafe-inventory.md` | C/C++ components, native code and `unsafe` in dependencies |
| `proof-tcb.toml` | what is and is not verified in each crypto dependency |
| `review-checklist.md` | reviewer checklist for T0 and T1 changes |
| `threat-model/features/` | template and draft feature models |
| `lints/` | the checks below |

## Checks

Python 3.11 or newer, standard library only.

```
python3 security/lints/classification_lint.py
python3 security/lints/classification_lint.py --self-test
python3 security/lints/tm_lint.py
python3 security/lints/tm_lint.py --self-test
python3 security/lints/tm_lint.py --pr-body body.txt --changed changed.txt
python3 security/lints/test_grounding.py
python3 security/lints/test_rustscan.py
```

The last form is the `tm-link` rule. It rejects links to unapproved drafts
unless `--allow-draft` is given. Today every model is a draft.

`test_grounding.py` pins statements in the models and policy tables to the code
they describe, so a later change on either side is noticed.

`test_rustscan.py` checks how `lints/rustscan.py` reads Rust: literals, comments
and which code is test-only. `tools/arch/rng_lint.py` uses the same reader, so
the file also checks that lint's view of those cases.

Exit status is 0 (clean), 1 (findings) or 2 (could not run). Each lint has
passing and seeded failing fixtures in `lints/fixtures/`.

`lints/floor.py` holds what a checked tree cannot lower: minimum tiers (27 §4),
the current workspace lint levels, the `clippy.toml` bans and the deny set.
CI must run the lints from the base branch, so a pull request cannot edit the
check that judges it.

Limits of the text checks: an `allow` on a single function or statement passes
and is left to review. Macro expansion (also a renamed `include!`, or a
user-defined attribute named `test`), `include!` and `#[path]` are not followed,
and a crate whose production code uses either of the last two, or `mod name;`
inside a block, gets no exemption for `#[cfg(test)] mod name;` files or for the
files below a `#![cfg(test)]` file. A directory that holds a Cargo target is not
exempt either. `tests/`, `benches/`, `fuzz/` and `examples/` count as production
in a crate whose manifest names a target there.

Code counts as test code only under `#![cfg(test)]` at the head of a file, or
under `cfg(test)`, `cfg(all(test, ..))`, `test` or `tokio::test` on an item. A
test attribute on a generic parameter, argument of a `name!` invocation, field,
variant, match arm or statement exempts nothing, so it can raise a finding in
code that only tests compile. A first line starting `#!` is skipped where rustc
drops it: unless `[` follows, after whitespace and non-doc comments.

## Changing things

- New crate: add a `crates/<name>/` rule and a `rule-of-2.toml` entry, or the lint fails.
- New crypto dependency or version: update `proof-tcb.toml`.
- New native build or `-sys` crate: add it to the inventory.

## Not done yet

- The lints are not wired into CI or the Makefile.
- RM0-12 is partial. There are no seeded-violation clippy fixtures
  (`tools/lint-fixtures/`, ST-007), so nothing shows that each ban actually fires.
- `[workspace.lints]` is below IMPL-00 §4.2 and 27 §12.2: `indexing_slicing` and
  `arithmetic_side_effects` are `warn` (CI's `-D warnings` makes them errors
  there only), and `todo`, `unimplemented`, `unreachable`, `string_slice`,
  `cast_possible_truncation` and most other §4.2 lints are not set. The floor
  keeps the current levels; it does not meet the spec.
- Rule of 2: BLAKE3's C and assembly run over outside bytes inside the sealer,
  which holds source private keys. `rule-of-2.toml` records this as an open
  issue, pending the `pure` feature or a Security Lead decision.
- `asvs-map.csv` and `semgrep/` rules are missing. ASVS IDs must be copied from the official 5.0.0 release, which was not checked.
- No `cargo geiger` baseline and no `ldd`/`nm` check (no sealer binary exists).
- Route-registry lint (part of ST-004) does not exist.
- Models sit in `security/threat-model/features/`; 27 §10.2 names `threat-model/features/`. The lint reads both.
