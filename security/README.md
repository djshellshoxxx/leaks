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
```

The last form is the `tm-link` rule. It rejects links to unapproved drafts
unless `--allow-draft` is given. Today every model is a draft.

Exit status is 0 (clean), 1 (findings) or 2 (could not run). Each lint has
passing and seeded failing fixtures in `lints/fixtures/`.

## Changing things

- New crate: add a `crates/<name>/` rule and a `rule-of-2.toml` entry, or the lint fails.
- New crypto dependency or version: update `proof-tcb.toml`.
- New native build or `-sys` crate: add it to the inventory.

## Not done yet

- The lints are not wired into CI or the Makefile.
- `asvs-map.csv` and `semgrep/` rules are missing. ASVS IDs must be copied from the official 5.0.0 release, which was not checked.
- No `cargo geiger` baseline and no `ldd`/`nm` check (no sealer binary exists).
- Route-registry lint (part of ST-004) does not exist.
- Models sit in `security/threat-model/features/`; 27 §10.2 names `threat-model/features/`. The lint reads both.
