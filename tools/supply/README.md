<!-- SPDX-License-Identifier: CC-BY-SA-4.0 -->
# Supply-chain checks

Stdlib Python, offline. Exit codes: 0 pass, 1 violation, 2 could not check. **None of these is wired into CI yet.**

| Script | Item | Checks |
|---|---|---|
| `signed_commits.py BASE [HEAD]` | RM0-05 | Every commit in the range is SSH-signed by a key in `security/allowed_signers` as it exists at BASE |
| `cooldown_check.py --published FILE` | RM0-19 | Every crates.io package in `Cargo.lock` was published at least 14 days ago |
| `crate_names_check.py` | RM0-20 | Every registry crate name is in `crate-names.allow`; hints at lookalikes |
| `sbom_check.py SBOM...` | RM0-17 | Every `Cargo.lock` package is in the CycloneDX file(s) |
| `compare_builds.py --expect FILE A B` | RM7 R25 | Two artefact sets match byte for byte (`docs/REPRODUCIBILITY.md`) |

Run the tests (needs `git` and `ssh-keygen`; keys are throwaway, made in temp directories):

```sh
python3 -m unittest discover -s tools/supply/tests
```

## Wiring into CI

- Run the script and read its allow-list from the **base** revision. A change must not be able to edit the check or the list that judges it.
- `signed_commits.py` refuses a shallow clone, so the job needs full history (`fetch-depth: 0`).
- `cooldown_check.py` and `crate_names_check.py` read first-party crate names from `crates/` beside the lock file (`--root` overrides). A lock entry without a source that is not one of them, at its manifest's version, fails.
- Cooldown: pass `--base-lock` (the base `Cargo.lock`) so only new or changed entries need a publication time. Pass `--security-fix NAME@VERSION` only after the `security-fix` label and diff review exist; the tool cannot verify either.

## Not built, or blocked

- `security/allowed_signers` does not exist, so `signed_commits.py` exits 2 until maintainers enrol hardware keys. It accepts only `sk-*` SSH key types unless `--allow-software-keys` is given, and only plain `principals [options] keytype key [comment]` lines (options: `namespaces`, `valid-after`, `valid-before`). The key type does not prove hardware: attestation and the touch or PIN flag are not checked. OpenPGP signatures, which 28 §4 also permits, are rejected. Release tags are not checked.
- Nothing fetches publication times. The input file is trusted as given.
- `sbom_check.py` matches by name and version. Path and git lock entries that share both with each other, and with no crates.io entry, are satisfied by one component.
- `crate-names.allow` was seeded from the current lock file and has not been reviewed name by name. Owner or maintainer change detection (SCM-020), the geiger baseline and the ST-134 fixtures are not built.
- `sbom_check.py` **fails on the SBOMs `scripts/sbom.sh` produces today**: cargo-cyclonedx 0.5.9 leaves out development-only dependencies, which `Cargo.lock` lists. Someone has to decide whether the SBOM should include them or the reference should be `cargo auditable` data. CycloneDX 1.6, CBOM and SPDX output are not built.
