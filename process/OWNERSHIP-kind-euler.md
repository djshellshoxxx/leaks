<!-- SPDX-License-Identifier: CC-BY-SA-4.0 -->
# Ownership registry: branch `nodata/kind-euler-35puj1`

Companion to `process/OWNERSHIP-REGISTRY.md` for a second engineering session that ran at the
same time. That file stays the registry of the integration branch; this one lists only the paths
claimed here. Both sessions agreed on 2026-12-24 that the only merge points are `Cargo.lock` and
`supply-chain/config.toml`.

Base: `a320644` (`nodata/elegant-carson-v90s3l`). Builder, reviewer, fixer and re-tester were
separate agent contexts of the same model family. This is internal AI-assisted review. It is not
human review, not an external audit, and it clears no gate.

| Unit | Exclusive paths | Tier | Requirements |
|---|---|---|---|
| formal models | `protocol/` | T0 (models) | ST-030, ADR-006, REQ-H-63, SECT-008 |
| desk keystore | `crates/candor-desk-keystore` | T0 | RM4-10, RM4-12 (Linux part) |
| backup and restore | `crates/candor-backup` | T1 | RM5-05, RM5-06 (library part) |
| translation lint | `crates/candor-i18n-lint` | T2 | IMP-RM6-001, IMP-RM6-002 (validator) |
| support bundle | `crates/candor-support` | T1 | RM5-21 |
| limits registry | `crates/candor-limits` | T1 | IMP-RM1-001, ST-167 (crate only) |
| security scaffolding | `security/` | T2 | RM0-08, RM0-09, RM0-12, draft RM2-28 and RM3-33 |
| release tools | `tools/release/` | T2 | RM6 R07, R13 (contrast), R17; RM7 R27; RM0-10 |
| developer docs | `docs/developer/`, `docs/architecture/` | docs | tree at `a320644` |
| supply-chain checks | `tools/supply/`, `docs/REPRODUCIBILITY.md` | T1 | RM0-05, RM0-17, RM0-19, RM0-20, RM7 R25 (comparison tool and status only) |
| architecture lints | `tools/arch/` | T1 | RM0-09 (crate layering), ST-007, ST-008 |
| QA and operator docs | `qa/`, `docs/operator/` | T1 / docs | RM6 S6 (test plan), C-37 site template and check, runbooks |
| health agent library | `crates/candor-health` | T1 | RM5-11, RM2-17, RM2-24 (claimed and built 2026-12-25) |
| HTTP hostile-request harness | `tools/load/` | T2 | RM2-09, ST-075, ST-101 (claimed and built 2026-12-25) |
| reference external watcher | `tools/watcher/` | T2 | ST-155, CE F33 (claimed and built 2026-12-25) |

Round two ran out of agent quota before its last fixes were re-tested. The supply-unit fix and a
follow-up fix to the C-37 first-warning rule were finished or checked in the coordinating
session, which wrote the latter; neither had a separate re-test.

## Not wired in

Nothing here is connected to CI, the Makefile or a running service. `.github/`, `scripts/` and
`deploy/` belong to the other session.

- `bash protocol/run.sh` (needs ProVerif 2.05)
- `cargo run -p candor-i18n-lint -- --catalogs crates/candor-source-ui/locales --strict --report <new file>`
- the lints under `security/lints/` and `tools/release/`, each with its `--self-test` or unit tests
- the generator drift check in `crates/candor-limits`
- the checks under `tools/supply/`, `tools/arch/` and `qa/`
- `crates/candor-health` (a library: no binary, transport or service), `tools/load/`, `tools/watcher/`

## Open findings

- `tools/arch/arch_lint.py` exits 1 on the current tree (AR007): `candor-intake-web` enables the
  default `server` feature of `candor-intake-store`. The fix is in a crate this branch does not own.
- `security/lints/rustscan.py` mis-reads the literal `'\''`, which can hide following code from the
  RNG lint until the next double quote.
- `tools/arch/rng_lint.py` is a name heuristic; `arch_lint.py` covers the path-dependency gap.
- `candor-health`: transport, action sink and onion probe are traits; most 32 §5.2 checks have no
  implementation and report `CHECK_UNAVAILABLE`, which stops the source web by design. A forward
  clock jump can release a daily band early. `candor-support` still holds its own copy of the check ids.
- `tools/watcher/`: does not see removed or reworded banners and warnings; never run against Tor.
- `candor-health` needs a spec decision: one `keys.availability` FAIL code covers 34 F5 rows that
  differ. The agent takes the strictest one (refuses new envelopes), although for F5b, F5c and F5d
  34 says intake continues.
- `tools/load/`: a server that shuts down both directions but keeps the socket looks closed.
- The last repairs to `candor-health`, `tools/load/` and `tools/watcher/` had no separate re-test.
- C-37 check: allowed CSS values can still make the warning hard to read; it does not render.

## Waiting on other owners

| Need | Owner of the path |
|---|---|
| Slot-key HKDF and Argon2id (256 MiB) in `candor-core` for the desk keystore fallback | `candor-core` (round 2 `core-low`) |
| Backup segment-key derivation and a `BACKUP` object type in `candor-core` | `candor-core` |
| Public HMAC and a support wrap context in `candor-core` | `candor-core` |
| Adapters from `candor-backup` to the erasure log of `candor-ekv` | `candor-ekv` |
| `candor-intake-web` to set `default-features = false` on `candor-intake-store` | `candor-intake-web` |
| Re-export the `candor-health` check types instead of a copy | `candor-support` |
| `candor-support` to consume `candor-check` / `candor-platform` rule codes | those crates (not built yet) |
