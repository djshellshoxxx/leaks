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

## Not wired in

Nothing here is connected to CI, the Makefile or a running service. `.github/`, `scripts/` and
`deploy/` belong to the other session.

- `bash protocol/run.sh` (needs ProVerif 2.05)
- `cargo run -p candor-i18n-lint -- --catalogs crates/candor-source-ui/locales --strict --report <new file>`
- the lints under `security/lints/` and `tools/release/`, each with its `--self-test` or unit tests
- the generator drift check in `crates/candor-limits`

## Waiting on other owners

| Need | Owner of the path |
|---|---|
| Slot-key HKDF and Argon2id (256 MiB) in `candor-core` for the desk keystore fallback | `candor-core` (round 2 `core-low`) |
| Backup segment-key derivation and a `BACKUP` object type in `candor-core` | `candor-core` |
| Public HMAC and a support wrap context in `candor-core` | `candor-core` |
| Adapters from `candor-backup` to the erasure log of `candor-ekv` | `candor-ekv` |
| `candor-support` to consume `candor-check` / `candor-platform` rule codes | those crates (not built yet) |
