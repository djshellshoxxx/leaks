<!-- SPDX-License-Identifier: CC-BY-SA-4.0 -->
# Engineering ownership registry

One row per claimed unit. Claim before editing; an unlisted path is unowned, a listed path is
occupied until its row says `integrated`. Unknown ownership counts as occupied. Only local
`wip/*` branches are used; everything is integrated serially onto the integration branch.

Integration branch: `nodata/elegant-carson-v90s3l` · base: `49dbcfa` (`claude/tender-tesla-z8tfnl`)
Session: 2026-12-24, coordinator = AI session (builder, auditor and fixer are separate agent
contexts of the same model family; this is not human or external review).

## Round 1

| Unit | Branch | Exclusive paths | Tier | Requirements | Depends on | Status |
|---|---|---|---|---|---|---|
| A1 web | `wip/web` | `crates/candor-intake-web`, `crates/candor-source-ui` | T1 | SW-14, SW-15, WEB-11, 11 §5.6, S08, C4 signals | sealer/store protocol (stable) | building |
| A2 daemons | `wip/daemons` | new intake binary crate(s), `deploy/`, `crates/candor-memlock` | T1 | IMP-RM2-001/003/004/005/010, O-2, O-3, ADR-055..057 | sealer, store, web public APIs | building |
| B1 authz | `wip/authz` | `crates/candor-authz`, `crates/candor-auth`, `crates/candor-case` | T1 | IMP-RM3-004..007/013, 15 §4-§5, ADR-015/029/037/044/045 | none | building |
| C1 case-db | `wip/casedb` | `crates/candor-case-db` | T1 | IMP-RM3-001..003/008, SEC-001/003, 09 §5-§9 | none | building |
| C2 relay | `wip/relay` | `crates/candor-relay` | T1 | IMP-RM3-009..012, 07 §5.4, ADR-009/038/047 | none | building |
| C3 worker/notify | `wip/worker` | `crates/candor-worker`, `crates/candor-notify` | T1 | 07 §5.7, §5.8, §6; IMP-RM3-016 | none | building |
| D1 audit | `wip/audit` | `crates/candor-log`, new `crates/candor-audit` | T1 | LOG-25, LOG-26, 07 §5.9, 20, IMP-RM3-014 | none | building |
| D2 erasure | `wip/ekv` | `crates/candor-ekv`, `crates/candor-retention` | T0/T1 | SEC-004, SEC-006, IMP-RM3-017/018, 07 §5.12, 35, ADR-025/033/044/047 | none | building |
| C4 keydir | `wip/keydir` | new `crates/candor-keydir` | T0/T1 | IMP-RM3-015, 07 §5.10, 04 §14, ADR-036/046 | key-directory verifier in `candor-sealer::server::{kd,merkle,directory}` (path dependency, not copied) | queued |
| E1 viewer host | `wip/viewer` | new `crates/candor-viewer-host` | T1 | 10 §6, §10, §15; IMPL-RM4 §4.5, §4.7; ADR-012/042 | none | queued |
| F1 platform/check | `wip/platform` | new `crates/candor-platform`, new `crates/candor-check` | T0/T1 | IMPL-RM5 S2, S4, S6; ADR-028/040/045 | none | queued |
| F2 update client | `wip/update` | new `crates/candor-update` | T0 | IMPL-RM5 S3, 33 §4, §7, §8, §14; ADR-046(3) | none | queued |

## Side units (2026-12-24)

| Unit | Branch | Exclusive paths | Tier | Scope | Status |
|---|---|---|---|---|---|
| G1 dependency advisories | `wip/deps` | `Cargo.lock`, version pins in `crates/*/Cargo.toml`, `crates/candor-safefs` | T0/T1 | 15 RustSec advisories, `zip` 4 to 9; no `cargo-vet` or `deny.toml` change | building |
| G2 CI gates | `wip/ci` | `.github/workflows`, `scripts` | T2 (Release/Supply-chain owner review) | live PostgreSQL suites, deploy checks, missing fuzz targets, `deny.toml` expiry check | building |
| K1 key-directory verifier | `wip/kd` | new `crates/candor-kd`, `crates/candor-sealer` | T0/T1 | structural move of `server::{kd,merkle,directory}` and the strict CBOR decoder they use; no behaviour change; the sealer re-exports every public path | building |
| G3 repository lints | `wip/lints` | `tools` | T2 | licence boundary, banned claims, test-ID map | integrated (`bd0157b`), gate PASS |

## Round 2 (planned; scopes and acceptance checks in `process/ROADMAP-GAP-MAP.md`)

A unit starts only when everything it needs is integrated. The move half of `kd-verifier` runs now
as K1; its behaviour half (sealer shutdown drain) stays a separate later unit.

| Unit | Exclusive paths | Needs |
|---|---|---|
| kd-verifier | crates/candor-kd (new), `crates/candor-sealer` | dependency-advisories |
| lab-canary | crates/candor-lab (new) | daemons, web |
| casedb-repos | `crates/candor-case-db` | casedb, authz, dependency-advisories |
| case-service | `crates/candor-case` | authz, casedb, audit, ekv |
| storage-fs | `crates/candor-safefs`, crates/candor-blob (new) | dependency-advisories |
| istore-relay | `crates/candor-intake-store` | relay, daemons, dependency-advisories |
| relay-import | `crates/candor-relay` | relay, casedb, audit |
| intake-time | crates/candor-time (new) | daemons |
| intake-wiring | `crates/candor-intake-daemons`, `deploy/` | daemons, update, platform, dependency-advisories |
| keydir-store | `crates/candor-keydir` | keydir, casedb, audit |
| erasure-service | `crates/candor-ekv`, `crates/candor-retention` | ekv, casedb, audit |
| worker-jobs | `crates/candor-worker`, `crates/candor-notify` | worker, ekv, casedb, relay, audit |
| staff-auth | `crates/candor-auth` | authz, casedb, audit |
| desk-core | crates/candor-desk-core (new) | authz, relay |
| candorctl | crates/candorctl (new) | casedb, audit, platform, daemons |
| core-low | `crates/candor-core` | dependency-advisories, web |
| api-pipeline | crates/candor-api (new) | authz, casedb, audit |

## Owner decisions

| Date | Decision |
|---|---|
| 2026-12-24 | The key-directory verifier may move from `candor-sealer` into its own crate with the code unchanged and a separate audit. This is an exception to `AGENTS.md` "Safe sequencing" step 5 for this move only. |
| 2026-12-24 | Commit SHAs on the integration branch stay as they are, because the audit files cite them. No sign-off rebase. The `dco` job therefore stays red on pull request 19 until the owner records an attestation for the commits it lists. |

Shared files (`Cargo.lock`, `supply-chain/config.toml` `[policy.*]` blocks, `process/STATUS.md`,
this file) are changed only by the coordinator at integration, except first-party lock edges and
append-only policy blocks for a unit's own new crate.
