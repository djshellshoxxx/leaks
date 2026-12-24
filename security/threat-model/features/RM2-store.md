<!-- SPDX-License-Identifier: CC-BY-SA-4.0 -->
# Threat model: RM2-store (DRAFT, NOT APPROVED)

Status: DRAFT - NOT APPROVED
Feature-Id: RM2-store
Approvals: none (Security Lead: pending; Anonymity Reviewer: pending)
Scope-Paths: crates/candor-intake-store/

## 0. Scope and state
Persists sealed envelopes, minimal source accounts, the reply set and the signed
deletion list. PostgreSQL and in-memory backends, an IPC server with peer
roles, and a staged hand-over for large bundles. No daemon binary; relay
operations are reserved and refused.

- Schema: `crates/candor-intake-store/migrations/0001_intake_schema.sql`
- Interface: `crates/candor-intake-store/src/store.rs#uniform_rewrite`
- Backends: `crates/candor-intake-store/src/pg.rs`, `crates/candor-intake-store/src/memory.rs`
- IPC: `crates/candor-intake-store/src/server/mod.rs#admit`, `crates/candor-intake-store/src/proto/mod.rs`
- Hand-over: `crates/candor-intake-store/src/staged.rs`
- Deletion: `crates/candor-intake-store/src/deletion.rs#account_del_hash`
- Host: `deploy/intake/systemd/candor-intake-store.service`, `deploy/intake/postgresql`

## 1. Data flow
```mermaid
flowchart LR
  subgraph Z-INTAKE
    web[C-06] -->|read ops| store[C-08 store]
    sealer[C-07] -->|commit, account ops| store
    store --> pg[(PostgreSQL)]
    store --> blobs[ciphertext blob dir]
  end
  subgraph Z-CORE
    relay[C-09 relay]
  end
  relay -.->|export endpoint not built| store
```

## 2. STRIDE per element
| Element | S | T | R | I | D | E |
|---|---|---|---|---|---|---|
| IPC peers | role by peer uid | binary protocol with strict bounds | none | replies and ciphertext only | per-role connection caps | web role has read ops only |
| PostgreSQL | role passwords or peer auth from deploy config | grants and triggers stop delete and rewind of `intake_meta` and `deletion_list` only; the app role can update and delete envelopes and replies | none | dates only | disk full | maintenance role can drop the database |
| Blob hand-over | sealer uid checked | hashes checked before commit | none | bucketed ciphertext | in-flight and size caps | sealed descriptor only |
| Deletion list | K31 signature | hash chain | signed record of deletions | keyed hashes only | restore-pending blocks service | app role can clear restore-pending |

## 3. LINDDUN per data flow
| Flow | Linkability | Identifiability | Non-repudiation | Detectability | Disclosure | Unawareness | Non-compliance |
|---|---|---|---|---|---|---|---|
| sealer to store | account tag links one mailbox's messages | no identity fields | none | chaff in same format | ciphertext | none | minimal schema |
| store to web | fetch-all pages, same for every reader | none | none | a deleted real reply changes the published set at a slot | ciphertext pages | source is told replies expire | retention job not built |
| store to relay | batch number orders envelopes | none | none | batch size per slot | ciphertext | none | import schedule not built |

## 4. Threat mapping
| Threat | Control in code | Gap |
|---|---|---|
| THR-015 | ciphertext and verifiers only; no recipient ids | disk order and WAL can hint insertion order |
| THR-017 | signed deletion list applied after restore | backup tooling absent |
| THR-038 | day granularity; no clock reads in the crate | host file times are outside the store |
| THR-132 | store takes the day from the caller | no independent time provider exists |
| THR-134 | uniform rewrite at slots | xid order visible between rewrites |
| THR-135 | fetch-all, no per-mailbox read record | PostgreSQL statistics settings must be applied by deploy |
| THR-101 | unique group digest per stored envelope (`crates/candor-intake-store/migrations/0001_intake_schema.sql#group_sha256`) | replay after the row is removed |
| THR-020 | none against the store process itself: the schema grants `candor_istore` DELETE on `envelope`, `envelope_part`, `reply` and `source_account` (`crates/candor-intake-store/migrations/0001_intake_schema.sql#GRANT SELECT, INSERT, UPDATE, DELETE ON`) and no trigger guards them | a compromised store process, or anyone holding that role, can delete or alter envelopes before import and replies before they are read; nothing in this repository detects it |
| THR-042 | none in this crate | backup and restore not built |
| THR-130 | crypto-erasure is the control for copies | hypervisor snapshots defeat row deletion |

## 5. Compromise-drill increment
| Drill | What an adversary newly learns from this feature |
|---|---|
| AT-020 | Envelope ciphertext, bucket sizes, received day, release day, account public keys and verifiers, 30-day reply set, deletion count, counters. |
| AT-021 | Nothing, because case storage is separate. |
| AT-022 | Nothing, because statement logging is disabled and checked. |
| AT-023 | Nothing, because nothing is exported. |
| AT-024 | All rows plus the order of new commits while watching. |
| AT-025 | Nothing, because core cannot reach this database. |
| AT-026 | The same as AT-020 for the backup date, plus changes between backups. |
| AT-027 | With database maintenance rights, the same as AT-020. |
| AT-028 | Nothing, because recipient devices hold no intake data. |
| AT-029 | A malicious build can record times and order per account. |
| AT-030 | Only health bands, once a monitor exists. |
| AT-031 | Disk snapshot gives AT-020 plus WAL order; RAM adds buffered rows. |
| AT-032 | Nothing, because no vendor channel exists. |

## 5a. Inferential analysis
| Value (time, count or membership) | (i) timing correlation | (ii) intersection over visits | (iii) differencing | (iv) COI exclusion inference | Test |
|---|---|---|---|---|---|
| received_date, release_day | yes at day grain | no | yes between two snapshots | no | AT-040 |
| batch number and xid order | yes until the next uniform rewrite | yes across snapshots | yes | no | AT-041 |
| counter_month | yes at month grain | no | yes across snapshots | no | AT-085 |
| reply set membership | yes: a change shows a reply was added or deleted | yes over repeated observation | yes | no | AT-078 |
| account inactivity field | no finer than its stored grain | yes across snapshots | yes | no | AT-081 |
| directory_snapshot rows | no, staff data | no | no | yes if roster changes follow reports | AT-082 |

## 6. Canary markers and sinks
Markers: account verifier, deletion hash, staged blob name. Sinks: S04, S06, S08,
S13, S17.

## 7. Abuse cases
- Malicious insider with database access (THR-018): copies rows repeatedly to watch for change. Learns day-level activity and reply changes.
- Accused insider (THR-019, THR-020): deletes envelopes before import. The database does not block this for the app role: `candor_istore` can delete and update envelopes, parts, replies and accounts, so control of the store process or its credential is enough to suppress a report. Root can too. The maintenance role `candor_intake_maint` has no grant on those tables; as database owner it can destroy the whole database, not single rows.
- Compromised web process: can read what the web role can; cannot commit envelopes or call relay operations.
- Malicious server (ADR-027): can withhold replies from one source; not detectable by a Tier W source.

## 8. Tests
Existing: `crates/candor-intake-store/tests/staged.rs#staged_wrong_peer_uid_refused`,
`crates/candor-intake-store/tests/staged.rs#staged_bundle_hostile_variants_refused`,
`crates/candor-intake-store/tests/source_lint.rs#no_wall_clock_access`,
`crates/candor-intake-store/tests/source_lint.rs#no_dynamic_sql`,
`crates/candor-intake-store/tests/pg.rs#pg_schema_lint_live` (skips without CANDOR_TEST_PG),
`crates/candor-intake-store/tests/memory.rs`, fuzz under `crates/candor-intake-store/fuzz`.

Missing: relay endpoint tests (RL-01 to RL-12), AT-081, AT-091, a CI job that fails when the PostgreSQL tests are skipped.

## 9. Residual risks
- Gap: report suppression. A compromised store process can delete envelopes and replies without trace. No delete guard or completeness check exists between intake and core.
- A root or database administrator can watch the intake over time.
- The in-memory store's dummy objects lack the real header format; a production daemon must supply real-format dummies.
- Deleting rows does not remove copies made by the infrastructure.
- Internal self-review only (`crates/candor-intake-store/SPEC-NOTES.md`). No independent audit.
