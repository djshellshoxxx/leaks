<!-- SPDX-License-Identifier: CC-BY-SA-4.0 -->
# Threat model: RM3-ekv-retention (DRAFT, NOT APPROVED)

Status: DRAFT - NOT APPROVED
Feature-Id: RM3-ekv-retention
Approvals: none (Security Lead: pending; Anonymity Reviewer: pending)
Scope-Paths: crates/candor-ekv/ crates/candor-retention/ crates/candor-worker/

## 0. Scope and state
Per-case erasure keys and the schedule that destroys them. Everything here is an
in-memory model: no persistence, no vault master key, no TPM or HSM, no daemon,
no audit binding. Not fit to hold real case keys.

- Vault: `crates/candor-ekv/src/lib.rs#approve_destroy`, limits noted in `crates/candor-ekv/SPEC-NOTES.md`
- Disposal states: `crates/candor-retention/src/lib.rs#RetentionWorker`
- A second retention model and job leasing: `crates/candor-worker/src/retention.rs`, `crates/candor-worker/src/job.rs`
- Database side: `crates/candor-case-db/src/repo/retention.rs`

## 1. Data flow
```mermaid
flowchart LR
  subgraph Z-CORE
    case[C-10 case service] --> ekv[erasure key vault]
    sched[retention worker] -->|tombstone, destroy| ekv
    ekv --> db[(wrapped member keys in C-12)]
  end
```

## 2. STRIDE per element
| Element | S | T | R | I | D | E |
|---|---|---|---|---|---|---|
| Vault | handle is a sequential number, not a capability | AEAD binds tenant, case, epoch, recipient | no audit of destroy | keys in process memory; reallocation leaves copies | wrong destroy loses a case | approver ids are not authenticated |
| Retention worker | caller is trusted | state order enforced | none | case ids and due days | legal hold blocks | no authorization check |
| Job queue | worker lease | attempts and lease bounded | none | none | dead jobs stop disposal | n/a |

## 3. LINDDUN per data flow
| Flow | Linkability | Identifiability | Non-repudiation | Detectability | Disclosure | Unawareness | Non-compliance |
|---|---|---|---|---|---|---|---|
| case to vault | handle links wraps of a case | staff only | destroy needs two ids | none | plaintext wrap bytes pass through | staff see disposal proposals (not built) | retention law and holds |
| worker to vault | due date links to case age | none | proposal before disposal | disposal is observable | none | none | hold overrides disposal |

## 4. Threat mapping
| Threat | Control in code | Gap |
|---|---|---|
| THR-017 | destroying the key makes outer wraps unreadable | backups of a future persistent vault must not revive keys |
| THR-130 | crypto-erasure as the control for copies | no persistent design, so copies are unassessed |
| THR-018 | two distinct approvers to destroy | identifiers are caller supplied; approvals never expire |
| THR-128 | legal hold blocks every transition | hold itself has no authorization or audit |
| THR-013 | zeroize on drop | stack copy and vector reallocation are not wiped; `unseal` returns a plain vector |
| THR-012 | AEAD with random nonce | uses the AEAD crate directly instead of candor-core; associated data has no domain label or version |
| THR-117 | restore marks keys missing and rekeys | recovery procedure not built |

## 5. Compromise-drill increment
| Drill | What an adversary newly learns from this feature |
|---|---|
| AT-020 | Nothing, because intake holds no erasure keys. |
| AT-021 | Retention states and due days; wrapped keys stay unreadable without the vault. |
| AT-022 | Disposal events, once audited. |
| AT-023 | Nothing, because no export is defined. |
| AT-024 | Nothing, because the vault is in the core zone. |
| AT-025 | Every live erasure key in vault memory. |
| AT-026 | Vault keys if a future vault is backed up with the database. |
| AT-027 | Ability to request holds or destruction if the future API allows it. |
| AT-028 | Nothing, because devices hold inner wraps only. |
| AT-029 | A malicious build can copy keys before destroying them. |
| AT-030 | Nothing, because no vault metrics exist. |
| AT-031 | RAM snapshot yields vault keys, including stale copies. |
| AT-032 | Nothing, because no vendor channel exists. |

## 5a. Inferential analysis
| Value (time, count or membership) | (i) timing correlation | (ii) intersection over visits | (iii) differencing | (iv) COI exclusion inference | Test |
|---|---|---|---|---|---|
| retention due day | yes: it is derived from a case date | no | yes between snapshots | no | AT-040 |
| number of key handles | yes: each case raises the counter | no | yes | yes: a gap reveals a hidden case | AT-041 |
| disposal events per run | no | no | yes: batch size shows cases of one age | no | AT-085 |
| approver set on destroy | no | no | no | yes if an excluded member is never an approver | AT-082 |

## 6. Canary markers and sinks
Markers: erasure key bytes, case id. Sinks: S07, S12, S13, S18.

## 7. Abuse cases
- Malicious admin (THR-018): supplies two made-up approver ids and destroys a case key.
- Accused investigator or manager (THR-019, THR-020): destroys or holds a case to suppress or delay it.
- Malicious server (ADR-027): claims destruction but keeps a copy; recipients cannot verify.

## 8. Tests
Existing: `crates/candor-ekv/tests/aead_lifecycle.rs#st_rm3_aad_binds_tenant_case_epoch_and_recipient`,
`crates/candor-ekv/tests/aead_lifecycle.rs#st_rm3_destroy_makes_old_outer_wraps_unreadable`,
`crates/candor-retention/tests/hold_regressions.rs`,
`crates/candor-worker/tests/job_retention.rs#st_rm3_legal_hold_always_blocks_retention_disposal`.

Missing: AT-089, AT-091, authenticated dual control tests, memory scan (ST-027).

## 9. Residual risks
- Deleting a key does not remove plaintext already read or exported.
- Infrastructure snapshots may keep keys past destruction.
- Two retention models can disagree; only one should remain.
