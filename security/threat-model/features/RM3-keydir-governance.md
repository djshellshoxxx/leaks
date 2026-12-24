<!-- SPDX-License-Identifier: CC-BY-SA-4.0 -->
# Threat model: RM3-keydir-governance (DRAFT, NOT APPROVED)

Status: DRAFT - NOT APPROVED
Feature-Id: RM3-keydir-governance
Approvals: none (Security Lead: pending; Anonymity Reviewer: pending)
Scope-Paths: crates/candor-sealer/src/server/ crates/candor-case-db/src/repo/kd.rs

## 0. Scope and state
The key directory decides who can read new reports. Built: the intake-side
snapshot verifier and database tables for entries, checkpoints, cosignatures and
member epoch keys. Not built: a directory service, publication schedule,
transport to intake, a reusable verifier for Desk and Source App, witnesses.

- Verifier: `crates/candor-sealer/src/server/directory.rs#verify`, `crates/candor-sealer/src/server/kd.rs`, `crates/candor-sealer/src/server/merkle.rs`, `crates/candor-sealer/src/server/mod.rs#install_snapshot`
- Selection: `crates/candor-sealer/src/server/select.rs`
- Tables: `crates/candor-case-db/src/repo/kd.rs#EntryType`, `crates/candor-case-db/migrations/0001_case_schema.sql#kd_entry`

## 1. Data flow
```mermaid
flowchart LR
  subgraph Z-RCP
    admin[roster and key changes signed by staff]
  end
  subgraph Z-CORE
    dir[C-14 directory, not built] --> tables[(kd schema)]
  end
  subgraph Z-INTAKE
    sealer[C-07 verifier]
  end
  wit[independent witnesses]
  admin -.-> dir
  dir -.->|snapshot via relay, not built| sealer
  dir -.-> wit
```

## 2. STRIDE per element
| Element | S | T | R | I | D | E |
|---|---|---|---|---|---|---|
| Signed entries | signer rules per entry type | full tree recomputed on verify | log is append-only | roster is readable | missing entries fail closed | independent approver and time lock for loosening |
| Checkpoint | log key and witness signatures | consistency proof from high-water mark | checkpoints persisted | none | stale snapshot stops sealing | log key compromise is partly bounded by witnesses |
| Tables | database role | append-only trigger on entries | n/a | staff data | n/a | database does not check signatures or approvals |

## 3. LINDDUN per data flow
| Flow | Linkability | Identifiability | Non-repudiation | Detectability | Disclosure | Unawareness | Non-compliance |
|---|---|---|---|---|---|---|---|
| staff to directory | links staff to channels | staff identified | wanted: signed governance | changes visible to monitors | roles and labels visible | staff are listed | tenure and revocation records |
| directory to intake | none | none | signatures | publication cadence | roster | none | fixed weekly slot is a spec rule, not built |

## 4. Threat mapping
| Threat | Control in code | Gap |
|---|---|---|
| THR-046 | recipients only from verified entries | no verifier for Desk and Source App |
| THR-102 | consistency proof, witness policy, maximum age 7 days | one intake keeps one high-water mark; no gossip |
| THR-132 | freshness uses the caller's day | no independent time |
| THR-131 | independent approval, time locks, objections, revocations checked | collusion of approvers passes checks |
| THR-007 | pinned trust roots | pinning distribution not built |
| THR-139 | distinct-witness and weight rules | role separation of staff is a deployment matter |
| THR-118 | witness sink needed | no monitoring exists |

## 5. Compromise-drill increment
| Drill | What an adversary newly learns from this feature |
|---|---|
| AT-020 | Stored snapshot: staff public keys, channels, COI policy. |
| AT-021 | Directory history and member epoch key states. |
| AT-022 | Directory administration events. |
| AT-023 | Admin events for roster changes. |
| AT-024 | The ability to seal to attacker keys for Tier W, by changing the sealer. |
| AT-025 | The log key, so forged snapshots are possible until witnesses disagree. |
| AT-026 | The same directory history as AT-021. |
| AT-027 | The ability to propose roster changes, which wait for a second approver and time lock. |
| AT-028 | A staff signing key, usable to sign proposals. |
| AT-029 | A malicious verifier can accept any snapshot. |
| AT-030 | Nothing, because the monitor does not read the directory. |
| AT-031 | Nothing beyond public directory data, because this feature adds no secret to the intake. |
| AT-032 | Nothing, because no vendor channel exists. |

## 5a. Inferential analysis
| Value (time, count or membership) | (i) timing correlation | (ii) intersection over visits | (iii) differencing | (iv) COI exclusion inference | Test |
|---|---|---|---|---|---|
| publication time of directory changes | yes if changes follow reports, such as removing a member | no | yes between snapshots | no | AT-086 |
| roster membership | no | no | yes between versions | yes: COI policy and roster edits show who was fenced off | AT-084 |
| member epoch key count and state | no | no | yes: a missing epoch key shows absence | yes | AT-086 |
| checkpoint tree size | yes: growth reveals change volume | no | yes | no | AT-086 |

## 6. Canary markers and sinks
Markers: excluded role label, staff key fingerprint. Sinks: S06, S07, S16, S24.

## 7. Abuse cases
- Malicious admin (THR-018): adds a hidden recipient. Verifier requires the signer rules; a single credential is not enough.
- Accused executive (THR-020): changes the roster so reports reach them or nobody. Time locks and objections slow this; they do not stop collusion.
- Malicious server (ADR-027): shows different directories to different sources. Needs witnesses and gossip, not built.
- Investigator (THR-019): revokes a colleague key to force re-routing.

## 8. Tests
Existing: `crates/candor-sealer/tests/directory.rs`,
`crates/candor-sealer/tests/fail_closed.rs#coi_excluding_every_triage_member_redirects_to_alternative`,
`crates/candor-case-db/tests/pg.rs#append_only_and_guard_triggers` (needs a database).

Missing: ST-033, ST-046, AT-086, a verifier shared by clients, split-view test with real witnesses.

## 9. Residual risks
- Governance relies on people; colluding approvers can change who reads reports.
- A split view shown to one source is not detected today.
- Time locks use the intake's notion of the day, not the inclusion day.
