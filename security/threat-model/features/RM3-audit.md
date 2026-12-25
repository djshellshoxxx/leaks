<!-- SPDX-License-Identifier: CC-BY-SA-4.0 -->
# Threat model: RM3-audit (DRAFT, NOT APPROVED)

Status: DRAFT - NOT APPROVED
Feature-Id: RM3-audit
Approvals: none (Security Lead: pending; Anonymity Reviewer: pending)
Scope-Paths: crates/candor-log/ crates/candor-case-db/src/repo/audit.rs

## 0. Scope and state
Hash-chained, signed audit streams that must not identify sources. Built: typed
event library with chains, checkpoints, slot-shuffled date-only streams,
dual-approved disposal and scrubbed export; a separate audit table in the case
database. No audit service process.

- Library: `crates/candor-log/src/chain.rs#shuffle`, `crates/candor-log/src/verify.rs`, `crates/candor-log/src/disposal.rs`, `crates/candor-log/src/export.rs`, `crates/candor-log/src/metrics.rs`
- Table: `crates/candor-case-db/migrations/0001_case_schema.sql#audit.audit_event`, `crates/candor-case-db/src/repo/audit.rs#pending`

## 1. Data flow
```mermaid
flowchart LR
  subgraph Z-CORE
    svc[services] --> log[candor-log writer]
    log --> sink[primary sink]
    svc --> table[(audit_event)]
  end
  subgraph Z-SOC
    wit[witness sink]
    siem[C-26 export, EE]
  end
  log -->|signed checkpoints| wit
  log -.->|allow-listed events| siem
```

## 2. STRIDE per element
| Element | S | T | R | I | D | E |
|---|---|---|---|---|---|---|
| Writer | holds checkpoint key | chain and signatures | checkpoints give evidence | typed fields only | sink failure blocks the action | n/a |
| Primary sink | n/a | truncation detected from a witnessed checkpoint | records are append-only | pseudonymous ids | disk full | file permissions |
| Database table | role grants | triggers refuse edits and gaps | pending-first insert | staff events carry exact time | large backlog of pending rows | recompute of hashes not done in the database |
| Witness | separate party assumed | cannot rewrite history unnoticed | stores heads | heads only | unavailable witness delays detection | n/a |

## 3. LINDDUN per data flow
| Flow | Linkability | Identifiability | Non-repudiation | Detectability | Disclosure | Unawareness | Non-compliance |
|---|---|---|---|---|---|---|---|
| service to writer | object pseudonyms link events of a case | staff pseudonyms resolve with keys | wanted for staff, never for sources | event presence shows activity | field types block free text | staff are told they are audited (not built) | retention by class |
| writer to witness | none | none | proves ordering | checkpoint cadence fixed | heads only | none | n/a |
| export to SIEM | staff activity linkable | staff accounts | n/a | export volume | allow-list only | none | EE only |

## 4. Threat mapping
| Threat | Control in code | Gap |
|---|---|---|
| THR-016 | typed logging API; lint against free-text logging | dependencies can still print on stderr; units discard it |
| THR-038 | date-only slot streams, shuffled at slot close | database table accepts an exact time for any event; no constraint for source-caused events |
| THR-037 | hash chain over records | evidence files are outside this feature |
| THR-018 | dual approval for disposal; append-only triggers | the database owner can disable triggers and rewrite `audit_event` and `audit_checkpoint`. Witnessed checkpoints exist only for the `candor-log` chain; no service signs, witnesses or verifies the database table, so nothing here would reveal it |
| THR-039 | k threshold and differencing checks in metrics | needs AT-065 and AT-085 end to end |
| THR-043 | writer uses the system clock | no independent time source |
| THR-118 | witness sink interface | no witness deployment or monitoring |
| THR-117 | approver keys pinned | key loss handling not built |

Two chain formats exist: `candor-log` and the `audit_event` table. Which one is
authoritative, and how they are bound, is undecided.

## 5. Compromise-drill increment
| Drill | What an adversary newly learns from this feature |
|---|---|
| AT-020 | Nothing, because intake events are not stored in the intake database. |
| AT-021 | Audit rows with staff pseudonyms and exact staff-action times. |
| AT-022 | SECURITY, SYSTEM and CASE records; source-caused events only by date or slot. |
| AT-023 | Allow-listed security and system events. |
| AT-024 | The ability to suppress or forge later intake records. |
| AT-025 | The checkpoint signing key and the ability to write false records going forward. |
| AT-026 | Audit archives at backup time. |
| AT-027 | Audit read access for the granted role. |
| AT-028 | Nothing, because devices do not hold server audit logs. |
| AT-029 | A malicious build can omit events or add identifying fields. |
| AT-030 | Audit health status only. |
| AT-031 | Unflushed records in RAM, including slot batches before shuffle. |
| AT-032 | Nothing, because no vendor channel exists. |

## 5a. Inferential analysis
| Value (time, count or membership) | (i) timing correlation | (ii) intersection over visits | (iii) differencing | (iv) COI exclusion inference | Test |
|---|---|---|---|---|---|
| exact staff-action times | yes: first staff action after an import is a reaction proxy | yes | no | yes: who never acts on a case | AT-080 |
| event counts per stream and day | yes at day grain | no | yes across checkpoints | no | AT-085 |
| sequence numbers | yes: order between streams | no | yes: gaps between checkpoints count events | no | AT-041 |
| COI-related admin events | no | no | yes across roster changes | yes if an event names an excluded user | AT-084 |
| export volume to SIEM | yes | no | yes | no | AT-080 |

## 6. Canary markers and sinks
Markers: passphrase, filename, excluded user id, exact submission time. Sinks:
S01, S11, S16.

## 7. Abuse cases
- Malicious insider (THR-018): edits or truncates logs to hide access.
- Accused investigator (THR-019, THR-020): requests audit access to see who is working on a case about them.
- Malicious server (ADR-027): keeps a second unlogged path; audit cannot prove absence.

## 8. Tests
Existing: `crates/candor-log/tests/chain.rs`, `crates/candor-log/tests/lint_logging.rs`,
`crates/candor-log/tests/suppression.rs`, `crates/candor-log/tests/export.rs`,
`crates/candor-case-db/tests/pg.rs#append_only_and_guard_triggers` (needs a database).

Missing: AT-067, AT-080, a test that binds the two chain formats, witness failure drills.

## 9. Residual risks
- The open findings on candor-log recorded in the repository status still apply.
- A root attacker can stop or forge records from the moment of compromise.
- Staff reaction times remain a channel that code cannot close.
