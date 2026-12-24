<!-- SPDX-License-Identifier: CC-BY-SA-4.0 -->
# Threat model: RM3-authz-coi (DRAFT, NOT APPROVED)

Status: DRAFT - NOT APPROVED
Feature-Id: RM3-authz-coi
Approvals: none (Security Lead: pending; Anonymity Reviewer: pending)
Scope-Paths: crates/candor-authz/ crates/candor-case/ crates/candor-auth/ crates/candor-case-db/

## 0. Scope and state
Who may act on a case, with conflict-of-interest (COI) exclusion winning over
every grant. State in code is uneven:

- Policy decision point: `crates/candor-authz/src/pdp.rs#pub fn authorize(`, with wrap validation in `crates/candor-authz/src/pdp.rs#validate_key_wraps`
- Legacy engine still exported: `crates/candor-authz/src/lib.rs#pub const fn authorize(` (optional break-glass grant, a single `coi_user`). The case service core imports it and calls it in `assign_investigator` and `open_case` (`crates/candor-case/src/service.rs#use candor_authz::{`), not the PDP.
- `crates/candor-authz/src/lib.rs#pub fn authorize_case(` is a thin adapter onto the PDP, not the legacy engine. `crates/candor-case/src/lib.rs` re-exports the PDP for route handlers that do not exist yet.
- `crates/candor-authz/src/coi.rs`, `crates/candor-authz/src/model.rs`, `crates/candor-authz/src/policy.rs` and `crates/candor-authz/src/ids.rs` are not declared as modules, so they are not compiled or tested.
- Sessions: `crates/candor-authz/src/session.rs`, `crates/candor-auth/src/lib.rs`. No login, WebAuthn or route layer exists.
- Database enforcement: `crates/candor-case-db/migrations/0001_case_schema.sql#coi_tag_present`, `crates/candor-case-db/src/repo/case.rs#check_tags`

## 1. Data flow
```mermaid
flowchart LR
  subgraph Z-RCP
    desk[C-15 Desk]
  end
  subgraph Z-CORE
    api[desk API, not built] --> pdp[C-22 PDP]
    pdp --> db[(C-12 RLS)]
  end
  desk -.-> api
```

## 2. STRIDE per element
| Element | S | T | R | I | D | E |
|---|---|---|---|---|---|---|
| Session | opaque 256-bit staff tokens, audience bound | n/a | staff actions attributable | token in memory | n/a | cross-audience replay rejected |
| PDP | caller supplies principal and relations | context is trusted input from the caller | decisions not audited here | uniform deny | bounded inputs | admin role poisons content grants |
| COI tags | n/a | candor_case role can insert tags | none | blinded under a per-case key | tag count bounded | exclusion checked before role grant |
| RLS | role per service | policies forced on tenant tables | n/a | non-members see nothing | n/a | no BYPASSRLS roles |

## 3. LINDDUN per data flow
| Flow | Linkability | Identifiability | Non-repudiation | Detectability | Disclosure | Unawareness | Non-compliance |
|---|---|---|---|---|---|---|---|
| desk to API | staff sessions link actions | staff identified | intended for staff | denial patterns | same answer for missing and forbidden in candor-case | excluded users are not told | exclusion reasons must not be logged |
| PDP to database | case membership rows link staff to cases | staff only | membership changes recorded | row counts visible to database admins | COI identities not stored in clear | none | retention of membership follows case |

## 4. Threat mapping
| Threat | Control in code | Gap |
|---|---|---|
| THR-021 | deny by default, tenant check before role, RLS | no `Authorized` type forces a decision before data access; obligations returned but enforced nowhere |
| THR-019 | COI deny wins over lead and every role | the legacy `authorize` lets an approved, unexpired break-glass grant open any same-tenant case for an investigator unless `coi_user` matches; `candor-case` passes no grant |
| THR-020 | wrap validation rejects excluded users | applies only when a service calls it |
| THR-018 | admin audience never reaches case actions | database maintenance role can bypass application checks |
| THR-110 | blinded tags, padded to groups of 8 | error or timing differences in a future API could reveal exclusion |
| THR-139 | second-approver obligation for original export | no enforcement point |
| THR-022 | idle and absolute session limits | no authentication service |
| THR-133 | no user id stored with an exclusion | verify in AT-084 |

## 5. Compromise-drill increment
| Drill | What an adversary newly learns from this feature |
|---|---|
| AT-020 | Nothing, because authorization lives in the core zone. |
| AT-021 | Case membership, roles and blinded COI tags; no excluded identities. |
| AT-022 | Staff authorization events, once audited; COI-specific reason codes are forbidden. |
| AT-023 | Staff access patterns at allowed precision. |
| AT-024 | Nothing, because intake holds no authorization state. |
| AT-025 | All relations and the ability to skip the PDP for metadata; content still needs member keys. |
| AT-026 | The AT-021 data at backup time. |
| AT-027 | Staff directory and role assignments; no case content. |
| AT-028 | Cases the device owner may access. |
| AT-029 | A malicious policy build can widen access to metadata. |
| AT-030 | Nothing, because authorization data is not monitored. |
| AT-031 | Nothing beyond AT-025 for this feature, because it adds no other secrets. |
| AT-032 | Nothing, because no vendor channel exists. |

## 5a. Inferential analysis
| Value (time, count or membership) | (i) timing correlation | (ii) intersection over visits | (iii) differencing | (iv) COI exclusion inference | Test |
|---|---|---|---|---|---|
| case membership set | no | no | yes: comparing members of cases in a channel | yes: a missing usual member suggests exclusion | AT-084 |
| number of COI tags | no, padded to groups of 8 | no | yes across groups | yes only if more than one group is used | AT-082 |
| visible case list and counts per user | yes if counts include hidden cases | no | yes | yes: gaps in display references or totals | AT-082 |
| case id sequence in `candor-case` | yes: sequential ids reveal order and volume | no | yes | yes: a gap reveals a hidden case | AT-041 |
| key wrap count | no | no | yes | yes: fewer recipients than usual | AT-084 |

## 6. Canary markers and sinks
Markers: excluded user id, COI tag, staff token. Sinks: S01, S07, S16.

## 7. Abuse cases
- Accused investigator (THR-019, THR-020): tries to open, assign or count a case they are excluded from. Denied in code paths that exist.
- Malicious admin (THR-018): grants themselves a content role. The PDP denies content to any principal holding an admin role.
- Lead removes independent members: needs approval and time lock in the directory rules, not built in core.
- Malicious server (ADR-027): offers Desk an extra recipient; Desk must check wraps against the signed directory, which does not exist yet.

## 8. Tests
Existing: `crates/candor-authz/tests/pdp_contract.rs#st_069_coi_denies_even_the_lead_and_every_role_combination`,
`crates/candor-authz/tests/pdp_contract.rs#st_060_matrix_matches_spec_15_5_2_for_every_role_and_action`,
`crates/candor-case/tests/authz_invariants.rs`,
`crates/candor-case/tests/case_service.rs#unauthorized_and_missing_case_probes_are_indistinguishable`,
`crates/candor-case-db/tests/pg.rs#rls_case_acl_hides_non_member` (needs a database).

Missing: AT-082, AT-084, ST-060 over a route registry, ST-068 against a running API.

## 9. Residual risks
- Until one engine remains, a fix in the PDP does not protect callers of the legacy `authorize`, including the case service core.
- A member can infer exclusion from who does not respond; no software control removes this.
- A database administrator can read and change membership rows.
