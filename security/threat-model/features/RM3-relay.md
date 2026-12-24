<!-- SPDX-License-Identifier: CC-BY-SA-4.0 -->
# Threat model: RM3-relay (DRAFT, NOT APPROVED)

Status: DRAFT - NOT APPROVED
Feature-Id: RM3-relay
Approvals: none (Security Lead: pending; Anonymity Reviewer: pending)
Scope-Paths: crates/candor-relay/

## 0. Scope and state
The core side pulls sealed batches from the intake and pushes sealed replies.
Built: validation of hostile import metadata, backpressure thresholds, schedule
predicates, request signature verification, a reference firewall policy, the
intake side of the request counter (stored, and a trigger forbids a decrease)
and case-database import staging. Not built: TLS, transport, the intake export
endpoint, the import engine, core-side counter persistence. Nothing calls the
intake counter or the staging function over a network yet.

- Rules: `crates/candor-relay/src/lib.rs#ImportValidator`, `crates/candor-relay/src/lib.rs#RelayGuard`
- Request auth: `crates/candor-relay/src/auth.rs#request_signing_message`
- Firewall: `crates/candor-relay/policy/core-relay.nft`, `deploy/intake/nftables.conf`
- Intake side refusal: `crates/candor-intake-store/src/proto/mod.rs`
- Intake counter: `crates/candor-intake-store/src/pg.rs#accept_relay_counter`, `crates/candor-intake-store/migrations/0001_intake_schema.sql#relay_req_counter`
- Import staging and dedupe: `crates/candor-case-db/src/repo/import.rs#pub async fn stage`, `crates/candor-case-db/migrations/0001_case_schema.sql#UNIQUE (tenant_id, header_digest)`

## 1. Data flow
```mermaid
flowchart LR
  subgraph Z-CORE
    relay[C-09 relay] --> case[C-10 import]
  end
  subgraph Z-INTAKE
    store[C-08 store]
  end
  relay -->|new TCP to 7443 only, signed requests| store
  store -->|sealed batch| relay
  relay -->|sealed replies, snapshots, deletion list| store
```

## 2. STRIDE per element
| Element | S | T | R | I | D | E |
|---|---|---|---|---|---|---|
| Relay client | Ed25519 request signature | signature covers method, path, body hash, counter | strictly increasing counter | holds relay key | intake outage stops imports | no inbound connections accepted |
| Intake responses | TLS pinning not built | every length and count bounded before import | none | ciphertext only | backpressure on pending count and disk | hostile intake must not gain core access |
| Counter store | n/a | rollback allows replay; the intake database refuses a decrease, the core side is adapter duty | n/a | n/a | exhausted counter fails closed | n/a |

## 3. LINDDUN per data flow
| Flow | Linkability | Identifiability | Non-repudiation | Detectability | Disclosure | Unawareness | Non-compliance |
|---|---|---|---|---|---|---|---|
| pull batch | batch groups envelopes of one window | none in clear | none for sources | transfer size on the site network grows with volume | ciphertext in buckets | none | fixed slots are a spec rule, not yet enforced by a scheduler |
| push replies | reply set links to no account in clear | none | staff send replies inside ciphertext | size of push | ciphertext | none | n/a |

## 4. Threat mapping
| Threat | Control in code | Gap |
|---|---|---|
| THR-101 | counter and signature; channel and epoch checks; case database unique `header_digest`, staging skips a known digest; the in-memory case service dedupes too | no import engine calls staging; digests are nulled after a later slot (`crates/candor-case-db/src/repo/import.rs#null_old_digests`), so this check does not catch a later replay |
| THR-011 | `RelaySchedule` slot predicates | nothing calls them; no lower bound on configured slot interval |
| THR-014 | hostile metadata validated before use | parsers for headers are in candor-core, transport parsing absent |
| THR-032 | backpressure above 50,000 pending or under 10 percent free | a compromised intake can fill its allowed quota |
| THR-012 | `verify_strict` through candor-core | no channel confidentiality without TLS |
| THR-013 | relay key is a single secret | storage and rotation not built |

## 5. Compromise-drill increment
| Drill | What an adversary newly learns from this feature |
|---|---|
| AT-020 | Nothing, because the relay adds no intake state today. |
| AT-021 | Import slot of each envelope, once the engine exists. |
| AT-022 | Relay events per slot; per-transfer arrival counts must not be logged. |
| AT-023 | Nothing, because relay events are not exported. |
| AT-024 | Core relay address and request signatures; the attacker can serve hostile batches. |
| AT-025 | The relay key, which lets the attacker drain and push to the intake. |
| AT-026 | The relay counter and key if backed up. |
| AT-027 | Relay configuration, including the intake address. |
| AT-028 | Nothing, because recipient devices are not involved. |
| AT-029 | A malicious relay can drop, delay or reorder imports. |
| AT-030 | Relay health bands. |
| AT-031 | Network captures show transfer sizes per slot. |
| AT-032 | Nothing, because no vendor channel exists. |

## 5a. Inferential analysis
| Value (time, count or membership) | (i) timing correlation | (ii) intersection over visits | (iii) differencing | (iv) COI exclusion inference | Test |
|---|---|---|---|---|---|
| import slot time of a case | yes, bounds submission to the previous slot window | yes across several follow-ups | yes across a schedule change | no | AT-077 |
| transfer byte size per slot | yes for a network observer | no | yes | no | AT-080 |
| staff reaction after a slot | yes: logins that follow an import hint at a new report | yes | no | yes if an excluded member notices others reacting | AT-080 |
| control cycle time | no, on its own schedule | no | yes if control cycles carry data-dependent size | no | AT-048 |

## 6. Canary markers and sinks
Markers: relay signature, envelope digest, intake address. Sinks: S01, S04,
S09, S16.

## 7. Abuse cases
- Malicious insider with the relay key (THR-018): pulls envelopes and discards them, suppressing reports. Ciphertext stays unreadable.
- Malicious investigator or accused (THR-019, THR-020): delays imports by filling disk to trigger backpressure.
- Malicious server, here a compromised intake: sends oversized or malformed batches. Bounds reject them.
- Malicious core towards sources (ADR-027): pushes forged replies; reply authenticity is verified by the source-side code in candor-core formats.

## 8. Tests
Existing: `crates/candor-relay/tests/relay_invariants.rs#st_rm3_relay_rejects_replayed_or_non_increasing_counters`,
`crates/candor-relay/tests/relay_invariants.rs#st_rm3_relay_validator_accepts_only_tenant_channels_current_epochs_and_bounded_parts`,
`crates/candor-relay/tests/firewall_policy.rs#relay_link_is_default_deny_both_directions`,
`crates/candor-relay/tests/auth_contract.rs`.

Missing: AT-048, AT-077, hostile-intake transport fuzz, replay across restart with a real store.

## 9. Residual risks
- Slot-grain timing of imports is visible to anyone who sees the case zone.
- A compromised intake can withhold or delete envelopes before import.
- No transport exists yet, so network behaviour is untested.
