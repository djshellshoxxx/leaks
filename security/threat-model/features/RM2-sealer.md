<!-- SPDX-License-Identifier: CC-BY-SA-4.0 -->
# Threat model: RM2-sealer (DRAFT, NOT APPROVED)

Status: DRAFT - NOT APPROVED
Feature-Id: RM2-sealer
Approvals: none (Security Lead: pending; Anonymity Reviewer: pending)
Scope-Paths: crates/candor-sealer/

## 0. Scope and state
The only process that turns source plaintext into envelopes on Tier W. Holds
drafts in RAM, derives source keys (private keys included) from the passphrase,
opens stored replies with them while a session is live
(`crates/candor-sealer/src/server/seal.rs#pub(crate) fn open_reply`), verifies key directory
snapshots, selects recipients (including COI exclusion), writes chaff. Library
with tests; no daemon binary and no production clock implementation.

- IPC: `crates/candor-sealer/src/proto/mod.rs`, `crates/candor-sealer/src/proto/cbor.rs`
- Server: `crates/candor-sealer/src/server/mod.rs#seal_finish`, `crates/candor-sealer/src/server/mod.rs#chaff_event`
- Directory checks: `crates/candor-sealer/src/server/directory.rs#is_fresh`, `crates/candor-sealer/src/server/kd.rs`, `crates/candor-sealer/src/server/merkle.rs`
- Recipient selection: `crates/candor-sealer/src/server/select.rs`
- Hand-over to store: `crates/candor-sealer/src/server/handover.rs`, `crates/candor-sealer/src/server/istore.rs`
- Hardening: `crates/candor-sealer/src/server/hardening.rs#harden_process`, `deploy/intake/systemd/candor-sealer.service`

## 1. Data flow
```mermaid
flowchart LR
  subgraph Z-INTAKE
    web[C-06 web] -->|plaintext over Unix socket| sealer[C-07 sealer]
    sealer -->|sealed envelope in memfd| store[C-08 store]
    kd[directory snapshot] --> sealer
    sealer --> tmpfs[encrypted staging tmpfs]
  end
  subgraph Z-CORE
    dir[C-14 key directory]
  end
  dir -.->|transport not built| kd
```

## 2. STRIDE per element
| Element | S | T | R | I | D | E |
|---|---|---|---|---|---|---|
| IPC peer | `SO_PEERCRED` allow-listed uid; refuses uid 0 and itself | deterministic CBOR, frame cap | not wanted | plaintext on a local socket | connection caps and timeouts | the handle is a 128-bit bearer value from C-06 |
| Snapshot input | forged directory: log signature, witness policy, high-water mark | rollback or fork refused | log is the record | snapshot is public data | stale snapshot stops sealing (fail closed) | roster rules decide who can decrypt |
| Session memory | handle theft needs the socket | staged chunks are encrypted | none | live root can read | session cap, idle reaper, Argon2id semaphore | Landlock must be fully enforced |
| Staged files | n/a | authenticated chunks | none | sizes visible in tmpfs as buckets | tmpfs exhaustion | own uid only |

## 3. LINDDUN per data flow
| Flow | Linkability | Identifiability | Non-repudiation | Detectability | Disclosure | Unawareness | Non-compliance |
|---|---|---|---|---|---|---|---|
| web to sealer | session links messages of one visit | content may identify the source | sources are not signing for proof of authorship to others | activity visible on host | plaintext in RAM | source told about Tier W trust | retention of drafts is RAM only |
| sealer to store | account tag links messages of one mailbox | none in clear | none | chaff hides whether an envelope is real | ciphertext only; no recipient ids | none | covered by shape tests |
| directory to sealer | none | staff keys are public data | log entries attribute staff actions | none | roster and COI policy visible | staff are listed by design | time locks enforced on verify |

## 4. Threat mapping
| Threat | Control in code | Gap |
|---|---|---|
| THR-012 | crypto through candor-core; snapshot verification | no external crypto review |
| THR-014 | no core dumps, mlockall, Landlock, bounded sessions | live root reads plaintext; MADV_DONTDUMP not applied; seccomp comes only from the unit file |
| THR-046 | recipient set only from a verified snapshot | time lock uses not-before day and high-water day, not true inclusion day |
| THR-047 | chunked staging under one-time keys | tmpfs file count and bucket sizes visible per day |
| THR-101 | fixed envelope format, random ids | replay of a whole envelope is deduplicated only at the store |
| THR-102 | consistency proof from persisted mark, witness cosignatures, max age 7 days | freeze within the age limit; persistence hook is the daemon's duty |
| THR-110 | exclusion applied inside sealing; 16 header slots; no recipient ids | see section 5a |
| THR-131 | roster changes need independent approval and time lock, checked on verify | no directory server exists to produce them |
| THR-011 | release delay option, chaff at a constant rate | account write batching can lose writes on crash |

## 5. Compromise-drill increment
| Drill | What an adversary newly learns from this feature |
|---|---|
| AT-020 | Sealed envelopes in bucket sizes, chaff included; delayed-release day. |
| AT-021 | Nothing, because sealer output is only ciphertext until import. |
| AT-022 | Nothing, because the sealer emits no per-submission log line. |
| AT-023 | Nothing, because nothing is exported. |
| AT-024 | Plaintext, passphrases, COI ticks and derived private keys of sources active in the window, which open those sources' stored replies; K13 lets chaff be told apart. |
| AT-025 | Nothing, because a core compromise does not reach sealer memory and recipient epoch private keys are not on the intake. Source private keys exist only in sealer RAM during a session (AT-024, AT-031). |
| AT-026 | Nothing, because sessions and staging are never backed up. |
| AT-027 | Nothing, because no admin operation exposes sealer state. |
| AT-028 | Nothing, because recipient keys are not handled here. |
| AT-029 | A malicious sealer can add a recipient, keep plaintext or weaken randomness. |
| AT-030 | Coarse status bands, once a monitor exists. |
| AT-031 | RAM snapshot gives live plaintext and source private keys, which open those sources' stored replies. |
| AT-032 | Nothing, because no vendor channel exists. |

## 5a. Inferential analysis
| Value (time, count or membership) | (i) timing correlation | (ii) intersection over visits | (iii) differencing | (iv) COI exclusion inference | Test |
|---|---|---|---|---|---|
| chaff event times (Poisson) | yes if chaff is distinguishable or its rate changes with real load; a real seal cancels the next chaff | no | yes if the rate differs between windows | no | AT-087 |
| release day of delayed envelopes | yes, reveals that delay was chosen, at day grain | no | no | no | AT-080 |
| staged file count and bucket size per day | yes for a live host observer | no | yes across days | no | AT-087 |
| account write batch time (up to 15 minutes) | yes for a host observer at batch grain | yes for repeated visits | no | no | AT-081 |
| number of real header slots | no, always 16 | no | no | no if dummies are indistinguishable | AT-082 |
| Argon2id queue delay at login | yes, a busy host answers slower | no | no | no | AT-042 |

## 6. Canary markers and sinks
Markers: passphrase, message text, filename, excluded role label, account tag,
derived public key. Sinks: S01, S04, S06, S12, S17, S18, S23.

## 7. Abuse cases
- Malicious insider on the intake host (THR-018): attaches a debugger or swaps the binary. Reads live plaintext.
- Accused insider (THR-019, THR-020): edits roster or COI policy to receive or block reports. Sealer checks signatures, approvals and time locks in the snapshot; it cannot judge whether approvers colluded.
- Malicious server against clients (ADR-027): a Tier W source cannot verify which keys were used.
- Compromised web process: may drive any session it holds and read drafts back.

## 8. Tests
Existing: `crates/candor-sealer/tests/fail_closed.rs#no_valid_member_epoch_key_fails_closed`,
`crates/candor-sealer/tests/fail_closed.rs#coi_excluding_every_triage_member_redirects_to_alternative`,
`crates/candor-sealer/tests/directory.rs`, `crates/candor-sealer/tests/chaff.rs`,
`crates/candor-sealer/tests/shape.rs`, `crates/candor-sealer/tests/handover.rs`,
`crates/candor-sealer/tests/hardening.rs`, fuzz under `crates/candor-sealer/fuzz`.

Missing: AT-087 statistical run on a composed stack, AT-001, ST-027 memory scan.

## 9. Residual risks
- A live root on the intake reads everything sources type while it lasts, and can open the stored replies of sources who log in.
- The sealer links BLAKE3 C and assembly and runs it over source bytes (`security/rule-of-2.toml`, open issue).
- Holding K13 allows telling real envelopes from chaff.
- Queued account writes are lost on crash.
- Chaff bundles above 8 MiB may be distinguishable (bundle policy provisional).
- Internal self-review only (`crates/candor-sealer/SPEC-NOTES.md`). No independent audit.
