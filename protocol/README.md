<!-- SPDX-License-Identifier: CC-BY-SA-4.0 -->
# Formal protocol models (ST-030, SECT-008)

Symbolic ProVerif models of the Candor protocol as `specs/04-CRYPTOGRAPHY.md` specifies it,
for roadmap item R02 (IMPL-RM1 step 1.5, ADR-006, REQ-H-63, SAP-006, CRYPTO-040/041).
This is model v1. It is an internal, AI-assisted piece of work: it has not had an external
cryptographic review, and a passing run is not one. A proof here covers the model only, under
the abstractions listed below, against a symbolic (Dolev-Yao) attacker.

## Status against the specs: partial

**Tool.** 04 §22.1 and CRYPTO-040 name Tamarin for FM-1 to FM-4 and ProVerif only for FM-5.
These models use ProVerif for all of them. ADR-006, ST-030, SAP-006 and IMPL-RM1 §1.5 allow
either tool. The deviation from §22.1 and CRYPTO-040 is open: the spec owner has to accept it
(and change §22.1 and CRYPTO-040) or ask for Tamarin models. It has a cost: ProVerif does not
track mutable state well, which is why sequence numbers, high-water marks and time-locks are missing.

**Coverage.** The lemma list of 04 §22.1 is not fully proved, so the IMPL-RM1 §1.5 exit criterion
is not met and roadmap item R02 is not complete:

| 04 §22.1 | Covered here | Missing |
|---|---|---|
| FM-1 | secrecy against server, network and COI-excluded members (S1, S2); secrecy after MEK retirement (F1); Recipient List binding, VR-9(a), (b), (d) (S3, S4) | the follow-up sealing rule (KEY-054); VR-9(c) recomputation of the recipient set; VR-9(e), (f); the VR-8 roster hash |
| FM-2 | confidentiality to the source (R1); authenticity including KCI: only the signed fields hold (R2a), **the channel does not (finding R2)** | replay and reorder rejection by `reply_seq` (only the limit R4) |
| FM-3 | nothing | all of it |
| FM-4 | governance and dual control (D1), agreement on the directory (T1, T2) | time-locks and objections; the high-water mark and rollback; "active" as opposed to included |
| FM-5, FM-6 | nothing | all of it |

## Running

```
PROVERIF=/path/to/proverif protocol/run.sh            # all models, compare with expected/
protocol/run.sh --model m2-reply                       # one model
protocol/run.sh --self-test                            # runner self-test, no prover
protocol/run.sh --update                               # rewrite expected/results.txt (review the diff)
```

`run.sh` needs ProVerif 2.05 (it refuses any other version). The committed results were produced
with the 2.05 source archive of SHA-256
`4871f53c32ab4a04669a060c4886ba5d9080496963fb980a9a62d2c429ceabc4`, built with OCaml 4.14.1
(Ubuntu packages). Every model and every seeded variant runs with a timeout (`PV_TIMEOUT`,
default 1800 s). A full run takes about 5 minutes on one core, nearly all of it M1.

The runner exits non-zero when any result differs from `expected/results.txt` (a lemma changed
status, a query was added or removed without updating the list), a `--model` name matches no
model, no result was produced, or a structural check fails:

* in the base model every `lemma` is true, every `reach` query is reachable, every `limit` and
  `finding` is false;
* every lemma names its sanity (reachability) queries, and they are reachable, so no lemma is
  vacuously true;
* every model has at least one `broken` variant, and each broken variant makes at least one
  lemma false (the prover must find the seeded attack); each `fix` variant makes a finding true;
* every variant marker in a model belongs to a declared variant.

ST-030 says "lemma list unchanged or extended". The exact comparison is stricter: extending the
list also needs `--update` and a reviewed diff of `expected/results.txt`.

Not done here (outside this directory): the CI job `formal-models` (`.github/`), and the
`security/proof-tcb.toml` entry (SL-R-004). 04 §22.1 names `formal/` as the directory; IMPL-RM1
§1.5, IMPL-00 and the gap map name `protocol/`, which is used.

## Primitive abstractions (`models/candor.pvl`)

| Primitive (04 §4.1) | Symbolic abstraction | What the abstraction assumes |
|---|---|---|
| HPKE base mode, X-Wing / MLKEM1024-P384 KEM, HKDF, ChaCha20-Poly1305 / AES-256-GCM (one box) | `hpke(pk, info, aad, pt, r)`; opens with the private key, or with the encapsulation randomness `r` and the public key | IND-CCA of the hybrid KEM and the AEAD (CA-1, CA-2); `info` and `aad` are bound; no sender authentication; key privacy (CA-9) is implicit, a box shows neither plaintext nor key; the `r` rule models ADR-050(3): `enc_rand` plus the public key recomputes the slot |
| Ed25519 (strict) | `sign(k, m)`, `verify(vk, m, s)`, `signed_msg` exposes the message | EUF-CMA; no message hiding |
| STREAM payload, CASE_AEAD, record AEAD | one `aead(k, nonce, aad, m)` per object | INT-CTXT and IND-CPA; chunking, truncation and reordering are not modelled (tested by ST-024) |
| HMAC header MAC, HKDF | `hmac`, `kdf(ikm, salt, info)` free constructors | PRF, collision resistance, key commitment (04 §8, FM-6 is a separate pen-and-paper item) |
| SHA-256, key_id, object_hash, Merkle root | `hash` free constructor | collision resistance; a tree root is `hash((size, entries))`, so inclusion and consistency proofs are assumed sound |
| Argon2id / PBKDF2 passphrase stretching | the passphrase seed is a fresh name | about 129 bits of entropy; no guessing (weak secrets are not modelled) |
| Concatenation `‖` with fixed-width fields and labels | tuples | the encoding is injective (04 §9.9) |

Labels are the registered strings of `crates/candor-core/src/labels.rs`, one constant each.

## Models and lemmas

Status is ProVerif's result in the base model. "Sanity" are the reachability queries that show
the lemma is not vacuous.

| Model | Query | Kind | Status | Meaning | Sanity |
|---|---|---|---|---|---|
| m1-submission | S1-secrecy-tier-v | lemma | true | A Tier V message leaks only if the MEK of a recipient chosen for it leaks; members filtered out by COI never read it, even if compromised | V-tier-v-import, V-compromised-recipient-reads |
| m1-submission | S2-secrecy-tier-w | lemma | true | Same for Tier W, unless the sealer is compromised (plaintext is in C-07 RAM by design, ADR-004) | V-tier-w-import, V-compromised-sealer-reads, V-tier-w-recipient-reads |
| m1-submission | S3-agreement | lemma | true | What a Desk imports from an honest source is what the source sealed (tier, channel, epoch, object, Recipient List, message), unless that source's passphrase leaked or it used Tier W and the sealer is compromised | V-tier-v-import, V-tier-w-import |
| m1-submission | S4-no-hidden-recipient | lemma | true | In an accepted envelope every slot, even one built by a malicious sealer or client, is sealed to the directory key its signed Recipient List entry names, or is the dummy derived from CK (ADR-050(3), THR-046) | V-real-slot, V-dummy-slot |
| m1-submission | S5-import-once | limit | false | The envelope does not stop a second import of itself | |
| m2-reply | R1-reply-secrecy | lemma | true | A reply body is secret unless the source's passphrase leaks | V-honest-reply-accepted, V-compromised-source-reads |
| m2-reply | R2-reply-authenticity-kci | finding | false | A source accepts a reply only as a rostered member signed it, **channel included**, even when the source's own passphrase is known to the attacker (no KCI) | |
| m2-reply | R2a-signed-fields-kci | lemma | true | An accepted reply was signed by that member with this mailbox, reply_seq, day, body and role label, in *some* channel and for *some* source key; holds with the source's own passphrase known to the attacker and with K08 also signing directory entries (INC-63) | V-honest-reply-accepted, V-forged-with-stolen-k08, V-accepts-after-passphrase-leak |
| m2-reply | R2b-context-binding-honest-source | lemma | true | Channel and source key are also as the member meant them, unless K08 leaks, this source's passphrase leaks, or the member sent the same reply to another source key under this mailbox_id | V-honest-reply-accepted, V-two-channels |
| m2-reply | R5-recipient-bound | finding | false | A source accepts only replies that a member sealed to that source's key | |
| m2-reply | R3-role-label-bound | finding | false | The role label a source sees is not bound to the signer's roster label | |
| m2-reply | R4-replay | limit | false | A stateless source accepts an old reply again | |
| m3a-directory | D1-no-seal-outside-governance | lemma | true | For an honest channel a verifier seals only to an MEK of an honest member added by honest governance, or of a compromised roster member, unless CIK + independent role + one key admin collude to add an existing compromised user, or CIK + both key admins + independent role collude, or K01 is compromised | V-honest-mek-sealed, V-collusion-adds-recipient, V-orphan-rekey |
| m3a-directory | D2-k01-alone | finding | false | Reading of 04 §14.4 rule 2 and §20 that an orphan re-key also needs 2 K15 and OVERSIGHT | |
| m3b-transparency | T1-same-size-agreement | lemma | true | Two verifiers that accept a checkpoint of the **same** tree size see the same entries, unless the external witness is compromised (EE/GOV/MANAGED policy, VR-2). Assumes an honest witness cosigns one root per size | V-checkpoint-accepted, V-fork-with-both-witnesses |
| m3b-transparency | T2-extension-agreement | lemma | true | For two example sizes N1 and N2, a verifier's larger tree extends another verifier's smaller one, unless the external witness is compromised. Assumes an honest witness cosigns only consistent checkpoints | V-both-sizes-accepted, V-fork-across-sizes |
| m4-epoch | F1-forward-secrecy | lemma | true | A message of a retired epoch stays secret when the whole Desk keystore except the case-key path (K09) leaks after retirement. If the keystore leaks before the Desk retired the key, the message is readable, and the lemma says so (LeakedUnretired) | V-imported, V-current-epoch-exposed, V-unretired-key-reads, V-retired-keystore-leaks |
| m4-epoch | F2-current-epoch-before-leak | lemma | true | Before the keystore leaks, the current-epoch message is secret although every ciphertext and wrap is public | V-current-epoch-exposed |
| m4-epoch | F3-no-fs-for-cases | limit | false | Imported content has no forward secrecy: K09 opens it, also after the epoch key was destroyed (04 §15.3) | |
| m4-epoch | F4-retirement-gate | limit | false | A lying core can make a Desk destroy an epoch key an unimported envelope still needs | |

### Seeded variants (each broken one must FAIL)

| Model | Variant | Breaks |
|---|---|---|
| m1-submission | count-only-check: Desk counts listed slots without re-deriving them (the pre-ADR-050(3) rule) | S4 |
| m1-submission | no-source-sig: Desk skips `source_sig` | S3 |
| m1-submission | list-in-clear: the Recipient List (with `enc_rand`) leaves the AEAD payload | S1, S2 |
| m2-reply | no-sig-labels: K08 signs replies and directory entries without labels | R2a, R2b (cross-protocol forgery) |
| m2-reply | no-roster-check: signer key taken from the reply, not the roster | R2a, R2b |
| m2-reply | fix-channel (a fix): the channel is in the signed inner map and the source checks it | makes R2 true (R5 stays false) |
| m2-reply | fix-channel-recipient (a fix): the channel and `src_pk` are in the signed inner map and the source checks both | makes R2 and R5 true |
| m2-reply | fix-label (a fix, not a break): source requires the signed label to equal the roster label | makes R3 true |
| m3a-directory | same-admin-twice: one K15 approves USER_KEYS and the roster addition (§14.4 rule 3) | D1 |
| m3a-directory | no-independent: loosening without the independent-role approver (ADR-036(2)) | D1 |
| m3a-directory | no-cik-continuity: CIK rotation not signed by the previous CIK (§14.4 rule 2) | D1 |
| m3b-transparency | ce-internal-only: CE fallback, one internal witness cosignature | T1, T2 |
| m3b-transparency | no-consistency: a witness cosigns a larger tree without a consistency check | T2 |
| m4-epoch | no-destroy: the retired MEK survives (not zeroized, or a stale keystore backup) | F1 |
| m4-epoch | no-rotation: one MEK for every epoch | F1 |

## Findings (false for the design as specified)

The queries were not weakened to make these pass. Each needs a decision by the spec owner.

**Second check against the Rust code (tree `a320644`).** A separate AI agent context tried to
disprove findings 1 to 3 by reading the code and specs. No proof of concept was built. The models
give the attacker more than the current system does:

| Finding | Result of the second check | Severity it gave |
|---|---|---|
| R2 | A flaw of the specified wire format, but no useful attack found on the existing code: `open_reply` requires the signed `mailbox_id` to match, the sealer derives it from the passphrase, and an attacker who already holds the passphrase gains nothing further | Info to Low |
| R5 | Real only with the intake host compromised. A source acting alone gains nothing, because the intake refuses a `mailbox_id` that is already taken. Also noted: the intake stores `src_pk`, which 04 §11.4 says it does not | Medium to Low |
| R3 | Confirmed | Medium |

One fix covers R2 and R5 without signing `src_pk`: put `channel_id` and the hash of the original
submission object in the signed inner map. That variant is not modelled here.

1. **R2, reply channel not signed (m2-reply).** The K08 signature of a reply covers H(CoreHeader)
   and inner keys 1 to 7. For a REPLY the header has `channel_id = 0`, and no inner key holds the
   channel (04 §13.5). The channel is only in the `info` of the HPKE stanza, and HPKE base mode
   does not authenticate the sender. A staff user has one K08 and can be in several channel
   rosters. An attacker who knows the source's passphrase (the KCI case that FM-2 asks about)
   opens the stanza and wraps the same CK again under another channel's `info`; the source then
   accepts, in channel A, a reply the member signed for channel B. The precondition is that the
   member is in both rosters. `candor-sealer` `open_reply` (Tier W) takes the channel only from
   the stanza context in the same way. Proposed fix (variant `fix-channel`, which ProVerif
   proves): put `channel_id` in the signed inner map and have the source check it. This changes a
   wire format, so it has to be decided before the format freeze.
2. **R5, reply recipient not signed (m2-reply).** Nothing under the signature names the source
   key. A SUBMISSION states its own `mailbox_id` (inner key 3) and `src_pk` (key 4), and 04 gives
   the Desk no check that ties the two together. A source that files a report naming a victim's
   `mailbox_id` gets a reply sealed to its own key, opens it, and wraps the CK again to the
   victim, who accepts it as a reply to its own report. No honest key is compromised. The attacker
   needs the victim's `mailbox_id` (the intake knows it) and `src_pk` (inside the ciphertext, so
   known to the case's recipients); the model makes both public. Variant `fix-channel-recipient`
   makes the query true, but signing `src_pk` conflicts with passphrase rotation (04 §11.7
   step 3 wraps pending replies again to the new key, bodies unchanged). An alternative is that
   Desks refuse a `mailbox_id` already used with another source key, except after a valid
   KEY_ROTATION; that is not modelled.
3. **R3, reply role label not bound (m2-reply).** 04 §13.5 and VR-7 make the source check that
   the signer of a reply is in the channel roster valid on the reply's day, and then show the
   role label from the signed inner map (key 7). Nothing requires that label to be the signer's
   own roster label, so a rostered (possibly accused) member can sign a reply as "Ombudsman" or
   as any other member's label. `candor-sealer` `seal::open_reply` (Tier W) behaves the same:
   it checks roster membership and returns `inner.role_label`. Proposed fix (variant
   `fix-label`, which ProVerif proves): require `role_label` to equal the label of the signer's
   entry in that roster, and add it to VR-7 and CRYPTO-019.
4. **D2, K01 alone reaches "seal to an attacker key" (m3a-directory).** KEY_ADMIN and
   GOVERNANCE_ROLES entries need only K01. With K01 an attacker mints new key admins and a new
   OVERSIGHT/independent holder, performs the orphan re-key (K01 + 2 K15 + OVERSIGHT), and then
   satisfies the USER_KEYS and roster-loosening approvals. 04 §20 says an orphan re-key
   "additionally needs 2 K15", and §14.6 lists "additionally needs an OVERSIGHT K08"; against a
   K01 holder those add no cryptographic barrier. What remains is K01's share distribution
   (§21.3, n − k + 1 shares held by OVERSIGHT or external parties), the 7-day time-lock, the
   alert to every user and the witnesses, all outside this model. Options: state this in §20
   and §27, or require that KEY_ADMIN and GOVERNANCE_ROLES entries used by an orphan re-key or
   loosening be older than the time-lock, or co-signed by existing holders.

## Documented limits (false by design; listed so a change is noticed)

* **S5:** nothing in the envelope prevents a second import. Duplicate and replay rejection rest
  on the core's envelope nonce registry, the signed batch sequence and Desk gap detection
  (06 §13 C-09 row, THR-101), which are not modelled.
* **R4:** a Tier V source is stateless apart from the vault, and 04 §11.8 does not list a
  per-mailbox `reply_seq` high-water mark among the vault contents, so CRYPTO-019's
  "reply_seq not monotonic" check can only work within one session. Withholding the newest
  replies and showing older ones is not detectable by the source across sessions. Worth a spec
  decision (store the highest `reply_seq` per mailbox in the vault).
* **F3:** imported content has no forward secrecy (04 §15.3), as specified.
* **F4:** MEK retirement asks C-10 whether envelopes are pending (§12.5). A compromised core
  can answer "none" and make Desks destroy a key that an unimported envelope needs: suppression
  of that envelope. The spec treats suppression as detectable, not preventable (THR-101).

## What is NOT modelled

* Metadata: sizes, padding buckets, counts, which members were excluded (beyond secrecy of the
  content), chaff (§12.7), and all of 03 and 30. Unlinkability and recipient anonymity are
  equivalence properties (FM-5, diff-equivalence) and are not in v1.
* Timing and time: epochs as wall-clock intervals, decrypt windows, the 7-day snapshot freshness
  bound (VR-5), the high-water mark (rollback), time-locks and objections (§14.4 rules 7 and 8),
  delayed delivery, the weekly publication slot, independent time (Tor consensus, Roughtime).
* Side channels: constant-time code, zeroization, memory locking, compression, error
  uniformity, the Tier W sealer's process isolation.
* Computational soundness: the results are symbolic. They say nothing about concrete security
  bounds, nonce reuse, KEM combiner details, key privacy of the hybrids (CA-9, OI-9, OI-15),
  derandomised encapsulation of dummy slots, or key commitment (FM-6). No CryptoVerif model.
* Scope cuts: 3 of the 16 slots (two recipients and one dummy); the SUBMISSION object only
  (not ATTACHMENT_BUNDLE and IDENTITY, whose slot blocks the Recipient List also covers);
  follow-ups, KEY_ROTATION and passphrase rotation (§11.7); the follow-up sealing rule and COI
  recomputation (VR-9c), VR-9(e); case import, re-wrap and ACL changes (FM-3); member removal
  and revocation; Erasure Keys and crypto-erasure; the K37 routing key; IDENTITY to K13;
  recovery quorum K14; release and client integrity (33); Tier W login (§11.5).
* Weak secrets: the passphrase is modelled as a full-entropy secret.
* Each honest member sits in exactly two rosters in M2, with attacker-chosen channels and labels.
* M1 assumes the source and the Desk use the same directory; M3a and M3b cover the directory,
  with T1 and T2 assuming the external witness is honest. The models are not composed into one.
* The Merkle tree, inclusion proofs and consistency proofs are abstracted as a hash of the whole
  entry list. That an honest witness cosigns only consistent checkpoints is an assumption
  (restrictions in M3b), not a result: T1 and T2 show only that the cosignature policy passes it
  on to every pair of verifiers. T2 covers one pair of sizes; a fork between any other two sizes
  is not covered, and the verifier's own comparison with its pin (VR-3) is not modelled.

## Files

* `models/candor.pvl`: primitives and labels (library, loaded with `-lib`).
* `models/m1-submission.pv`, `m2-reply.pv`, `m3a-directory.pv`, `m3b-transparency.pv`,
  `m4-epoch.pv`: the models, with tag comments that `run.sh` reads.
* `expected/results.txt`: the expected result of every query in every variant.
* `tests/`: fixtures for `run.sh --self-test`.
