<!-- SPDX-License-Identifier: CC-BY-SA-4.0 -->
# Formal protocol models (ST-030, SECT-008)

Symbolic ProVerif models of the Candor protocol as `specs/04-CRYPTOGRAPHY.md` specifies it,
for roadmap item R02 (IMPL-RM1 step 1.5, ADR-006, REQ-H-63, SAP-006, CRYPTO-040/041).
This is model v1. It is an internal, AI-assisted piece of work: it has not had an external
cryptographic review, and a passing run is not one. A proof here covers the model only, under
the abstractions listed below, against a symbolic (Dolev-Yao) attacker.

## Running

```
PROVERIF=/path/to/proverif protocol/run.sh            # all models, compare with expected/
protocol/run.sh --model m2-reply                       # one model
protocol/run.sh --self-test                            # runner parser self-test, no prover
protocol/run.sh --update                               # rewrite expected/results.txt (review the diff)
```

`run.sh` needs ProVerif 2.05 (it refuses any other version). The committed results were produced
with the 2.05 source archive of SHA-256
`4871f53c32ab4a04669a060c4886ba5d9080496963fb980a9a62d2c429ceabc4`, built with OCaml 4.14.1
(Ubuntu packages). Every model and every seeded variant runs with a timeout (`PV_TIMEOUT`,
default 1800 s). A full run takes about 5 minutes on one core, nearly all of it M1.

The runner exits non-zero when any result differs from `expected/results.txt` (a lemma changed
status, a query was added or removed without updating the list) or a structural check fails:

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
| m1-submission | S2-secrecy-tier-w | lemma | true | Same for Tier W, unless the sealer is compromised (plaintext is in C-07 RAM by design, ADR-004) | V-tier-w-import |
| m1-submission | S3-agreement | lemma | true | What a Desk imports from an honest source is what the source sealed (tier, channel, epoch, object, Recipient List, message), unless that source's passphrase leaked or it used Tier W and the sealer is compromised | V-tier-v-import, V-tier-w-import |
| m1-submission | S4-no-hidden-recipient | lemma | true | In an accepted envelope every slot, even one built by a malicious sealer or client, is sealed to the directory key its signed Recipient List entry names, or is the dummy derived from CK (ADR-050(3), THR-046) | V-real-slot, V-dummy-slot |
| m1-submission | S5-import-once | limit | false | The envelope does not stop a second import of itself | |
| m2-reply | R1-reply-secrecy | lemma | true | A reply body is secret unless the source's passphrase leaks | V-honest-reply-accepted, V-compromised-source-reads |
| m2-reply | R2-reply-authenticity-kci | lemma | true | A source accepts a reply only as a rostered member signed it (channel, mailbox, reply_seq, day, body, role label); holds with the source's own passphrase known to the attacker (no KCI) and with K08 also signing directory entries (INC-63) | V-honest-reply-accepted, V-forged-with-stolen-k08 |
| m2-reply | R3-role-label-bound | finding | false | The role label a source sees is not bound to the signer's roster label | |
| m2-reply | R4-replay | limit | false | A stateless source accepts an old reply again | |
| m3a-directory | D1-no-seal-outside-governance | lemma | true | For an honest channel a verifier seals only to an MEK of an honest member added by honest governance, or of a compromised roster member, unless CIK + independent role + one key admin collude to add an existing compromised user, or CIK + both key admins + independent role collude, or K01 is compromised | V-honest-mek-sealed, V-collusion-adds-recipient, V-orphan-rekey |
| m3a-directory | D2-k01-alone | finding | false | Reading of 04 §14.4 rule 2 and §20 that an orphan re-key also needs 2 K15 and OVERSIGHT | |
| m3b-transparency | T1-no-split-view | lemma | true | Two verifiers that accept a checkpoint of one tree size see the same entries, unless the external witness is compromised (EE/GOV/MANAGED policy, VR-2/VR-3) | V-checkpoint-accepted, V-fork-with-both-witnesses |
| m4-epoch | F1-forward-secrecy | lemma | true | A message of a retired epoch stays secret when the whole Desk keystore except the case-key path (K09) leaks after retirement | V-imported, V-current-epoch-exposed |
| m4-epoch | F2-current-epoch-before-leak | lemma | true | Before the keystore leaks, the current-epoch message is secret although every ciphertext and wrap is public | V-current-epoch-exposed |
| m4-epoch | F3-no-fs-for-cases | limit | false | Imported content has no forward secrecy: K09 opens it (04 §15.3) | |
| m4-epoch | F4-retirement-gate | limit | false | A lying core can make a Desk destroy an epoch key an unimported envelope still needs | |

### Seeded variants (each must FAIL)

| Model | Variant | Breaks |
|---|---|---|
| m1-submission | count-only-check: Desk counts listed slots without re-deriving them (the pre-ADR-050(3) rule) | S4 |
| m1-submission | no-source-sig: Desk skips `source_sig` | S3 |
| m1-submission | list-in-clear: the Recipient List (with `enc_rand`) leaves the AEAD payload | S1, S2 |
| m2-reply | no-sig-labels: K08 signs replies and directory entries without labels | R2 (cross-protocol forgery) |
| m2-reply | no-roster-check: signer key taken from the reply, not the roster | R2 |
| m2-reply | fix-label (a fix, not a break): source requires the signed label to equal the roster label | makes R3 true |
| m3a-directory | same-admin-twice: one K15 approves USER_KEYS and the roster addition (§14.4 rule 3) | D1 |
| m3a-directory | no-independent: loosening without the independent-role approver (ADR-036(2)) | D1 |
| m3a-directory | no-cik-continuity: CIK rotation not signed by the previous CIK (§14.4 rule 2) | D1 |
| m3b-transparency | ce-internal-only: CE fallback, one internal witness cosignature | T1 |
| m4-epoch | no-destroy: the retired MEK survives (not zeroized, or a stale keystore backup) | F1 |
| m4-epoch | no-rotation: one MEK for every epoch | F1 |

## Findings (false for the design as specified)

The queries were not weakened to make these pass. Each needs a decision by the spec owner.

1. **R3, reply role label not bound (m2-reply).** 04 §13.5 and VR-7 make the source check that
   the signer of a reply is in the channel roster valid on the reply's day, and then show the
   role label from the signed inner map (key 7). Nothing requires that label to be the signer's
   own roster label, so a rostered (possibly accused) member can sign a reply as "Ombudsman" or
   as any other member's label. `candor-sealer` `seal::open_reply` (Tier W) behaves the same:
   it checks roster membership and returns `inner.role_label`. Proposed fix (variant
   `fix-label`, which ProVerif proves): require `role_label` to equal the label of the signer's
   entry in that roster, and add it to VR-7 and CRYPTO-019.
2. **D2, K01 alone reaches "seal to an attacker key" (m3a-directory).** KEY_ADMIN and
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
* M1 assumes the source and the Desk use the same directory; M3a and M3b cover the directory,
  with T1 assuming the external witness is honest. The models are not composed into one.
* The Merkle tree, inclusion proofs and consistency proofs are abstracted as a hash of the whole
  entry list, and witness consistency as the restriction "an honest witness never cosigns two
  roots for one size".

## Files

* `models/candor.pvl`: primitives and labels (library, loaded with `-lib`).
* `models/m1-submission.pv`, `m2-reply.pv`, `m3a-directory.pv`, `m3b-transparency.pv`,
  `m4-epoch.pv`: the models, with tag comments that `run.sh` reads.
* `expected/results.txt`: the expected result of every query in every variant.
* `tests/`: fixtures for `run.sh --self-test`.
