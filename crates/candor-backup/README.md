<!-- SPDX-License-Identifier: CC-BY-SA-4.0 -->
# candor-backup

Backup sets, manifest chain, anchors, structural verification and the restore engine
(component C-27). Implements the library part of `specs/19-BACKUPS-DR.md` and
`specs/impl/IMPL-RM5-OPERATIONS.md` S8 (roadmap RM5-05, RM5-06). Trust class T0. Status: built, not audited.

All cryptography comes from `candor-core`. No code here deletes, overwrites or extends the
retention of a stored object.

## Modules

| Module | Job | Holds |
|---|---|---|
| `producer` | Write one set: frame, split into 64 MiB segments, encrypt, pad, sign, commit | Public backup key, producer signing key, put-only store |
| `anchor` | Daily signed list of the link hashes of all sets (BS-ANCHOR) | Anchor signing key, put-only store |
| `structural` | RT-0: check a store without any decryption key | Read-only store, pinned keys |
| `restore` | Verify, import, apply erasure log, deletion list and holds, then release | Backup private key from the offline ceremony |
| `logs` | Join copies of the signed erasure log or deletion list | Nothing secret |
| `policy`, `trust`, `store`, `recipient` | Content allow-lists and retention, pinned keys, store contracts, key wrapping | |

## Store layout

```text
set/<random id>/seg/000000 ...   random 16-byte nonce, then STREAM ciphertext; exactly 64 MiB
set/<random id>/header.bin       key class, SHA-256 of every segment, wrapped set key, key commitment
set/<random id>/manifest.enc     padded canonical JSON manifest, encrypted
set/<random id>/manifest.sig     signed commit record, written last
anchor/<random id>               signed anchor
```

A set without `manifest.sig` does not exist for a reader. The store sees the time of every
upload, the size class, the key class, an opaque but stable chain id with a sequence number,
and the retention date. Retention is a fixed number of days per type, so whoever runs the
store can derive the creation day and, with the rhythm and size of a chain, the set type. The
format hides which segments are padding, the exact size, and everything inside.

## What a restore refuses

- Bad or unpinned signature; missing, truncated, swapped or replayed object; broken or forked
  chain; a set that differs from its anchor; an anchor sequence older than the witnessed head.
- A manifest day that contradicts the anchors before and after the set. One day of slack
  covers a set begun before midnight. Before the oldest retained anchor nothing is known.
  This fails closed and has no override: an honest set that the anchor job left out, and that
  is listed only after an anchor two or more days younger than the set, can never be restored.
  `publish_anchor` still lists such a set, so that its chain goes on, and names it in
  `AnchorState::unrestorable`. Make a new set at once.
- WAL whose days contradict the chain. Only the anchors end the search for bundles, never the
  day in a manifest: a bundle dated before the core set on top of one that belongs to the
  replay is an error with `WalPlan::All`, and with `UpToGap` a cut that the report shows. The
  same holds if a bundle below it cannot be read.
- After a declared compromise: every set that the anchors do not prove to be older than that
  day, whatever its manifest says. A set anchored on the compromise day or not yet anchored
  counts as newer. WAL from then on is left out and counted in the report.
- A vault set older than 14 days.
- An erasure log that is missing, unverifiable, contradictory or shorter than witnessed. The
  logs of all readable BS-ERASELOG sets are compared and the longest is used; two histories
  are refused. Also
  if the newest BS-ERASELOG set, or one above the set with the longest log, cannot be read,
  unless the witness is known to be newer than that set (`erasure_witness_after_anchor`).
- A deletion list that is missing, unverifiable, contradictory or shorter than witnessed. Its
  entries are signed one by one, so only the witness shows a list cut between two entries.
- A target that already holds data, or that did not keep the joined log or list.

"Latest" never falls back silently to an older set.

Overrides exist only as `DualApproval` values for one named deviation each, and are listed in
the report and the audit event. There is no override for a missing erasure log, a failed
signature or an expired vault set.

The target stays marked `InProgress` from the first write until every erasure, deletion and
hold was applied and read back and the audit event was written. `serving_permit` refuses in
between, also after a crash. A second run discards the partial data and starts again. A store
that was never restored is refused too: a new site opens it once with `first_install`, which
needs dual approval, because a rebuilt host looks the same.

Secrets and configuration have no gate; their audit event is written before the first item is
handed out.

Legal holds are never kept by longer backup retention. The engine applies the current holds
from outside the set. If they are unknown or not of the day of the restore, it stops automatic
disposal until a person has confirmed them; the report names the day of the list. An erased case stays erased even if a hold names it.

## Integration contracts

- `PutOnlyStore`: conditional create, compliance-mode lock, credential limited to object
  creation and 24 hours. The S3 adapter is not in this crate.
- `ReadOnlyStore::get` returns the first version of an object.
- `ChainStateStore`, `AnchorStateStore`: atomic and durable. After an anchor was published
  call `forget_anchored`, and raise an alarm if `AnchorState::unrestorable` is not empty. The
  list is replaced by the next anchor.
- `LogVerifier`: implemented over the formats of candor-ekv and candor-intake-store. It must
  check signature, chain and order.
- `keep_erasure_log`, `keep_deletion_list`: the target joins the signed copies, stores the
  result as its running log and appends to it. If it went on with the older log from the set,
  the next restore would miss erasures or see two histories.
- Log witnesses come from a cosigned audit checkpoint, never from the backup store or from the
  copy they are meant to check.
- `CoreTarget`, `IntakeTarget`: `is_erased` and `is_deleted` must read the store and not
  repeat the request. Every service calls `serving_permit` before it serves. The intake
  target keeps the higher key-directory high-water mark.
- `DualApproval::new` does not authenticate anybody; the caller does.
- Pin only the chains a site uses. RT-0 expects a daily set on every pinned chain except
  BS-CONFIG and BS-SECRETS.
- Hand the head of every anchor to a witness outside the backup store.

## Differences from the specification text

1. Segment keys: 19 §5.1 names `HKDF(DEK, "candor-backup/1 seg" || set_id || index)`.
   `candor-core` offers no such derivation and does not let a caller choose a STREAM key. Each
   segment therefore uses the core payload derivation with a fresh random nonce stored in
   front of the segment. Position and set are bound by the signed hash list.
2. The key commitment and the manifest stream use the CoreHeader of `candor-core` with the
   object type of an export package, because there is no backup type.
3. `manifest.sig` also signs the chain id and the sequence number.
4. The run id and the item framing are inside the encrypted content, so that the manifest has
   exactly the fields of 19 §5.1.
5. Suite CANDOR-FIPS-1 is not available in `candor-core` and therefore not here.

## Limits

- A thief of a backup set who also has the backup private key reads the server metadata in
  it. Report content stays encrypted to recipient keys.
- Without a witness outside the store, a rollback of the whole store cannot be detected.
- Whoever holds a producer key can sign new sets. The anchors date them only if the anchor key
  was not stolen as well: with both keys new sets can be dated back to the last honest anchor.
  Choosing the compromise day remains a human decision.
- A witness that is itself old does not show a deletion list that ends just as early. Deletions
  after the last import slot are lost with the intake (19 §11 DR-P1).
- An unreadable BS-ERASELOG below a readable one is not reported if no readable older set has
  a longer log. If the newer one carries an old log, only the log witness shows the loss.
- Sizes hide growth only within about 25 percent.
- Not included: S3 adapter, database, vault and audit adapters, IRK share handling, WAL
  staging, scheduling, T2 rotation, `candorctl` commands, the drill sandbox (RT-1, RT-2, RT-4,
  RT-6, RT-7 need it or people), restore of a lost vault into a running core (DR-P10).

## Tests

```sh
cargo test -p candor-backup
cargo clippy -p candor-backup --all-targets -- -D warnings
# faster, and includes one test with real 64 MiB segments:
CARGO_PROFILE_TEST_OPT_LEVEL=2 CARGO_PROFILE_DEV_OPT_LEVEL=2 \
  cargo test -p candor-backup --target-dir target/opt -- --include-ignored
```
