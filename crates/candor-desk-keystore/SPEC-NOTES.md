<!-- SPDX-License-Identifier: CC-BY-SA-4.0 -->
# candor-desk-keystore: spec notes

Scope: 04 §9.4, §9.9, §9.10, §13.8; IMPL-RM4 §4.3 (IMP-RM4-006); 12 §4.1 to §4.3; 15 §4.2 and §4.3 (AUTH-017); ADR-007, ADR-043, ADR-044(2), ADR-047(7).

## Blocked on candor-core

Only `candor-core` may call cryptographic primitives. Version 0.1.0 has the labels and record forms for the Desk but not these functions, so they are injected through the trait `DeskKdf`, which has no production implementation. The tests use a stand-in that is not the specified derivation.

| Needed in `candor-core` | Specification |
|---|---|
| Slot key: `HKDF(IKM = K10, salt = device_id, info = DESK_KEYSTORE_SLOT, L = 32)` | 04 §10 |
| Fallback passphrase: Argon2id, m = 256 MiB, t = 3, p = 4, 32 bytes, in a wiped arena | 04 §4.1 |
| A record AAD form and label for `candor/v1/desk/keystore-backup` | 04 §9.4 |

Once they exist, implement `DeskKdf` on a unit type here and add known-answer tests.

## Decisions where the specification is silent or inconsistent

1. **File layout.** §13.8 defines one record, not a file. `src/format.rs` defines the container. All records are §13.8 records. An index record under K11 (AAD `DeskKeystore` with an all-zero `key_id`) lists every record's id and hash, the hash of the header and slots, and a generation number. This detects removed, swapped or mixed records, and a changed authenticator kind. It is a fixed binary layout with one valid encoding, not the CBOR of §13, because no shared strict CBOR decoder exists yet.
2. **K11 is random.** §9.4 first says K11 = HKDF(K10), then that K11 is sealed in one slot per authenticator. Both cannot hold with two tokens. The later text (ADR-044(2)) is followed. The label `candor/v1/desk/keystore` is therefore used only as an AAD prefix.
3. **Id of Ed25519 keys.** §13.2 defines no key kind for K08 and K03. Their 32-byte public key is used as `key_id`.
4. **Key version.** The Desk AAD forms do not include the record header's `key_version`. The crate compares it with the container's value, which the index authenticates.
5. **Idle range.** 12 §4.1 says 2 to 30 minutes, AUTH-017 says 5 to 30. The crate accepts 5 to 30, which satisfies both.
6. **Fallback passphrase.** The specification gives no minimum. The crate requires 20 characters after `candor-core` normalization, which also folds case. This needs an owner decision.
7. **Custody** is passed in at each unlock, is never read from the file, and is `Unknown` by default and while locked. Epoch keys for INDEPENDENT channels are refused without attested custody or an active exception.
8. **Key use is not user activity**, so background sync cannot hold off the idle lock.

## Residual risks

- Rollback is detected only against an anchor kept outside the file. Without one, an old file opens and `rollback_checked` is `false`.
- Re-enrolment makes a new K11, but a lost token still opens older copies of the file.
- `zeroize` cannot reach copies the compiler leaves on the stack or in registers. The memory test excludes the stack for this reason.
- Memory is locked only if `RLIMIT_MEMLOCK` is unlimited, or if the caller requires it. Locking single buffers needs `unsafe`.
- Software running as the same user before hardening, root, and whoever administers the computer can read keys while the keystore is unlocked.
- A stolen file shows the authenticator kinds, their credential blobs and the number of records.
- The keystore cannot tell that two credentials live on the same physical token. The attestation check at enrolment must (15 §4.2).

## Not built here

Hardware drivers (RM4-11); offline keystore backup (AUTH-023, KEY-067); device-link ceremony; storage of the K17 onion client keys; file storage and the anchor store; OS event listeners; posture checks at unlock; process hardening on Windows and macOS, where `harden_process` returns an error.

## Dependencies

`candor-core` (all cryptography), `zeroize` 1.8.2, `rustix` 1.1.2 on Linux (safe wrappers for `prctl`, `setrlimit`, `mlockall`, `clock_gettime`), `proptest` for tests. All were already in `Cargo.lock`.
