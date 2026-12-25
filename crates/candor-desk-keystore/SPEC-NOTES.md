<!-- SPDX-License-Identifier: CC-BY-SA-4.0 -->
# candor-desk-keystore: spec notes

Scope: 04 §9.4, §9.9, §9.10, §13.8; IMPL-RM4 §4.3 (IMP-RM4-006); 12 §4.1 to §4.3; 15 §4.2 and §4.3 (AUTH-017); ADR-007, ADR-043, ADR-044(2), ADR-047(7).

## Design

One state machine (`src/keystore/mod.rs`) owns a parsed file and, while unlocked, a session with K11 and the record index. Every change seals a complete new file. Clock, lock events, authenticators, key derivations, custody and the erasure log are injected, so the crate does no I/O.

## Blocked on candor-core

Only `candor-core` may call cryptographic primitives. Version 0.1.0 has the labels and record forms for the Desk but not these functions, so they are injected through the trait `DeskKdf`, which has no production implementation. The tests use a stand-in that is not the specified derivation.

| Needed in `candor-core` | Specification |
|---|---|
| Slot key: `HKDF(IKM = K10, salt = device_id, info = DESK_KEYSTORE_SLOT, L = 32)` | 04 §10 |
| Fallback passphrase: Argon2id, m = 256 MiB, t = 3, p = 4, 32 bytes, in a wiped arena | 04 §4.1 |
| A record AAD form and label for `candor/v1/desk/keystore-backup` | 04 §9.4 |

Once they exist, implement `DeskKdf` on a unit type here and add known-answer tests.

## Implementation decisions and spec feedback

Each item is a point where the specification is silent or inconsistent.

1. **File layout.** §13.8 defines one record, not a file. `src/format.rs` defines the container. All records are §13.8 records. An index record under K11 (AAD `DeskKeystore` with an all-zero `key_id`) lists every record's id and hash, the hash of the header and slots, and a generation number. This detects removed, swapped or mixed records, and a changed authenticator kind. It is a fixed binary layout with one valid encoding, not the CBOR of §13, because no shared strict CBOR decoder exists yet.
2. **K11 is random.** §9.4 first says K11 = HKDF(K10), then that K11 is sealed in one slot per authenticator. Both cannot hold with two tokens. The later text (ADR-044(2)) is followed. The label `candor/v1/desk/keystore` is therefore used only as an AAD prefix.
3. **Id of Ed25519 keys.** §13.2 defines no key kind for K08 and K03. Their 32-byte public key is used as `key_id`.
4. **Key version.** The Desk AAD forms do not include the record header's `key_version`. The crate compares it with the container's value, which the index authenticates.
5. **Idle range.** 12 §4.1 says 2 to 30 minutes, AUTH-017 says 5 to 30. The crate accepts 5 to 30, which satisfies both.
6. **Fallback passphrase.** The specification gives no minimum. The crate requires 20 characters after `candor-core` normalization, which also folds case. This needs an owner decision.
7. **Custody** is passed in at each unlock, is never read from the file, and is `Unknown` by default and while locked. Epoch keys for INDEPENDENT channels are refused without attested custody or an active exception.
8. **Key use is not user activity**, so background sync cannot hold off the idle lock.
9. **A pending lock signal refuses the next unlock** once, before the token is asked (RUI-005, AUTH-017). The crate does not track whether the OS session is still locked.
10. **Remaining token.** `Enrolment::RemainingAfterLoss` accepts only a kind and credential that the current file already lists (15 §4.2 item 5). Whether the other token is really lost is the caller's claim.

## Residual risks

- Rollback is detected only against an anchor kept outside the file. Without one, an old file opens and `rollback_checked` is `false`, at every unlock until an external anchor is given.
- Re-enrolment makes a new K11, but a lost token still opens older copies of the file.
- `zeroize` cannot reach copies the compiler leaves on the stack or in registers. The memory test excludes the stack for this reason.
- `candor-core` builds each record's AAD in a heap buffer that it frees without wiping. The AAD of a cached case key contains the case id, so the id last used may stay in freed memory after a lock. The memory test finds none, but that depends on the allocator. The fix belongs in `candor-core`.
- Memory is locked only if `RLIMIT_MEMLOCK` is unlimited, or if the caller requires it. Otherwise `memory_locked` is `false`, the `mlock` rule of IMPL-RM4 §4.3 is not met, and the Desk must act on it (README). `unlock` does not check that hardening ran. Locking single buffers needs `unsafe`.
- Software running as the same user before hardening, root, and whoever administers the computer can read keys while the keystore is unlocked.
- A stolen file shows the authenticator kinds, their credential blobs and the number of records.
- The keystore cannot tell that two credentials live on the same physical token. The attestation check at enrolment must (15 §4.2).

## Open items (not built here)

The rules of 15 §4.1 for the software fallback: dual approval, expiry after 90 days unless renewed, and the roles that may not use it (the crate has only the `FallbackPolicy` switch, no expiry date is stored, and nothing stops a caller that allows the fallback from re-enrolling a hardware keystore to it); hardware drivers (RM4-11); offline keystore backup (AUTH-023, KEY-067); device-link ceremony; storage of the K17 onion client keys; file storage and the anchor store; OS event listeners; posture checks at unlock; process hardening on Windows and macOS, where `harden_process` returns an error.

## Dependencies

`candor-core` (all cryptography), `zeroize` 1.8.2, `rustix` 1.1.2 on Linux (safe wrappers for `prctl`, `setrlimit`, `mlockall`, `clock_gettime`), `proptest` for tests. All were already in `Cargo.lock`.

## Required privileges

User: the member's own account, no elevated rights. Paths and sockets: none. System calls on Linux: `prctl` (`PR_SET_DUMPABLE`, `PR_GET_DUMPABLE`), `prlimit64` (core and memlock limits), `mlockall`, `clock_gettime`, `getrandom` through `candor-core`. `mlockall` needs an unlimited or sufficient `RLIMIT_MEMLOCK`.

## Test map

| Requirement | Test |
|---|---|
| 04 §9.9, §9.10, CRYPTO-011: AAD of keys, cached case keys and slots | `sealing.rs`: `records_are_sealed_with_the_specified_aad`, `a_record_sealed_for_another_id_is_refused_on_use` |
| 04 §13.8, hostile file and index | `format.rs` unit tests; `sealing.rs`: `any_tampered_byte_is_refused`, `records_cannot_be_swapped_dropped_or_mixed_between_versions` |
| KEY-007: unreadable without the token, fallback warning | `sealing.rs`: `wrong_token_slot_user_or_device_fails_the_same_way`, `software_fallback_works_and_always_warns` |
| KEY-067, 15 §4.2: two tokens, lost token | `sealing.rs`: `enrolment_rules`, `keys_survive_a_reload_and_either_token_unlocks`, `a_lost_token_cannot_open_the_re_enrolled_keystore`. Offline backup: not built |
| Rollback | `sealing.rs`: `rollback_and_forks_are_refused_against_an_anchor`, `an_unchecked_file_stays_unchecked_until_an_anchor_arrives` |
| RUI-005, AUTH-017: idle and OS lock | `locking.rs`: `idle_time_locks_and_only_user_activity_extends_it`, `clock_failure_or_reversal_locks`, `os_events_from_another_thread_lock_once`, `a_lock_during_use_discards_the_result`, `a_lock_while_the_user_touches_the_token_wins`, `a_pending_lock_signal_refuses_the_unlock` |
| IMP-RM4-006, ST-027 (in part): wiped on lock, non-dumpable, no core files | `process.rs`: `secrets_are_wiped_on_lock_and_the_process_is_hardened` |
| ADR-043: custody | `custody.rs` unit test; `locking.rs`: `custody_gates_epoch_keys_of_independent_channels` |
| ADR-047(7), 12 §4.3: erasure log first | `locking.rs`: `cached_cases_wait_for_the_erasure_log`, `a_failed_purge_keeps_cached_cases_closed` |

## Security self-review (b131879, 2026-12-24)

Written by the AI implementer. It is not an independent audit.

- Metadata: errors are static text; `Debug` of owner, record ids, passphrase and keystore is redacted. No logs, metrics or temporary files. The file shows slot kinds, credentials and the record count.
- Network: none.
- Fail-closed: a parse, authenticator, integrity, rollback or clock error leaves the keystore locked. A failed change keeps the old file. A failed purge leaves the case cache closed. Missing memory locking and a missing anchor are reported, not refused.
- Input bounds: file `MAX_KEYSTORE_LEN`, `MAX_RECORDS`, 8 slots, credential `MAX_CREDENTIAL_LEN`; tested in `format.rs`. The parsers have property tests but no fuzz target yet.
- Secrets: K11 in `AeadKey`, opened secrets in `Zeroizing`, case ids in buffers of fixed size that are wiped on drop. No export function. Secrets live for one closure call, K11 for one session.
- Privileges: as listed above. There is no unit file.
- Side channels: wrong token, user, device and damaged slot give one error. Id lookups are not constant-time; they run only in the member's own process.
- Dependencies: none added to `Cargo.lock` except this crate.
- Step checklist (IMPL-RM4 §4.3): custody, erasure-log-first, idle and event locks are done here; hardware drivers, posture checks, Windows and macOS hardening are open.
- Residual risks: see above.
