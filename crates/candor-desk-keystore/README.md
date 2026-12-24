<!-- SPDX-License-Identifier: CC-BY-SA-4.0 -->
# candor-desk-keystore

Keystore core of the Candor Desk (C-15), for roadmap units RM4-10 and RM4-12 (Linux part). Built and tested, not audited, and **not usable in production yet**: two key derivations are missing from `candor-core` (see `SPEC-NOTES.md`, "Blocked on candor-core").

The crate seals a member's private keys (K08, K09, Member Epoch Keys, Channel Identity Keys) and cached case keys under a random keystore key K11. K11 is sealed once per authenticator and is held in memory only while the keystore is unlocked. The crate has no network, file or UI code.

## Use

1. Call `harden_process` once at start. Do not unlock if it fails, and act on `memory_locked` (see below). The keystore does not check that this was done.
2. `DeskKeystore::create` with two or more hardware authenticators, or `DeskKeystore::load` for stored bytes.
3. `unlock(slot, authenticator, kdf, context)`. The context carries the custody value from the verified Key Directory and the last `KeystoreAnchor`.
4. Use keys through closures: `with_signing_key`, `with_kem_key`, `with_case_key`. There is no export function.
5. After every change, store `to_bytes()` atomically, then store `anchor()` somewhere else.

## Duties of the Desk

- If the hardening report says `memory_locked: false`, keys can reach swap. Unlock only if swap is off or encrypted, and tell the member otherwise. Use `MemoryLockPolicy::Required` where the deployment raises `RLIMIT_MEMLOCK`.
- Show `protection().warning()` for as long as it returns text, and `custody().label()` always.
- Give a `LockSignal` to the OS lock, sleep and token-removal listeners. After raising it, wake the thread that owns the keystore so that it calls `poll()`; also call `poll()` from a timer. The signal alone blocks further use but does not wipe K11. An `unlock` with an unhandled signal pending is refused once with `Locked`.
- Do not offer to unlock while the OS session is locked: once `poll()` has handled a signal, the keystore no longer knows about it.
- Register a `LockListener` that clears the webview DOM and plaintext caches.
- Call `note_user_activity()` for real user input only.
- On every sync call `begin_sync()`, verify the erasure log, then `apply_erasure_log()`. Cached cases stay closed until then.
- Tell the member when `rollback_checked` is `false` or `needs_authenticator` is `true`. `rollback_checked` stays `false` until an anchor from outside the file has been compared.
- Enforce the rules for the software fallback in 15 §4.1 (approval, expiry, forbidden roles) before choosing `AllowSoftwareFallback`.

## Tests

```sh
cargo test -p candor-desk-keystore
cargo clippy -p candor-desk-keystore --all-targets -- -D warnings
```

`tests/sealing.rs` covers enrolment, wrong keys, tampering, moved records, AAD binding and rollback. `tests/locking.rs` covers the state machine, custody and the case-key cache. `tests/process.rs` scans process memory for K11 and case ids after a lock and checks the hardening. The parser tests are in `src/format.rs`.
