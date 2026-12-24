<!-- SPDX-License-Identifier: CC-BY-SA-4.0 -->
# Crate reference

Source commit: `a320644`.

One section per crate. "Public interface" lists the main entry points, not every item. For the full list run `cargo doc -p <crate> --no-deps`. Most crates also carry a `README.md` and a `SPEC-NOTES.md` with design decisions.

About the "review record" lines: they quote `process/STATUS.md`. All of those reviews were done by AI agents inside the project. They aren't independent audits, a PASS only means no open Critical, High or Medium finding in that scope at that commit, and later changes aren't covered. Before you rely on a record, check whether the crate has moved since with `git log --oneline <commit>..HEAD -- crates/<crate>`.

Contents:

- Shared libraries: [candor-core](#candor-core), [candor-safefs](#candor-safefs), [candor-log](#candor-log)
- Intake: [candor-source-ui](#candor-source-ui), [candor-intake-web](#candor-intake-web), [candor-sealer](#candor-sealer), [candor-intake-store](#candor-intake-store)
- Host helpers: [candor-memlock](#candor-memlock), [candor-safe-read](#candor-safe-read)
- Core zone: [candor-case-db](#candor-case-db), [candor-authz](#candor-authz), [candor-auth](#candor-auth), [candor-case](#candor-case), [candor-ekv](#candor-ekv), [candor-relay](#candor-relay), [candor-notify](#candor-notify), [candor-retention](#candor-retention), [candor-worker](#candor-worker)

## candor-core

- **Purpose:** the shared crypto library (C-11). The rule (spec 04 section 23.5, `CONTRIBUTING.md`) is that only this crate calls cryptographic primitives. The tree doesn't meet that yet, see [primitive use outside candor-core](#primitive-use-outside-candor-core).
- **Tier / licence:** T0 / Apache-2.0 OR MIT.
- **Public interface:** modules `suite`, `labels`, `passphrase`, `header`, `slots`, `stanza`, `stream`, `padding`, `record`, `hash`, `object`, `selftest`, `kdf`, `kem`, `sig`, `secret`, `error`, plus `fill_random` (OS CSPRNG) and `Suite`.
- **Works:** suite `CANDOR-STD-1` (HPKE with X-Wing, STREAM, XChaCha20-Poly1305 records, Ed25519, Argon2id passphrases), sealed-object formats, start-up self-test, known-answer and property tests, 9 fuzz targets run nightly.
- **Missing:** `CANDOR-FIPS-1` is rejected on purpose. No key-directory verifier here. No formal protocol model, so the wire format isn't frozen. Its README lists open items CORE-19, ST-027, CORE-17 and CORE-15.
- **Review record:** PASS recorded at `0d486a9` (`process/audits/AUDIT-RM1-candor-core.md`). No outside crypto review.

## Primitive use outside candor-core

Spec 04 section 23.5 says only C-11 calls cryptographic primitives. These crates call them directly in non-test code at `a320644`. This comes from a text search, not from a crypto review.

| Crate | Called directly | Used for |
|---|---|---|
| candor-log | Ed25519 signing and verification, HMAC-SHA256, SHA-256 | audit checkpoints and disposal approvals, pseudonymous references, hash chain |
| candor-intake-web | HKDF-SHA256, HMAC-SHA256, SHA-256 | session key derivation, tokens, rate-limit keys |
| candor-sealer | HKDF-SHA256, ML-DSA-65 verification, SHA-256 | chaff content keys, key-directory snapshot signatures, hand-over digests (its Ed25519 checks do go through `candor-core`) |
| candor-source-ui | HMAC-SHA256, SHA-256 | page-piece tags, stylesheet hash for the CSP |
| candor-intake-store | SHA-256 | schema hash, group digest, deletion-list chain, staged copy check |
| candor-safefs | keyed BLAKE3 | content-addressed object names |
| candor-ekv | XChaCha20-Poly1305 | case key wrapping and sealing |
| candor-case-db | SHA-256 | schema hash |
| candor-safe-read | MD5 | comparing AppArmor files with the digests dpkg records |

`candor-relay` depends on `ed25519-dalek` for the public key type, but verifies through `candor-core`. Several crates also call `getrandom` themselves.

*Command: find the direct calls*

```bash
git grep -nE '(ed25519_dalek|ml_dsa|hkdf|hmac|sha2|blake3|chacha20poly1305|md5)::' a320644 -- 'crates/*/src/*' ':!crates/candor-core'
```

## candor-safefs

- **Purpose:** the only crate that may open, create or delete files by path (ADR-027). Also bounded archive extraction.
- **Tier / licence:** T0 / Apache-2.0 OR MIT.
- **Public interface:** `SafeRoot` (with a `RootPolicy` of `BlobStore`, `Staging` or `Scratch`), `ObjectId`, `ContentKey`, `ObjectReader`, `PendingObject`, `SlotTime`, `DisplayName`, `SafeFsError`, and `archive::{extract_zip, extract_tar, extract_tar_gz, extract_gzip, ExtractOptions}`.
- **Works:** race-resistant relative opens, random or content-addressed object names, coarse timestamps, archive limits. Lint script `crates/candor-safefs/scripts/lint-safefs.sh` keeps raw `std::fs` out of the rest of the workspace. 4 fuzz targets.
- **Missing:** an `Export` root policy and `O_TMPFILE` validate-then-link.
- **Review record:** PASS recorded at `8163ede`.

## candor-log

The specs call this library `candor-audit`.

- **Purpose:** typed, allow-listed event logging and a tamper-evident audit chain (C-24 library half). Free-form log lines aren't possible by design.
- **Tier / licence:** T1 / AGPL-3.0-or-later.
- **Public interface:** `AuditLog` (emit, tick, checkpoints, secondary sinks), `AuditEvent` and its catalogue, `AuditField`, the `diag!` macro, `SoftwareSigner`, sinks `MemorySink` and `JsonlFileSink`, `verify_stream`, metrics and retention types. Event schema registry in `crates/candor-log/audit/schema.yaml`.
- **Works:** hash chain, signed checkpoints, disposal stubs, export, offline verification, `crates/candor-log/scripts/lint-logging.sh`, 4 fuzz targets.
- **Missing:** no audit service, no PostgreSQL audit store, no TPM or HSM signer. A service must call `note_restart()` at start (tracked as LOG-25).
- **Review record:** PASS recorded at `8517304` with open Lows. The acceptance of finding LOG-14 runs out on 2026-12-30.

## candor-source-ui

- **Purpose:** renders the source-facing HTML, without JavaScript (C-06 views).
- **Tier / licence:** T1 / AGPL-3.0-or-later.
- **Public interface:** `render(Screen, &ViewModel, &Locale) -> Page`, `Locale`, `SizeClass`, `classify`, `content_security_policy`, `stylesheet`, `finalize_headers`, `FORM_TOKEN_FIELD`, `RenderError`.
- **Works:** all screens in English, pseudo-locales `en-XA`, `ar-XB`, `en-XL` for testing, padding to fixed size classes, structural accessibility tests. Preview every screen with `cargo run -p candor-source-ui --example render_all`.
- **Missing:** real translations, translation lint, automated browser accessibility gates, accessibility review by people.
- **Review record:** PASS recorded at `c9014b2`.

## candor-intake-web

- **Purpose:** the source web service (C-06): HTTP parsing, routes, CSRF, sessions, rate limits, upload streaming to the sealer.
- **Tier / licence:** T1 / AGPL-3.0-or-later.
- **Public interface:** `Web::new(WebConfig, SealerClient, S, DayClock)` where `S` implements this crate's own `StoreReads` trait, `serve(web, unix_listener)`, `install_panic_hook`, `hardening::harden_process`. No TCP.
- **Works:** the request side of the Tier W flow over Unix sockets, tested with a scripted sealer and an in-memory store. 3 fuzz targets (not in the nightly job).
- **Missing:** no connection to the intake store over `istore.sock`. This crate's `StoreReads` is implemented only for in-process `IntakeStore` values. `IstoreClient` implements `candor_intake_store::reads::StoreReads`, a separate trait, and there's no adapter (`SPEC-NOTES.md`, O-2). Handing the web an in-process `PgIntakeStore` would compile, but it gives the web process the store's own database access and undoes the TB4 split, so don't build a daemon that way. No binary and no config file loader. Reply deletion and mailbox close (SW-14, SW-15) return the uniform error page even though the sealer and store now have the operations. Draft-preserving re-login, S08 invisible-character cleanup and the rotation offer aren't done (`SPEC-NOTES.md`, "Open items").
- **Review record:** PASS recorded at `9ffeffd`; `src/` is unchanged since.

## candor-sealer

- **Purpose:** the intake sealer (C-07). Holds drafts and passphrases in RAM, encrypts to the channel's verified recipient keys, derives source keys at login.
- **Tier / licence:** T0 (CODEOWNERS) / AGPL-3.0-or-later.
- **Public interface:** `proto` (the IPC ops; table in the crate README). With feature `server`: `Sealer` (`new`, `install_snapshot`, `set_high_water_mark`, `handle`, `serve`, `spawn_background`, `spawn_sigterm_flush`, `shutdown_flush`), `SealerConfig`, `Limits`, `ChaffConfig`, `DirectoryTrust`, the `Clock` and `EnvelopeSink` traits, `IstoreSink`, and `hardening`.
- **Works:** the whole session protocol, staged encrypted attachments, chaff, key-directory snapshot verification, hand-over to the store, shutdown flush, process hardening. 1 fuzz target (`fuzz_sealer_ipc`, nightly).
- **Missing:** no binary. `Clock` has no production implementation, so there's no independent time source (Tor consensus plus Roughtime). No worker recycling. One Low finding (IPC-19) stays open: in-flight commits aren't awaited before the final shutdown count.
- **Review record:** sealer PASS recorded at `3f41a3a`, store link (IPC) PASS at `52eb19a`; `src/` is unchanged since the second one.

## candor-intake-store

- **Purpose:** the intake store (C-08): source accounts, sealed envelopes, replies, dead drop, deletion list.
- **Tier / licence:** T1 / AGPL-3.0-or-later.
- **Public interface:** traits `IntakeStore` and `IntakeMaintenance`, `PgIntakeStore`, `PgIntakeMaintenance`, `MemoryStore`, `reads::StoreReads`, `DeadDropConfig`, `StagedReceiver`, deletion-list types. Feature `client` adds `IstoreClient` (which implements `reads::StoreReads`; the web crate doesn't use that trait yet), feature `server` adds `IstoreServer`. Both features are on by default. Migration `migrations/0001_intake_schema.sql`.
- **Works:** PostgreSQL 16 and in-memory back ends, row-level security, schema drift refusal, uniform challenge, fetch-all dead drop, logical export and restore, the Unix-socket IPC, a live PostgreSQL test suite. 1 fuzz target (`fuzz_istore_frame`, not in the nightly job).
- **Missing:** no daemon or maintenance binary. No relay export endpoint on port 7443 (the server reserves a `relay` peer role). No schema upgrade path: any schema change today means a fresh cluster, and the first tagged release freezes the schema.
- **Review record:** store PASS recorded at `e9e6a1a`, IPC PASS at `52eb19a`; `src/` is unchanged since the second one.

## candor-memlock

- **Purpose:** adopts the listening socket that systemd passes in. It's the one crate that may use `unsafe` (only in `src/sys.rs`).
- **Tier / licence:** T1 / AGPL-3.0-or-later.
- **Public interface:** `systemd_unix_listener(expected_name)` returning `AdoptedListener` (`kind`, `into_fd`, `into_stream_listener`), `SocketKind` (`Stream`, `SeqPacket`), `AdoptError`, `check_listen_env`, `check_listener_fd`, `SD_LISTEN_FDS_START`.
- **Works:** Unix socket activation with strict checks of `LISTEN_PID`, `LISTEN_FDS` and `LISTEN_FDNAMES`.
- **Missing:** no crate uses it yet. It doesn't adopt the TCP relay socket. The seccomp and Landlock helpers the gap map lists under it aren't here.
- **Review record:** PASS recorded at `2c00f6f`; `src/` is unchanged since.

## candor-safe-read

- **Purpose:** reads one host file safely (bounded, no symlink following, owner and mode checks) for `deploy/tools/config-check.sh`. The only binary in the workspace.
- **Tier / licence:** T1 / Apache-2.0 OR MIT.
- **Public interface:** library `read_checked`, `Policy`, `Status`, `private_dir`, `out_dir_from_fd3`, `copy`, `write_md5_report`, `md5_line`. Binary `candor-safe-read ABS-PATH OUT MAX-BYTES OWNERS DENY-MODE 3<WORKDIR`, plus `--md5`. It prints nothing; the exit status is the answer.
- **Works:** as described. `deploy/tools/build-safe-read.sh` builds it reproducibly.
- **Review record:** PASS recorded at `e9e6a1a` together with `deploy/`.

## candor-case-db

- **Purpose:** the case database (C-12): schema, roles, row-level security and typed repositories.
- **Tier / licence:** T1 / AGPL-3.0-or-later.
- **Public interface:** `CaseDb` (open with a `Role`, begin a `TenantTx`), `Role`, `ALL_ROLES`, `migrate`, `schema_hash`, `MIGRATIONS`, repositories `repo::{audit, case, channel, import, job, kd, message, notify, retention, tenant, user}`.
- **Works:** `migrations/0001_case_schema.sql` (schemas `candor`, `core`, `auth`, `kd`, `audit`), column classification in `classification.tsv`, refusal to open with privileged logins, disabled guards, drifted schema or unsafe session settings. Live PostgreSQL suite via `crates/candor-case-db/scripts/pg-test.sh`.
- **Missing:** **no database role can create a case** right now. Self-enrolment was closed and the narrow provisioning function that should replace it doesn't exist (`process/AUDIT-RECONCILIATION-78d516f.md`, SEC-003). No repositories for `auth.*`, sealed identities, exports, conflict-of-interest registry or role assignments. Repositories don't require an authorization token from C-22. No other crate uses this one.
- **Review record:** none. Built, not reviewed.

## candor-authz

- **Purpose:** the authorization decision point (C-22).
- **Tier / licence:** T1 / AGPL-3.0-or-later.
- **Public interface:** `pdp::authorize(principal, action, resource, context)`, `pdp::validate_key_wraps`, `pdp::{Role, Action, Obligation, DenyCode, Decision, Principal, ResourceRef, AuthzContext, WrapCandidate, WrapError, MAX_WRAP_RECIPIENTS}`; older adapters `authorize`, `authorize_case`, `validate_wrap_recipients`; `TenantId`, `UserId`, `CaseId` and session types.
- **Works:** pure, deny-by-default decision function with the role matrix, case relation, conflict-of-interest deny and obligations.
- **Missing:** nothing enforces its decisions against a database or an HTTP route. No signed policy bundle.
- **Watch out:** `src/coi.rs`, `src/ids.rs`, `src/model.rs` and `src/policy.rs` are **not compiled**. `lib.rs` doesn't declare them. They're left over from a work-in-progress snapshot and refer to things that don't exist (an `engine` module, `authz/matrix.json`, crates that aren't dependencies). Don't read them as the implementation.
- **Review record:** none.

## candor-auth

- **Purpose:** staff sessions (C-21).
- **Tier / licence:** T1 / AGPL-3.0-or-later.
- **Public interface:** `Session::new(token, subject_ref, class, audience, issued_at)`, `validate(audience, now)`, `revoke`, `token`, `subject_ref`; re-exports `Audience`, `SessionError`, `SessionToken`, `StaffClass`.
- **Works:** audience binding, idle and absolute expiry, revocation on one in-memory object.
- **Missing:** this doesn't authenticate anyone. No WebAuthn, token issuance, session store, step-up or role assignment.
- **Review record:** none.

## candor-case

- **Purpose:** case service rules (C-10).
- **Tier / licence:** T1 / AGPL-3.0-or-later.
- **Public interface:** `CaseService` (`import`, `assign`, `open_case`), traits `AuditCommit` and `CoiLookup`, `CaseError`, `ImportOutcome`, re-exports of the `pdp` types.
- **Works:** idempotent import, triage-only assignment, fail-closed open when the conflict-of-interest lookup is unavailable.
- **Missing:** everything is held in memory. No database, no HTTP API, no states or SLA. Its own `migrations/0001_core.sql` is a second, weaker schema that conflicts with `candor-case-db`.
- **Review record:** none.

## candor-ekv

- **Purpose:** erasure key vault (part of C-12): destroying a case key makes that case's data unreadable.
- **Tier / licence:** T0 or T1 (not settled by a classification file) / AGPL-3.0-or-later.
- **Public interface:** `ErasureVault` (`new`, `create_case`, `seal`, `unseal`, `approve_destroy`, `mark_missing_for_restore`, `rekey_missing`), `KeyHandle`, `ApproverId`, `WrapContext`, `VaultError`.
- **Works:** in-memory outer wrapping and two-approval destroy.
- **Missing:** no persistence, socket service, TPM seal or erasure log. Approvals aren't authenticated: one caller can pass two different `ApproverId` values and destroy a key (SEC-004).
- **Watch out:** it calls the `chacha20poly1305` crate directly and doesn't depend on `candor-core` at all. It's one of several crates that [call primitives directly](#primitive-use-outside-candor-core).
- **Review record:** none.

## candor-relay

- **Purpose:** rules for the core-initiated pull from intake (C-09).
- **Tier / licence:** T1 / AGPL-3.0-or-later.
- **Public interface:** `RelayAuthenticator` (`verify`, `last_counter`), `request_signing_message`, `REQUEST_SIGNING_LABEL`, `RelayGuard`, `IntakeEndpoint`, `Backpressure`, `ImportValidator`, `ImportObject`, `ValidationError`, `RelaySchedule`. Example firewall rules in `policy/core-relay.nft`.
- **Works:** signed request check with a monotonic counter, backpressure limits (50,000 pending or 10% free space), import validation, schedule helpers.
- **Missing:** no TLS transport, no pull client, no counter persistence, no daemon.
- **Review record:** none.

## candor-notify

- **Purpose:** content-free staff notifications (C-23).
- **Tier / licence:** T1 / AGPL-3.0-or-later.
- **Public interface:** `NotifyQueue`, `Notification`, `NotificationKind`, `Destination`, `DeliveryMode`, `Subscription`, `DailyT1`, `NotificationError`.
- **Works:** queue with retry count and the fixed daily message body.
- **Missing:** nothing is sent. No SMTP or HTTPS egress, no persistence, and the queue has no size limit.
- **Review record:** none.

## candor-retention

- **Purpose:** ordered disposal steps: tombstone, destroy key, dispose.
- **Tier / licence:** T1 / AGPL-3.0-or-later.
- **Public interface:** `RetentionWorker` (`new`, `due`, `state`, `mark_tombstoned`, `mark_key_destroyed`, `mark_disposed`), `RetentionItem`, `RetentionState`, `RetentionError`, `ItemId`.
- **Works:** in-memory state machine; legal hold is checked at every step.
- **Missing:** persistence, scheduling, receipts. The caller supplies "today".
- **Review record:** none.

## candor-worker

- **Purpose:** job leases, backoff and the retention decision rule.
- **Tier / licence:** T1 / AGPL-3.0-or-later.
- **Public interface:** `Job` (`claim`, `renew` and accessors), `JobState`, `JobError`, `LEASE_SECONDS` (300), `base_backoff_seconds`, `jittered_backoff_seconds`, `RetentionCase::evaluate`, `RetentionAction`.
- **Works:** as pure logic.
- **Missing:** no runner, no queue storage, no job handlers.
- **Review record:** none.
