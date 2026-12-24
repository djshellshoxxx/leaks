// SPDX-License-Identifier: AGPL-3.0-or-later
//! `candor-desk-keystore`: the Desk keystore core (C-15; 04 §9.4, §9.10 and §13.8,
//! IMPL-RM4 §4.3).
//!
//! It seals a member's private keys and cached case keys under a random keystore key K11,
//! seals K11 once per authenticator, and drops K11 on every lock event. It performs no I/O and
//! no networking: files are byte vectors, and the clock, lock events, authenticators and key
//! derivations are injected.
//!
//! * `format`: container and index parser
//! * `keystore`: create, unlock, lock, re-enrol; private keys; case-key cache
//! * `authenticator`, `lock`, `custody`, `hardening`: the policy around it
//!
//! See `README.md` for use and `SPEC-NOTES.md` for decisions, residual risks and what is
//! still missing.

mod authenticator;
mod custody;
mod error;
mod format;
mod hardening;
mod keystore;
mod lock;

pub use authenticator::{
    Authenticator, AuthenticatorKind, DeskKdf, Enrolment, FallbackPolicy, MAX_CREDENTIAL_LEN,
    MIN_PASSPHRASE_CHARS, Protection, SlotChallenge, SoftwareFallback,
};
pub use custody::{ChannelClass, CustodyException, DeviceCustody, IntakeDecision};
pub use error::{AuthenticatorError, KeystoreError, Result};
pub use format::{KeyRole, MAX_KEYSTORE_LEN, MAX_RECORDS};
pub use hardening::{HardeningError, HardeningReport, MemoryLockPolicy, harden_process};
pub use keystore::{
    DeskKeystore, KeystoreAnchor, KeystoreConfig, Owner, SlotInfo, UnlockContext, UnlockReport,
    VerifiedErasureLog,
};
#[cfg(target_os = "linux")]
pub use lock::BoottimeClock;
pub use lock::{IdleTimeout, LockListener, LockReason, LockSignal, MonotonicClock};
