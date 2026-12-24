// SPDX-License-Identifier: AGPL-3.0-or-later
//! The keystore state machine: create, load, unlock, lock, re-enrol.

mod cases;
mod keys;
mod sealing;

pub use cases::VerifiedErasureLog;

use crate::authenticator::{
    Authenticator, AuthenticatorKind, DeskKdf, Enrolment, FallbackPolicy, Protection,
};
use crate::custody::DeviceCustody;
use crate::error::{KeystoreError, Result};
use crate::format::{Container, RecordId, Records, Slot, verify_index};
use crate::lock::{IdleTimeout, LockListener, LockReason, LockSignal, MonotonicClock};
use candor_core::hash::sha256;
use candor_core::record::open_record;
use candor_core::secret::AeadKey;
use sealing::{index_aad, new_k11, open_slot, record_aad, seal_container, seal_secret, seal_slots};
use zeroize::Zeroizing;

/// The user and device a keystore belongs to. Not stored in the file: a wrong owner simply
/// fails to unlock.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Owner {
    /// User id.
    pub user_id: [u8; 16],
    /// Device id.
    pub device_id: [u8; 16],
}

impl core::fmt::Debug for Owner {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Owner(<redacted>)")
    }
}

/// Identifies one version of the keystore file, for rollback detection.
///
/// Store it outside the keystore file, in a place an attacker who can replace the file cannot
/// also replace (TPM NV index, server-side device record). Write the file first, then this.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeystoreAnchor {
    /// Increases by one with every change.
    pub generation: u64,
    /// SHA-256 of the file.
    pub digest: [u8; 32],
}

/// Settings and injected services.
pub struct KeystoreConfig {
    /// Whether the software fallback may be used.
    pub fallback: FallbackPolicy,
    /// `DESK_IDLE_LOCK`.
    pub idle: IdleTimeout,
    /// Time source for the idle lock.
    pub clock: Box<dyn MonotonicClock>,
}

impl core::fmt::Debug for KeystoreConfig {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("KeystoreConfig")
            .field("fallback", &self.fallback)
            .field("idle", &self.idle)
            .finish_non_exhaustive()
    }
}

/// What the Desk knows from elsewhere when it unlocks.
#[derive(Debug, Clone, Copy, Default)]
pub struct UnlockContext {
    /// Custody from the verified Key Directory entry of this device.
    pub custody: DeviceCustody,
    /// Last anchor stored outside the file, if any.
    pub anchor: Option<KeystoreAnchor>,
}

/// Facts the Desk must act on after unlocking.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub struct UnlockReport {
    /// Protection level; show its warning persistently.
    pub protection: Protection,
    /// Fewer than two hardware authenticators are enrolled (KEY-067).
    pub needs_authenticator: bool,
    /// The file's age was compared with an anchor from outside the file, now or earlier in this
    /// process, or the file was created here. `false`: the file may be an old copy.
    pub rollback_checked: bool,
}

/// Public facts about a slot. Unauthenticated while locked: use only to pick a token.
#[derive(Debug, Clone, Copy)]
pub struct SlotInfo<'a> {
    /// Slot number for [`DeskKeystore::unlock`].
    pub index: u8,
    /// Kind of authenticator.
    pub kind: AuthenticatorKind,
    /// Its credential blob.
    pub credential: &'a [u8],
}

/// Everything that exists only while unlocked. Dropping it zeroizes K11 and the case ids.
struct Session {
    k11: AeadKey,
    records: Records,
    generation: u64,
    custody: DeviceCustody,
    last_activity: u64,
    erasure_log_ok: bool,
    /// Sorted.
    erased: Zeroizing<Vec<[u8; 16]>>,
}

/// A Desk keystore, locked or unlocked.
///
/// While locked it holds ciphertext only. While unlocked it holds K11; other keys are opened
/// one at a time for the duration of a closure.
pub struct DeskKeystore {
    owner: Owner,
    config: KeystoreConfig,
    file: Container,
    seen: Option<KeystoreAnchor>,
    /// Whether `seen` descends from an external anchor or from `create`. Without this, a file
    /// first opened unchecked would later vouch for itself.
    seen_vouched: bool,
    session: Option<Box<Session>>,
    signal: LockSignal,
    listeners: Vec<Box<dyn LockListener>>,
}

impl core::fmt::Debug for DeskKeystore {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(if self.session.is_some() {
            "DeskKeystore(unlocked)"
        } else {
            "DeskKeystore(locked)"
        })
    }
}

impl DeskKeystore {
    /// Create an empty keystore, unlocked, sealed to the enrolled authenticators.
    pub fn create(
        owner: Owner,
        config: KeystoreConfig,
        enrolment: Enrolment<'_, '_>,
        kdf: &dyn DeskKdf,
        custody: DeviceCustody,
    ) -> Result<Self> {
        if matches!(enrolment, Enrolment::RemainingAfterLoss(_)) {
            return Err(KeystoreError::EnrolmentRule);
        }
        let k11 = new_k11()?;
        let slots = seal_slots(&owner, &k11, 1, enrolment, config.fallback, kdf)?;
        let records = Records::with_capacity(0);
        let (file, anchor) = seal_container(&owner, &k11, 1, slots, &records, 1)?;
        let last_activity = config.clock.now_ms().ok_or(KeystoreError::Locked)?;
        Ok(Self {
            owner,
            config,
            file,
            seen: Some(anchor),
            seen_vouched: true,
            session: Some(Box::new(Session {
                k11,
                records,
                generation: 1,
                custody,
                last_activity,
                erasure_log_ok: false,
                erased: Zeroizing::default(),
            })),
            signal: LockSignal::default(),
            listeners: Vec::new(),
        })
    }

    /// Parse a keystore file. The result is locked.
    pub fn load(owner: Owner, config: KeystoreConfig, bytes: &[u8]) -> Result<Self> {
        Ok(Self {
            owner,
            config,
            file: Container::decode(bytes)?,
            seen: None,
            seen_vouched: false,
            session: None,
            signal: LockSignal::default(),
            listeners: Vec::new(),
        })
    }

    /// The file to store. It contains ciphertext and public values only and is complete after
    /// every change, so it can be written at any time, locked or not.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        self.file.encode()
    }

    /// Anchor of the current file, once it has been authenticated.
    #[must_use]
    pub fn anchor(&self) -> Option<KeystoreAnchor> {
        self.seen
    }

    /// The enrolled authenticator slots.
    pub fn slots(&self) -> impl Iterator<Item = SlotInfo<'_>> {
        (0u8..).zip(&self.file.slots).map(|(index, s)| SlotInfo {
            index,
            kind: s.kind,
            credential: &s.credential,
        })
    }

    /// Protection level, from all slots and not only the one used. Valid while locked too,
    /// where it is advisory: a file altered to hide the fallback does not unlock.
    pub fn protection(&self) -> Protection {
        if self.file.slots.iter().all(|s| s.kind.is_hardware()) {
            Protection::Hardware
        } else {
            Protection::SoftwareFallback
        }
    }

    /// Whether fewer than two hardware authenticators are enrolled.
    #[must_use]
    pub fn needs_authenticator(&self) -> bool {
        self.file
            .slots
            .iter()
            .filter(|s| s.kind.is_hardware())
            .count()
            < 2
    }

    /// Custody given at unlock; `Unknown` while locked.
    #[must_use]
    pub fn custody(&self) -> DeviceCustody {
        self.session
            .as_ref()
            .map_or(DeviceCustody::Unknown, |s| s.custody)
    }

    /// Unlock with the authenticator of slot `slot`. Locks first if already unlocked.
    ///
    /// If a [`LockSignal`] is pending, it is applied and this attempt is refused with
    /// [`KeystoreError::Locked`] before the token is asked; the user may then try again. A
    /// signal that [`Self::poll`] has already applied is not remembered, so the caller must
    /// not offer to unlock while the OS session is locked.
    pub fn unlock(
        &mut self,
        slot: u8,
        authenticator: &mut dyn Authenticator,
        kdf: &dyn DeskKdf,
        context: UnlockContext,
    ) -> Result<UnlockReport> {
        if let Some(reason) = self.signal.take() {
            self.lock(reason);
            return Err(KeystoreError::Locked);
        }
        self.lock(LockReason::User);
        if self.config.fallback == FallbackPolicy::HardwareOnly
            && self.protection() != Protection::Hardware
        {
            return Err(KeystoreError::FallbackNotAllowed);
        }
        let entry: &Slot = self
            .file
            .slots
            .get(usize::from(slot))
            .filter(|s| s.kind == authenticator.kind())
            .ok_or(KeystoreError::NoSuchSlot)?;
        let k11 = open_slot(&self.owner, slot, entry, authenticator, kdf)?;
        let index = open_record(&k11, &index_aad(&self.owner), &self.file.index)
            .map_err(|_| KeystoreError::Integrity)?;
        let (generation, records) = verify_index(&index, &self.file)?;
        let anchor = KeystoreAnchor {
            generation,
            digest: sha256(&[&self.file.encode()?]),
        };
        let known = [context.anchor, self.seen];
        for old in known.iter().flatten() {
            if generation < old.generation
                || (generation == old.generation && anchor.digest != old.digest)
            {
                return Err(KeystoreError::Rollback);
            }
        }
        let last_activity = self.config.clock.now_ms().ok_or(KeystoreError::Locked)?;
        self.seen = Some(anchor);
        self.seen_vouched |= context.anchor.is_some();
        self.session = Some(Box::new(Session {
            k11,
            records,
            generation,
            custody: context.custody,
            last_activity,
            erasure_log_ok: false,
            erased: Zeroizing::default(),
        }));
        if !self.poll() {
            return Err(KeystoreError::Locked);
        }
        Ok(UnlockReport {
            protection: self.protection(),
            needs_authenticator: self.needs_authenticator(),
            rollback_checked: self.seen_vouched,
        })
    }

    /// Lock now: zeroize K11, wipe the index, then tell the listeners. No effect if locked.
    pub fn lock(&mut self, reason: LockReason) {
        if let Some(session) = self.session.take() {
            drop(session);
            for l in &mut self.listeners {
                l.on_lock(reason);
            }
        }
    }

    /// Apply a raised [`LockSignal`] and the idle time. Returns whether the keystore is still
    /// unlocked. Call it from a timer and whenever a lock event wakes the owner.
    pub fn poll(&mut self) -> bool {
        let raised = self.signal.take();
        let due = self.session.as_ref().and_then(|s| {
            raised.or_else(|| {
                self.config
                    .idle
                    .check(s.last_activity, self.config.clock.now_ms())
            })
        });
        if let Some(reason) = due {
            self.lock(reason);
        }
        self.session.is_some()
    }

    /// Record user input. Key use by background work deliberately does not count, or a sync
    /// loop would keep the keystore open for ever.
    pub fn note_user_activity(&mut self) -> Result<()> {
        let now = self.config.clock.now_ms();
        let s = self.live()?;
        s.last_activity = now.unwrap_or(s.last_activity);
        Ok(())
    }

    /// A handle that OS event listeners use to request a lock from any thread.
    #[must_use]
    pub fn lock_signal(&self) -> LockSignal {
        self.signal.clone()
    }

    /// Add a listener for lock transitions.
    pub fn add_lock_listener(&mut self, listener: Box<dyn LockListener>) {
        self.listeners.push(listener);
    }

    /// Replace all authenticators. A new K11 is generated and every record is sealed again, so
    /// a lost token cannot open files written from now on. It can still open older copies.
    ///
    /// [`Enrolment::RemainingAfterLoss`] accepts only an authenticator that is already enrolled.
    pub fn re_enrol(
        &mut self,
        enrolment: Enrolment<'_, '_>,
        kdf: &dyn DeskKdf,
    ) -> Result<KeystoreAnchor> {
        self.live()?;
        if let Enrolment::RemainingAfterLoss(t) = &enrolment
            && !self
                .file
                .slots
                .iter()
                .any(|s| s.kind == t.kind() && s.credential == t.credential())
        {
            return Err(KeystoreError::EnrolmentRule);
        }
        let version = self
            .file
            .k11_version
            .checked_add(1)
            .ok_or(KeystoreError::Full)?;
        let k11 = new_k11()?;
        let slots = seal_slots(
            &self.owner,
            &k11,
            version,
            enrolment,
            self.config.fallback,
            kdf,
        )?;
        let owner = self.owner;
        let s = self.live()?;
        let mut records = Records::with_capacity(s.records.len());
        for (id, sealed) in s.records.iter() {
            let aad = record_aad(&owner, id);
            let secret = open_record(&s.k11, &aad, sealed).map_err(|_| KeystoreError::Integrity)?;
            records.push(*id, seal_secret(&k11, version, &aad, &secret)?)?;
        }
        let generation = next(s.generation)?;
        let (file, anchor) = seal_container(&owner, &k11, version, slots, &records, generation)?;
        s.k11 = k11;
        s.records = records;
        s.generation = generation;
        self.file = file;
        self.seen = Some(anchor);
        Ok(anchor)
    }

    /// The session, after applying pending lock events.
    fn live(&mut self) -> Result<&mut Session> {
        self.poll();
        self.session.as_deref_mut().ok_or(KeystoreError::Locked)
    }

    /// Seal `records` as the next generation. On error nothing changes.
    fn commit(&mut self, records: Records) -> Result<KeystoreAnchor> {
        let owner = self.owner;
        let version = self.file.k11_version;
        let slots = self.file.slots.clone();
        let s = self.live()?;
        let generation = next(s.generation)?;
        let (file, anchor) = seal_container(&owner, &s.k11, version, slots, &records, generation)?;
        s.records = records;
        s.generation = generation;
        self.file = file;
        self.seen = Some(anchor);
        Ok(anchor)
    }

    /// Seal new secrets and store them in one change. Existing ids are refused.
    fn insert<'a>(
        &mut self,
        new: impl ExactSizeIterator<Item = (RecordId, &'a [u8; 32])>,
    ) -> Result<KeystoreAnchor> {
        let owner = self.owner;
        let version = self.file.k11_version;
        let s = self.live()?;
        let mut records = Records::with_capacity(s.records.len().saturating_add(new.len()));
        for (id, sealed) in s.records.iter() {
            records.push(*id, *sealed)?;
        }
        for (id, secret) in new {
            let sealed = seal_secret(&s.k11, version, &record_aad(&owner, &id), secret)?;
            records.push(id, sealed)?;
        }
        self.commit(records.sorted()?)
    }

    /// Remove every record that matches; no new generation if none does.
    fn remove_where(&mut self, matches: impl Fn(&RecordId) -> bool) -> Result<usize> {
        let s = self.live()?;
        let mut records = Records::with_capacity(s.records.len());
        for (id, sealed) in s.records.iter().filter(|(id, _)| !matches(id)) {
            records.push(*id, *sealed)?;
        }
        let removed = s.records.len().saturating_sub(records.len());
        if removed > 0 {
            self.commit(records)?;
        }
        Ok(removed)
    }

    /// Open one secret for `f`. If a lock became due meanwhile, the result is dropped.
    fn with_secret<R>(&mut self, id: &RecordId, f: impl FnOnce(&[u8]) -> Result<R>) -> Result<R> {
        let aad = record_aad(&self.owner, id);
        let s = self.live()?;
        let sealed = s.records.get(id).ok_or(KeystoreError::NotFound)?;
        let secret = open_record(&s.k11, &aad, sealed).map_err(|_| KeystoreError::Integrity)?;
        let result = f(&secret);
        drop(secret);
        if !self.poll() {
            return Err(KeystoreError::LockedDuringUse);
        }
        result
    }
}

fn next(generation: u64) -> Result<u64> {
    generation.checked_add(1).ok_or(KeystoreError::Full)
}
