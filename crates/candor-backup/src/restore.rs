// SPDX-License-Identifier: AGPL-3.0-or-later
//! The restore engine (19 §9, §11; IMP-RM5-013).
//!
//! Order of a restore, with no way to skip a step:
//!
//! 1. verify anchors, chain, signatures, all segment hashes, manifests and the logs,
//!    before the target is touched;
//! 2. durably mark the target `InProgress`;
//! 3. import into the target;
//! 4. apply the erasure log (core) or the merged deletion list (intake), then ask the
//!    target whether every entry really is gone;
//! 5. apply the legal holds;
//! 6. write the audit event;
//! 7. mark the target `Released` and hand out the [`ServingPermit`].
//!
//! A crash or an error after step 2 leaves the marker in place: [`serving_permit`]
//! refuses, and the next restore discards the partial data and starts again.

use crate::anchor::AnchorFloor;
use crate::catalog::{Catalog, Coverage};
use crate::error::{Error, Refusal, Result, SourceError};
use crate::frame::{ItemMeta, ItemSink};
use crate::ids::{Day, RunId, SetId};
use crate::link::SetLink;
use crate::logs::{CaseRef, DeletionRef, LogName, LogVerifier, LogWitness, MergedLog};
use crate::open::OpenSet;
use crate::padding::Geometry;
use crate::policy::{DELETION_LIST_TABLES, ERASURE_MAX_DAYS, ItemKind, ProducerRole, SetType};
use crate::recipient::DekUnwrapper;
use crate::store::ReadOnlyStore;
use crate::trust::{PinnedChain, TrustStore};
use std::cell::RefCell;
use std::collections::BTreeMap;
use zeroize::Zeroizing;

/// Largest erasure log or deletion list held in memory.
const MAX_LOG_LEN: usize = 256 * 1024 * 1024;

type TargetResult<T> = core::result::Result<T, SourceError>;

/// Durable restore state of a target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Marker {
    /// Nothing was ever restored here.
    NeverRestored,
    /// A restore started and did not finish.
    InProgress,
    /// The last restore finished every step.
    Released,
}

/// A store that receives a restore.
pub trait RestoreTarget: ItemSink {
    /// Read the marker. An unreadable marker is an error, never `NeverRestored`.
    fn marker(&self) -> TargetResult<Marker>;
    /// Set the marker; returns when it is on stable storage.
    fn set_marker(&mut self, m: Marker) -> TargetResult<()>;
    /// The store holds no data. Checked before the first restore, so that a restore can
    /// never run over a live store.
    fn is_empty(&self) -> TargetResult<bool>;
    /// Remove everything an interrupted restore left behind. Must be repeatable; called
    /// only when the marker is `InProgress`.
    fn discard_staged(&mut self) -> TargetResult<()>;
    /// All items have arrived: load the dump and replay WAL. Nothing is served.
    fn finish_import(&mut self) -> TargetResult<()>;
}

/// Core zone: case database, blobs, vault.
pub trait CoreTarget: RestoreTarget {
    /// Compare the restored database with the row counts declared in the manifest.
    fn row_counts_match(&self, declared: &BTreeMap<String, u64>) -> TargetResult<bool>;
    /// Destroy the vault keys and delete rows, blobs and wraps of these cases. Cases that
    /// are not in the restored set are not an error.
    fn erase_cases(&mut self, cases: &[CaseRef]) -> TargetResult<()>;
    /// No key, wrap, row or blob of the case is left.
    fn is_erased(&self, case: &CaseRef) -> TargetResult<bool>;
    /// Put cases on legal hold. Existing holds stay.
    fn apply_holds(&mut self, cases: &[CaseRef]) -> TargetResult<()>;
    /// The case is on legal hold.
    fn is_held(&self, case: &CaseRef) -> TargetResult<bool>;
    /// Stop automatic disposal until a person has confirmed the holds.
    fn freeze_disposition(&mut self) -> TargetResult<()>;
    /// Cases without a usable Erasure Key (`ekv verify --report-missing`).
    fn cases_without_key(&self) -> TargetResult<Vec<CaseRef>>;
}

/// Intake zone: source accounts, deletion list, intake metadata. The target keeps the
/// higher of the restored and its own key-directory high-water mark (DB-048).
pub trait IntakeTarget: RestoreTarget {
    /// Delete every listed account, mailbox and reply.
    fn apply_deletions(&mut self, entries: &[DeletionRef]) -> TargetResult<()>;
    /// Nothing the entry refers to is left.
    fn is_deleted(&self, entry: &DeletionRef) -> TargetResult<bool>;
}

/// Current legal holds from outside the restored set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HoldSnapshot {
    /// Day of the snapshot.
    pub as_of: Day,
    /// Cases on hold.
    pub held: Vec<CaseRef>,
}

/// Source of current legal holds (audit log, a newer core copy, the hold register).
pub trait HoldSource {
    /// Read them.
    fn current(&self) -> TargetResult<HoldSnapshot>;
}

/// Which store was restored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestoreScope {
    /// Z-CORE.
    Core,
    /// Z-INTAKE.
    Intake,
}

/// Content of the `backup.restore_performed` audit event (20 AUD-018).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreEvent {
    /// Scope.
    pub scope: RestoreScope,
    /// Main set.
    pub set: SetId,
    /// Always true for a core restore.
    pub erasure_log_applied: bool,
    /// Always true for an intake restore.
    pub intake_deletion_list_applied: bool,
    /// Dual-approved overrides that were used.
    pub overrides: Vec<Override>,
}

/// Audit sink. The restore is not released if the event cannot be written.
pub trait RestoreAudit {
    /// Append the event durably.
    fn restore_performed(&mut self, event: &RestoreEvent) -> TargetResult<()>;
}

/// Permission to serve requests from a store. Only this module creates one.
#[derive(Debug)]
pub struct ServingPermit(());

/// Start-up gate: every service that serves from a restorable store calls this first.
pub fn serving_permit(target: &dyn RestoreTarget) -> Result<ServingPermit> {
    match target.marker()? {
        Marker::NeverRestored | Marker::Released => Ok(ServingPermit(())),
        Marker::InProgress => Err(Refusal::RestoreIncomplete.into()),
    }
}

/// A deviation from the default that needs two approvers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Override {
    /// Use this set although it was created on or after the compromise day (DR-005,
    /// DR-012).
    PostCompromiseSet(SetId),
    /// Use this set although no anchor covers it yet.
    UnanchoredSet(SetId),
    /// No witness for the newest anchor is available.
    UnwitnessedAnchors,
    /// The newest erasure log, or the part up to the witnessed head, is lost.
    IncompleteErasureLog,
    /// No witness for the erasure log is available.
    UnwitnessedErasureLog,
    /// The Z-CORE replica of the deletion list is lost.
    NoDeletionListReplica,
}

/// Identity of an approver.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApproverId(pub [u8; 16]);

/// One override approved by two different people. The caller (candorctl with candor-auth)
/// authenticates both and records the approval before it creates this value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DualApproval {
    what: Override,
}

impl DualApproval {
    /// Refuses two approvals by the same person.
    pub fn new(what: Override, first: ApproverId, second: ApproverId) -> Result<Self> {
        if first == second {
            return Err(Error::Policy("dual approval needs two people"));
        }
        Ok(Self { what })
    }
}

/// How to choose a set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Select {
    /// The newest set of the chain. Fails if it is missing or damaged.
    Latest,
    /// The newest set created before the declared compromise day.
    LatestBeforeCompromise,
    /// This set.
    Exact(SetId),
}

/// Which vault set goes with a core set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultPlan {
    /// The BS-ERASURE of the same run (BAK-030).
    Paired,
    /// Another one; cases without a key are reported for the Desk re-wrap.
    Set(Select),
    /// None is left. Every case needs the Desk re-wrap.
    Lost,
}

/// WAL replay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WalPlan {
    /// No replay.
    None,
    /// Every bundle since the core set; a gap is an error.
    All,
    /// Replay up to the first missing or unanchored bundle and report the cut.
    UpToGap,
}

/// Plan of a core restore.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CorePlan {
    /// BS-CORE selection.
    pub core: Select,
    /// Vault selection.
    pub vault: VaultPlan,
    /// WAL.
    pub wal: WalPlan,
}

/// Verification environment of a restore.
#[derive(Debug, Clone)]
pub struct RestoreEnv<'a> {
    /// Pinned keys.
    pub trust: &'a TrustStore,
    /// Witnessed anchor head.
    pub floor: AnchorFloor,
    /// Today.
    pub today: Day,
    /// Start of a compromise (T0), if one was declared.
    pub compromised_since: Option<Day>,
    /// Approved overrides.
    pub approvals: Vec<DualApproval>,
}

/// Everything outside the sets that a core restore needs.
#[derive(Clone, Copy)]
pub struct CoreInputs<'a> {
    /// Backup private key.
    pub keys: &'a dyn DekUnwrapper,
    /// Erasure log format and signature.
    pub erasure_log: &'a dyn LogVerifier<CaseRef>,
    /// Further copies of the erasure log: running vault, replica, checkpoint store. A
    /// copy that does not verify stops the restore.
    pub other_erasure_logs: &'a [Vec<u8>],
    /// Witnessed length and head of the erasure log.
    pub erasure_witness: Option<LogWitness>,
    /// Current legal holds.
    pub holds: &'a dyn HoldSource,
}

impl core::fmt::Debug for CoreInputs<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("CoreInputs")
    }
}

/// Outcome of a core restore. Holds counts and opaque references only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoreReport {
    /// BS-CORE used.
    pub core: SetId,
    /// Its creation day.
    pub core_day: Day,
    /// BS-ERASURE used.
    pub vault: Option<SetId>,
    /// The vault set is from the same run as the core set.
    pub vault_paired: bool,
    /// WAL bundles replayed.
    pub wal_bundles: usize,
    /// Newer WAL bundles were left out because of a gap.
    pub wal_cut: bool,
    /// Entries of the erasure log applied.
    pub erasures_applied: usize,
    /// Cases for the Desk re-wrap (19 §11.2). Never contains an erased case.
    pub cases_without_key: Vec<CaseRef>,
    /// Holds applied.
    pub holds_applied: usize,
    /// Held cases that the erasure log lists as erased; they stay erased and need review.
    pub held_but_erased: usize,
    /// Automatic disposal is stopped because the current holds are unknown or older than
    /// the restored set.
    pub disposition_frozen: bool,
    /// Overrides used.
    pub overrides: Vec<Override>,
}

/// Inputs of an intake restore.
#[derive(Clone, Copy)]
pub struct IntakeInputs<'a> {
    /// Backup private key.
    pub keys: &'a dyn DekUnwrapper,
    /// Deletion list format and signature.
    pub deletion_list: &'a dyn LogVerifier<DeletionRef>,
    /// Newest replica held by Z-CORE (BAK-036).
    pub core_replica: Option<&'a [u8]>,
}

impl core::fmt::Debug for IntakeInputs<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("IntakeInputs")
    }
}

/// Outcome of an intake restore.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntakeReport {
    /// BS-INTAKE used.
    pub set: SetId,
    /// Entries of the merged deletion list applied.
    pub deletions_applied: usize,
    /// Overrides used.
    pub overrides: Vec<Override>,
}

/// Outcome of a secrets restore.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecretsReport {
    /// BS-SECRETS used.
    pub set: SetId,
    /// Onion keys that were withheld because the restore follows a hostile compromise.
    pub onion_keys_withheld: usize,
}

/// Restore engine over one verified store.
#[derive(Debug)]
pub struct RestoreEngine<'a> {
    store: StoreRef<'a>,
    env: RestoreEnv<'a>,
    catalog: Catalog,
    geometry: Geometry,
    used: RefCell<Vec<Override>>,
}

struct StoreRef<'a>(&'a dyn ReadOnlyStore);
impl core::fmt::Debug for StoreRef<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("store")
    }
}

impl<'a> RestoreEngine<'a> {
    /// Verify anchors and commit records of the store.
    pub fn open(store: &'a dyn ReadOnlyStore, env: RestoreEnv<'a>) -> Result<Self> {
        Self::open_with(store, env, Geometry::V1)
    }

    pub(crate) fn open_with(
        store: &'a dyn ReadOnlyStore,
        env: RestoreEnv<'a>,
        geometry: Geometry,
    ) -> Result<Self> {
        let catalog = Catalog::load(store, env.trust, env.floor)?;
        let me = Self {
            store: StoreRef(store),
            env,
            catalog,
            geometry,
            used: RefCell::new(Vec::new()),
        };
        if me.env.floor == AnchorFloor::Unwitnessed {
            me.require(Override::UnwitnessedAnchors, Refusal::AnchorRollback)?;
        }
        Ok(me)
    }

    fn approved(&self, what: Override) -> bool {
        self.env.approvals.iter().any(|a| a.what == what)
    }

    /// Continue only with a dual approval, and remember that it was used.
    fn require(&self, what: Override, otherwise: Refusal) -> Result<()> {
        if !self.approved(what) {
            return Err(otherwise.into());
        }
        let mut used = self.used.borrow_mut();
        if !used.contains(&what) {
            used.push(what);
        }
        Ok(())
    }

    fn overrides(&self) -> Vec<Override> {
        self.used.borrow().clone()
    }

    fn open_link(
        &self,
        pinned: &PinnedChain,
        link: SetLink,
        keys: &dyn DekUnwrapper,
    ) -> Result<OpenSet> {
        OpenSet::open(self.store.0, self.geometry, pinned, link, keys)
    }

    fn is_post_compromise(&self, day: Day) -> bool {
        self.env.compromised_since.is_some_and(|t0| day >= t0)
    }

    /// Rules for using a set as restore source.
    fn admit(&self, s: &OpenSet, coverage: Coverage) -> Result<()> {
        let id = s.link.set_id;
        let day = Day(s.manifest.created_epoch_day);
        if coverage == Coverage::Tail {
            self.require(Override::UnanchoredSet(id), Refusal::NotAnchored)?;
        }
        if self.is_post_compromise(day) {
            self.require(Override::PostCompromiseSet(id), Refusal::AfterCompromise)?;
        }
        if day > self.env.today {
            return Err(Error::Policy("set is dated in the future"));
        }
        // DB-036: a vault copy past 14 days is never restored, whatever medium held it.
        if s.manifest.set_type == SetType::Erasure && day.plus(ERASURE_MAX_DAYS)? < self.env.today {
            return Err(Refusal::Expired.into());
        }
        Ok(())
    }

    /// Choose, open and fully verify a set.
    fn select(
        &self,
        pinned: &PinnedChain,
        select: Select,
        keys: &dyn DekUnwrapper,
    ) -> Result<(OpenSet, RunId)> {
        let chain = pinned.chain;
        let (set, coverage) = match select {
            Select::Exact(id) => {
                let (link, c) = self.catalog.exact(chain, id)?;
                (self.open_link(pinned, link, keys)?, c)
            }
            Select::Latest => {
                let (_, first) = self
                    .catalog
                    .newest_first(chain)?
                    .next()
                    .ok_or(Refusal::NoMatchingSet)?;
                let (link, c) = first?;
                (self.open_link(pinned, link, keys)?, c)
            }
            Select::LatestBeforeCompromise => {
                let t0 = self
                    .env
                    .compromised_since
                    .ok_or(Error::Policy("no compromise day declared"))?;
                let mut found = None;
                for (seq, r) in self.catalog.newest_first(chain)? {
                    // An attacker may have damaged newer sets; the anchors say which of
                    // them certainly belong to the time after T0.
                    if self.anchored_after(chain, seq, t0) {
                        continue;
                    }
                    let (link, c) = r?;
                    let s = self.open_link(pinned, link, keys)?;
                    if !self.is_post_compromise(Day(s.manifest.created_epoch_day)) {
                        found = Some((s, c));
                        break;
                    }
                }
                found.ok_or(Refusal::NoMatchingSet)?
            }
        };
        self.admit(&set, coverage)?;
        let run = set.verify(self.store.0)?;
        Ok((set, run))
    }

    fn anchored_after(&self, chain: crate::ids::ChainId, seq: u64, t0: Day) -> bool {
        let link = self
            .catalog
            .anchors
            .chains
            .get(&chain)
            .and_then(|m| m.get(&seq));
        link.is_some_and(|a| a.not_before >= t0)
    }

    /// The BS-ERASURE of the same run as the core set.
    fn paired_vault(&self, core_day: Day, run: RunId, keys: &dyn DekUnwrapper) -> Result<OpenSet> {
        let pinned = self.env.trust.for_type(SetType::Erasure)?;
        let chain = pinned.chain;
        for (seq, r) in self.catalog.newest_first(chain)? {
            let anchored = self
                .catalog
                .anchors
                .chains
                .get(&chain)
                .and_then(|m| m.get(&seq));
            if anchored.is_some_and(|a| a.not_after < core_day) {
                break;
            }
            let (link, coverage) = match r {
                Err(Error::Refused(Refusal::MissingSet)) => continue,
                other => other?,
            };
            let s = self.open_link(pinned, link, keys)?;
            if s.manifest.created_epoch_day == core_day.0 && s.peek_run(self.store.0)? == run {
                self.admit(&s, coverage)?;
                s.verify(self.store.0)?;
                return Ok(s);
            }
        }
        Err(Refusal::NoMatchingSet.into())
    }

    /// WAL bundles from the core set on, oldest first, and whether newer ones were cut.
    fn wal(
        &self,
        plan: WalPlan,
        core_day: Day,
        keys: &dyn DekUnwrapper,
    ) -> Result<(Vec<OpenSet>, bool)> {
        let mut out = Vec::new();
        let mut cut = false;
        if plan == WalPlan::None {
            return Ok((out, cut));
        }
        let pinned = self.env.trust.for_type(SetType::CoreWal)?;
        let chain = pinned.chain;
        for (seq, r) in self.catalog.newest_first(chain)? {
            let anchored = self
                .catalog
                .anchors
                .chains
                .get(&chain)
                .and_then(|m| m.get(&seq));
            if anchored.is_some_and(|a| a.not_after < core_day) {
                break;
            }
            let usable = r.and_then(|(link, coverage)| {
                let s = self.open_link(pinned, link, keys)?;
                let day = Day(s.manifest.created_epoch_day);
                if day < core_day {
                    return Ok(None);
                }
                // DR-P4 step 9: replay up to T0 only. Later bundles are not needed, so
                // they need no approval either.
                if !self.is_post_compromise(day) {
                    self.admit(&s, coverage)?;
                    s.verify(self.store.0)?;
                }
                Ok(Some(s))
            });
            match usable {
                Ok(None) => break,
                Ok(Some(s)) => {
                    if !self.is_post_compromise(Day(s.manifest.created_epoch_day)) {
                        out.push(s);
                    }
                }
                Err(Error::Refused(r)) => {
                    if plan == WalPlan::All {
                        return Err(match r {
                            Refusal::MissingSet => Refusal::WalGap.into(),
                            other => other.into(),
                        });
                    }
                    // Bundles after a gap cannot be replayed.
                    out.clear();
                    cut = true;
                }
                Err(e) => return Err(e),
            }
        }
        out.reverse();
        Ok((out, cut))
    }

    /// Newest verifiable erasure log, joined from BS-ERASELOG and the other copies.
    ///
    /// Sets newer than the newest anchor or than T0 are accepted here: the log has its own
    /// signature, and leaving a newer one out could bring an erased case back.
    fn erasure_log(&self, inputs: &CoreInputs<'_>, since: Day) -> Result<MergedLog<CaseRef>> {
        let mut copies = Vec::new();
        for bytes in inputs.other_erasure_logs {
            let v = inputs.erasure_log.verify(bytes);
            copies.push(v.map_err(|_| Refusal::ErasureLogUnavailable)?);
        }
        let pinned = self.env.trust.for_type(SetType::EraseLog)?;
        let chain = pinned.chain;
        let mut newest_failed = true;
        for (i, (_, r)) in self.catalog.newest_first(chain)?.enumerate() {
            let log = r.and_then(|(link, _)| {
                let set = self.open_link(pinned, link, inputs.keys)?;
                let mut sink = LogCapture::new(|k, _| k == ItemKind::ErasureLog);
                set.stream(self.store.0, &mut sink)?;
                Ok(inputs.erasure_log.verify(&sink.single()?)?)
            });
            match log {
                Ok(l) => {
                    copies.push(l);
                    newest_failed = i > 0;
                    break;
                }
                Err(Error::Store(e)) => return Err(e.into()),
                Err(_) => {}
            }
        }
        if copies.is_empty() {
            return Err(Refusal::ErasureLogUnavailable.into());
        }
        let log = MergedLog::merge(LogName::Erasure, copies)?;
        let refused = Refusal::ErasureLogUnavailable;
        match inputs.erasure_witness {
            Some(w) if log.reaches(&w) => {}
            Some(_) => self.require(Override::IncompleteErasureLog, refused)?,
            None => {
                self.require(Override::UnwitnessedErasureLog, refused)?;
                if newest_failed {
                    self.require(Override::IncompleteErasureLog, refused)?;
                }
            }
        }
        if !log.covers_since(since) {
            return Err(Refusal::ErasureLogInconsistent.into());
        }
        Ok(log)
    }

    /// Take the target out of service and clear an interrupted restore.
    fn quarantine(target: &mut dyn RestoreTarget) -> Result<()> {
        match target.marker()? {
            Marker::NeverRestored if target.is_empty()? => {
                target.set_marker(Marker::InProgress)?;
            }
            Marker::InProgress => target.discard_staged()?,
            Marker::NeverRestored | Marker::Released => {
                return Err(Refusal::TargetNotEmpty.into());
            }
        }
        Ok(())
    }

    /// Restore Z-CORE.
    pub fn restore_core<T: CoreTarget>(
        &self,
        plan: CorePlan,
        inputs: &CoreInputs<'_>,
        target: &mut T,
        audit: &mut dyn RestoreAudit,
    ) -> Result<(ServingPermit, CoreReport)> {
        let store = self.store.0;
        let (core, run) = self.select(
            self.env.trust.for_type(SetType::Core)?,
            plan.core,
            inputs.keys,
        )?;
        let core_day = Day(core.manifest.created_epoch_day);
        let (vault, vault_paired) = match plan.vault {
            VaultPlan::Paired => (Some(self.paired_vault(core_day, run, inputs.keys)?), true),
            VaultPlan::Set(s) => {
                let (v, vault_run) =
                    self.select(self.env.trust.for_type(SetType::Erasure)?, s, inputs.keys)?;
                (Some(v), vault_run == run)
            }
            VaultPlan::Lost => (None, false),
        };
        let (wal, wal_cut) = self.wal(plan.wal, core_day, inputs.keys)?;
        let oldest = vault.as_ref().map_or(core_day, |v| {
            core_day.min(Day(v.manifest.created_epoch_day))
        });
        let erased = self.erasure_log(inputs, oldest)?.items();
        let holds = inputs.holds.current().ok();

        // Everything verified. From here on the target is quarantined until release.
        Self::quarantine(target)?;
        let (_, declared) = core.stream(store, target)?;
        for s in vault.iter().chain(&wal) {
            s.stream(store, target)?;
        }
        target.finish_import()?;
        // Rows written by replayed WAL make the counts of the dump obsolete.
        if wal.is_empty() && !target.row_counts_match(&declared)? {
            return Err(Error::Malformed("restored row counts"));
        }

        target.erase_cases(&erased)?;
        for c in &erased {
            if !target.is_erased(c)? {
                return Err(Refusal::ErasureNotEffective.into());
            }
        }

        let fresh = holds.as_ref().is_some_and(|h| h.as_of >= core_day);
        let all = holds.map(|h| h.held).unwrap_or_default();
        let gone: std::collections::BTreeSet<&CaseRef> = erased.iter().collect();
        let held: Vec<CaseRef> = all.iter().filter(|c| !gone.contains(c)).copied().collect();
        target.apply_holds(&held)?;
        for c in &held {
            if !target.is_held(c)? {
                return Err(Refusal::HoldNotEffective.into());
            }
        }
        if !fresh {
            target.freeze_disposition()?;
        }

        let mut cases_without_key = target.cases_without_key()?;
        cases_without_key.retain(|c| !gone.contains(c));
        let report = CoreReport {
            core: core.link.set_id,
            core_day,
            vault: vault.map(|v| v.link.set_id),
            vault_paired,
            wal_bundles: wal.len(),
            wal_cut,
            erasures_applied: erased.len(),
            cases_without_key,
            holds_applied: held.len(),
            held_but_erased: all.len().saturating_sub(held.len()),
            disposition_frozen: !fresh,
            overrides: self.overrides(),
        };
        audit.restore_performed(&RestoreEvent {
            scope: RestoreScope::Core,
            set: report.core,
            erasure_log_applied: true,
            intake_deletion_list_applied: false,
            overrides: report.overrides.clone(),
        })?;
        target.set_marker(Marker::Released)?;
        Ok((serving_permit(target)?, report))
    }

    /// Restore Z-INTAKE and apply the merged deletion list.
    pub fn restore_intake<T: IntakeTarget>(
        &self,
        select: Select,
        inputs: &IntakeInputs<'_>,
        target: &mut T,
        audit: &mut dyn RestoreAudit,
    ) -> Result<(ServingPermit, IntakeReport)> {
        let store = self.store.0;
        let (set, _) = self.select(
            self.env.trust.for_type(SetType::Intake)?,
            select,
            inputs.keys,
        )?;
        let mut capture = LogCapture::new(|_, name| DELETION_LIST_TABLES.contains(&name));
        set.stream(store, &mut capture)?;
        let verify = |bytes: &[u8]| {
            let v = inputs.deletion_list.verify(bytes);
            v.map_err(|_| Error::Refused(Refusal::DeletionListUnavailable))
        };
        let mut copies = vec![verify(&capture.single()?)?];
        match inputs.core_replica {
            Some(r) => copies.push(verify(r)?),
            None => self.require(Override::NoDeletionListReplica, Refusal::ReplicaUnavailable)?,
        }
        let list = MergedLog::merge(LogName::Deletion, copies)?;
        if !list.covers_since(Day(set.manifest.created_epoch_day)) {
            return Err(Refusal::DeletionListInconsistent.into());
        }
        let deleted = list.items();

        Self::quarantine(target)?;
        set.stream(store, target)?;
        target.finish_import()?;
        target.apply_deletions(&deleted)?;
        for d in &deleted {
            if !target.is_deleted(d)? {
                return Err(Refusal::DeletionNotEffective.into());
            }
        }
        let report = IntakeReport {
            set: set.link.set_id,
            deletions_applied: deleted.len(),
            overrides: self.overrides(),
        };
        audit.restore_performed(&RestoreEvent {
            scope: RestoreScope::Intake,
            set: report.set,
            erasure_log_applied: false,
            intake_deletion_list_applied: true,
            overrides: report.overrides.clone(),
        })?;
        target.set_marker(Marker::Released)?;
        Ok((serving_permit(target)?, report))
    }

    /// Restore the BS-SECRETS of one host. After a hostile compromise the onion keys are withheld: a new
    /// address must be generated instead (DR-004).
    pub fn restore_secrets(
        &self,
        host: ProducerRole,
        select: Select,
        hostile: bool,
        keys: &dyn DekUnwrapper,
        sink: &mut dyn ItemSink,
    ) -> Result<SecretsReport> {
        let (set, _) = self.select(self.env.trust.secrets_of(host)?, select, keys)?;
        let mut filter = Withhold {
            sink,
            hostile: hostile || self.env.compromised_since.is_some(),
            skipping: false,
            withheld: 0,
        };
        set.stream(self.store.0, &mut filter)?;
        Ok(SecretsReport {
            set: set.link.set_id,
            onion_keys_withheld: filter.withheld,
        })
    }

    /// Restore BS-CONFIG (no secrets, no service gate).
    pub fn restore_config(
        &self,
        select: Select,
        keys: &dyn DekUnwrapper,
        sink: &mut dyn ItemSink,
    ) -> Result<SetId> {
        let (set, _) = self.select(self.env.trust.for_type(SetType::Config)?, select, keys)?;
        set.stream(self.store.0, sink)?;
        Ok(set.link.set_id)
    }
}

/// Collects the one item that holds a signed list.
struct LogCapture {
    wanted: fn(ItemKind, &str) -> bool,
    on: bool,
    items: Vec<Zeroizing<Vec<u8>>>,
}

impl LogCapture {
    fn new(wanted: fn(ItemKind, &str) -> bool) -> Self {
        Self {
            wanted,
            on: false,
            items: Vec::new(),
        }
    }

    fn single(self) -> Result<Zeroizing<Vec<u8>>> {
        let [one] = <[_; 1]>::try_from(self.items)
            .map_err(|_| Error::Malformed("expected exactly one signed list"))?;
        Ok(one)
    }
}

impl ItemSink for LogCapture {
    fn begin_item(&mut self, meta: &ItemMeta) -> TargetResult<()> {
        self.on = (self.wanted)(meta.kind, &meta.name);
        if self.on {
            self.items.push(Zeroizing::new(Vec::new()));
        }
        Ok(())
    }

    fn write(&mut self, bytes: &[u8]) -> TargetResult<()> {
        if let (true, Some(v)) = (self.on, self.items.last_mut()) {
            if v.len().saturating_add(bytes.len()) > MAX_LOG_LEN {
                return Err(SourceError::Failed);
            }
            v.extend_from_slice(bytes);
        }
        Ok(())
    }

    fn end_item(&mut self) -> TargetResult<()> {
        self.on = false;
        Ok(())
    }
}

/// Drops onion keys on their way to the sink.
struct Withhold<'a> {
    sink: &'a mut dyn ItemSink,
    hostile: bool,
    skipping: bool,
    withheld: usize,
}

impl ItemSink for Withhold<'_> {
    fn begin_item(&mut self, meta: &ItemMeta) -> TargetResult<()> {
        self.skipping = self.hostile && meta.kind == ItemKind::OnionKey;
        if self.skipping {
            self.withheld = self.withheld.saturating_add(1);
            return Ok(());
        }
        self.sink.begin_item(meta)
    }

    fn write(&mut self, bytes: &[u8]) -> TargetResult<()> {
        if self.skipping {
            return Ok(());
        }
        self.sink.write(bytes)
    }

    fn end_item(&mut self) -> TargetResult<()> {
        if self.skipping {
            self.skipping = false;
            return Ok(());
        }
        self.sink.end_item()
    }
}
