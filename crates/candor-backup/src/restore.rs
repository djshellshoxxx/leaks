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
//!    target whether every entry really is gone, and have it keep the joined list;
//! 5. apply the legal holds;
//! 6. write the audit event;
//! 7. mark the target `Released` and hand out the [`ServingPermit`].
//!
//! A crash or an error after step 2 leaves the marker in place: [`serving_permit`]
//! refuses, and the next restore discards the partial data and starts again.

mod gate;
mod sinks;

pub use gate::{ServingPermit, first_install, serving_permit};

use crate::anchor::{AnchorFloor, day_fits};
use crate::catalog::{Catalog, Coverage};
use crate::error::{Error, Refusal, Result, SourceError};
use crate::frame::ItemSink;
use crate::ids::{ChainId, Day, RunId, SetId};
use crate::link::SetLink;
use crate::logs::{CaseRef, DeletionRef, LogName, LogVerifier, LogWitness, MergedLog, VerifiedLog};
use crate::open::OpenSet;
use crate::padding::Geometry;
use crate::policy::{DELETION_LIST_TABLES, ERASURE_MAX_DAYS, ItemKind, ProducerRole, SetType};
use crate::recipient::DekUnwrapper;
use crate::store::ReadOnlyStore;
use crate::trust::{PinnedChain, TrustStore};
use sinks::{LogCapture, Withhold};
use std::cell::RefCell;
use std::collections::BTreeMap;
use zeroize::Zeroizing;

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
    /// Make the joined erasure log the running log of the vault. `copies` are signed and
    /// verified; together they hold every known entry, and no single one needs to. New
    /// entries continue this log, otherwise the next restore misses erasures.
    fn keep_erasure_log(&mut self, copies: &[&[u8]]) -> TargetResult<()>;
    /// The running erasure log, read back, ends exactly here.
    fn erasure_log_ends_at(&self, head: &LogWitness) -> TargetResult<bool>;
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
    /// Make the joined deletion list the running list of the intake (BAK-036); see
    /// [`CoreTarget::keep_erasure_log`].
    fn keep_deletion_list(&mut self, copies: &[&[u8]]) -> TargetResult<()>;
    /// The running deletion list, read back, ends exactly here.
    fn deletion_list_ends_at(&self, head: &LogWitness) -> TargetResult<bool>;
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
    /// BS-SECRETS of one host.
    Secrets(ProducerRole),
    /// BS-CONFIG.
    Config,
}

/// Content of the `backup.restore_performed` audit event (20 AUD-018).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreEvent {
    /// Scope.
    pub scope: RestoreScope,
    /// Main set; `None` for a first install.
    pub set: Option<SetId>,
    /// Always true for a core restore.
    pub erasure_log_applied: bool,
    /// Always true for an intake restore.
    pub intake_deletion_list_applied: bool,
    /// Dual-approved overrides that were used.
    pub overrides: Vec<Override>,
}

/// Audit sink. A store is not released and no secret is handed out if the event cannot be
/// written.
pub trait RestoreAudit {
    /// Append the event durably.
    fn restore_performed(&mut self, event: &RestoreEvent) -> TargetResult<()>;
}

/// A deviation from the default that needs two approvers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Override {
    /// Use this set although the anchors do not prove that it was created before the
    /// compromise day (DR-005, DR-012).
    PostCompromiseSet(SetId),
    /// Use this set although no anchor covers it yet.
    UnanchoredSet(SetId),
    /// No witness for the newest anchor is available.
    UnwitnessedAnchors,
    /// The newest erasure log set, or the part up to the witnessed head, is lost.
    IncompleteErasureLog,
    /// No witness for the erasure log is available.
    UnwitnessedErasureLog,
    /// The Z-CORE replica of the deletion list is lost. Entries after the backup are then
    /// lost too; [`IntakeReport::deletions_missing`] tells how many are known.
    NoDeletionListReplica,
    /// The Z-CORE replica does not reach the witnessed head.
    IncompleteDeletionList,
    /// No witness for the deletion list is available, so a shortened replica would not be
    /// noticed.
    UnwitnessedDeletionList,
    /// Open an empty store without a restore, on a new site only ([`first_install`]).
    FirstInstall(RestoreScope),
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
    /// The newest set that the anchors prove to be older than the declared compromise day.
    /// The day in the manifest is no proof: a stolen producer key can sign any day.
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
    /// Every bundle since the core set; a gap or a contradicting day is an error.
    All,
    /// Replay up to the first missing, unanchored or contradicting bundle and report the
    /// cut.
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
    /// Number of the newest backup anchor that the witnessed checkpoint already contains,
    /// so that the witness is known to be newer than the sets of that anchor. `None` if
    /// unknown. Needed only when a newer BS-ERASELOG set is missing or damaged.
    pub erasure_witness_after_anchor: Option<u64>,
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
    /// Newer WAL bundles were left out because of a gap or a contradicting day.
    pub wal_cut: bool,
    /// WAL bundles left out because the anchors do not prove them older than the
    /// compromise day.
    pub wal_after_compromise: usize,
    /// Entries of the erasure log applied.
    pub erasures_applied: usize,
    /// Cases for the Desk re-wrap (19 §11.2). Never contains an erased case.
    pub cases_without_key: Vec<CaseRef>,
    /// Holds applied.
    pub holds_applied: usize,
    /// Held cases that the erasure log lists as erased; they stay erased and need review.
    pub held_but_erased: usize,
    /// Day of the hold list, if one was available.
    pub holds_as_of: Option<Day>,
    /// Automatic disposal is stopped because the hold list is not of today: a hold placed
    /// after it would be unknown.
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
    /// Witnessed length and head of the deletion list. The entries are signed one by one
    /// (04 §18.6), so a replica cut between two entries verifies; only this shows it.
    pub deletion_witness: Option<LogWitness>,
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
    /// Witnessed entries that no available copy holds. `None` without a witness.
    pub deletions_missing: Option<u64>,
    /// Overrides used.
    pub overrides: Vec<Override>,
}

/// Outcome of a secrets restore.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretsReport {
    /// BS-SECRETS used.
    pub set: SetId,
    /// Onion keys that were withheld because the restore follows a hostile compromise.
    pub onion_keys_withheld: usize,
    /// Overrides used.
    pub overrides: Vec<Override>,
}

/// A joined log and the signed copies it came from.
struct SignedLog<T> {
    log: MergedLog<T>,
    copies: Vec<Zeroizing<Vec<u8>>>,
}

impl<T> SignedLog<T> {
    fn copies(&self) -> Vec<&[u8]> {
        self.copies.iter().map(|c| c.as_slice()).collect()
    }
}

/// WAL bundles to replay.
#[derive(Default)]
struct WalBundles {
    sets: Vec<OpenSet>,
    cut: bool,
    after_compromise: usize,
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

    /// The anchors do not prove that the set at this position was created before the
    /// compromise day. Its manifest is not asked, whoever stole the producer key wrote it.
    fn maybe_after_compromise(&self, chain: ChainId, seq: u64) -> bool {
        let Some(t0) = self.env.compromised_since else {
            return false;
        };
        let latest = self.catalog.anchored_at(chain, seq);
        latest.map_or(self.env.today, |a| a.not_after) >= t0
    }

    /// The day in the manifest must fit the anchors around the set. No override exists;
    /// [`crate::anchor::publish_anchor`] reports a set that can never pass.
    fn check_day(&self, s: &OpenSet) -> Result<()> {
        let day = Day(s.manifest.created_epoch_day);
        if day > self.env.today {
            return Err(Error::Policy("set is dated in the future"));
        }
        let (from, to) = match self.catalog.anchored_at(s.link.chain, s.link.seq) {
            Some(a) => (a.start_proven.then_some(a.not_before), a.not_after),
            None => (self.catalog.anchors.newest.map(|(_, d)| d), self.env.today),
        };
        if !day_fits(day, from, to) {
            return Err(Refusal::WrongDay.into());
        }
        Ok(())
    }

    /// Rules for using a set as restore source.
    fn admit(&self, s: &OpenSet, coverage: Coverage) -> Result<()> {
        let id = s.link.set_id;
        self.check_day(s)?;
        if coverage == Coverage::Tail {
            self.require(Override::UnanchoredSet(id), Refusal::NotAnchored)?;
        }
        if self.maybe_after_compromise(s.link.chain, s.link.seq) {
            self.require(Override::PostCompromiseSet(id), Refusal::AfterCompromise)?;
        }
        // DB-036: a vault copy past 14 days is never restored, whatever medium held it.
        let day = Day(s.manifest.created_epoch_day);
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
                if self.env.compromised_since.is_none() {
                    return Err(Error::Policy("no compromise day declared"));
                }
                // Sets that may be newer are passed over unread, also damaged ones.
                let (_, found) = self
                    .catalog
                    .newest_first(chain)?
                    .find(|(seq, _)| !self.maybe_after_compromise(chain, *seq))
                    .ok_or(Refusal::NoMatchingSet)?;
                let (link, c) = found?;
                (self.open_link(pinned, link, keys)?, c)
            }
        };
        self.admit(&set, coverage)?;
        let run = set.verify(self.store.0)?;
        Ok((set, run))
    }

    /// The BS-ERASURE of the same run as the core set.
    fn paired_vault(&self, core_day: Day, run: RunId, keys: &dyn DekUnwrapper) -> Result<OpenSet> {
        let pinned = self.env.trust.for_type(SetType::Erasure)?;
        let chain = pinned.chain;
        let mut why = Refusal::NoMatchingSet;
        for (seq, r) in self.catalog.newest_first(chain)? {
            let anchored = self.catalog.anchored_at(chain, seq);
            if anchored.is_some_and(|a| a.not_after < core_day) {
                break;
            }
            // Whoever knows the run id can sign a second match after the compromise. It
            // must not hide the real one, so it is read only if it was approved.
            if self.maybe_after_compromise(chain, seq)
                && !r
                    .as_ref()
                    .is_ok_and(|(link, _)| self.approved(Override::PostCompromiseSet(link.set_id)))
            {
                why = Refusal::AfterCompromise;
                continue;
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
        Err(why.into())
    }

    /// WAL bundles from the core set on, oldest first.
    ///
    /// Only the anchors end the walk. The day in a manifest cannot: with the slack a
    /// bundle from after the core set can claim the day before it, and the honest bundles
    /// below it would be dropped without a word.
    fn wal(&self, plan: WalPlan, core_day: Day, keys: &dyn DekUnwrapper) -> Result<WalBundles> {
        let mut out = WalBundles::default();
        if plan == WalPlan::None {
            return Ok(out);
        }
        let pinned = self.env.trust.for_type(SetType::CoreWal)?;
        let chain = pinned.chain;
        // The bundle above claims a day before the core set. Days never fall along a
        // chain, so every bundle below it must do the same.
        let mut before_core = false;
        for (seq, r) in self.catalog.newest_first(chain)? {
            let anchored = self.catalog.anchored_at(chain, seq);
            if anchored.is_some_and(|a| a.not_after < core_day) {
                break;
            }
            // DR-P4 step 9: replay up to T0 only. Later bundles are not needed, so it does
            // not matter whether they are intact.
            if self.maybe_after_compromise(chain, seq) {
                out.after_compromise = out.after_compromise.saturating_add(1);
                continue;
            }
            let usable = r.and_then(|(link, coverage)| {
                let s = self.open_link(pinned, link, keys)?;
                self.check_day(&s)?;
                if Day(s.manifest.created_epoch_day) < core_day {
                    return Ok(None);
                }
                self.admit(&s, coverage)?;
                s.verify(self.store.0)?;
                Ok(Some(s))
            });
            match usable {
                Ok(None) => before_core = true,
                Ok(Some(s)) => {
                    if before_core {
                        if plan == WalPlan::All {
                            return Err(Refusal::WrongDay.into());
                        }
                        out.sets.clear();
                        out.cut = true;
                        before_core = false;
                    }
                    out.sets.push(s);
                }
                Err(Error::Refused(r)) => {
                    if plan == WalPlan::All {
                        return Err(match r {
                            Refusal::MissingSet => Refusal::WalGap.into(),
                            other => other.into(),
                        });
                    }
                    // Bundles after a gap cannot be replayed. Below a bundle from before
                    // the core set the day of an unreadable one is unknown, so that counts
                    // as a gap too.
                    out.sets.clear();
                    out.cut = true;
                    before_core = false;
                }
                Err(e) => return Err(e),
            }
        }
        out.sets.reverse();
        Ok(out)
    }

    /// Longest verifiable erasure log, joined from every BS-ERASELOG in the store and the
    /// other copies. Two histories are refused.
    ///
    /// Sets newer than the newest anchor or than T0 are accepted here: the log has its own
    /// signature, and leaving a newer one out could bring an erased case back. Any set can
    /// carry an old log, though, so the newest one never ends the search.
    fn erasure_log(&self, inputs: &CoreInputs<'_>, since: Day) -> Result<SignedLog<CaseRef>> {
        let (mut logs, mut copies) = (Vec::new(), Vec::new());
        for bytes in inputs.other_erasure_logs {
            let v = inputs.erasure_log.verify(bytes);
            logs.push(v.map_err(|_| Refusal::ErasureLogUnavailable)?);
            copies.push(Zeroizing::new(bytes.clone()));
        }
        let pinned = self.env.trust.for_type(SetType::EraseLog)?;
        let chain = pinned.chain;
        // Readable logs and unreadable positions, newest first.
        let mut read: Vec<(u64, VerifiedLog<CaseRef>, Zeroizing<Vec<u8>>)> = Vec::new();
        let mut unread: Vec<u64> = Vec::new();
        for (seq, r) in self.catalog.newest_first(chain)? {
            let log = r.and_then(|(link, _)| {
                let set = self.open_link(pinned, link, inputs.keys)?;
                let mut sink = LogCapture::new(|k, _| k == ItemKind::ErasureLog);
                set.stream(self.store.0, &mut sink)?;
                let bytes = sink.single()?;
                Ok((inputs.erasure_log.verify(&bytes)?, bytes))
            });
            match log {
                Ok((l, bytes)) => read.push((seq, l, bytes)),
                Err(Error::Store(e)) => return Err(e.into()),
                Err(_) => unread.push(seq),
            }
        }
        let found = !read.is_empty();
        // The newest set from before T0 that no older set surpasses. Unreadable sets below
        // it have usually expired and do not matter. A set with a shorter log than an older
        // one proves nothing about the sets between them.
        let (mut settled, mut longest) = (None, 0);
        for (seq, l, _) in read.iter().rev() {
            if l.end() >= longest {
                longest = l.end();
                if !self.maybe_after_compromise(chain, *seq) {
                    settled = Some(*seq);
                }
            }
        }
        let lost = unread
            .first()
            .copied()
            .filter(|seq| settled.is_none_or(|s| *seq > s));
        // Longest first. A log that ends before the others start holds only entries that
        // were pruned since; `covers_since` below decides whether pruning went too far.
        read.sort_by_key(|(_, l, _)| core::cmp::Reverse(l.end()));
        let mut span = logs
            .iter()
            .map(|l: &VerifiedLog<CaseRef>| (l.first, l.end()))
            .reduce(|a, b| (a.0.min(b.0), a.1.max(b.1)));
        for (_, l, bytes) in read {
            let (first, end) = span.unwrap_or((l.first, l.first));
            if l.end() < first {
                continue;
            }
            // Every log is compared, but only one that adds entries is handed on.
            if span.is_none() || l.first < first || l.end() > end {
                copies.push(bytes);
            }
            span = Some((first.min(l.first), end.max(l.end())));
            logs.push(l);
        }
        if logs.is_empty() {
            return Err(Refusal::ErasureLogUnavailable.into());
        }
        let log = MergedLog::merge(LogName::Erasure, logs)?;
        let refused = Refusal::ErasureLogUnavailable;
        // The lost set may list erasures that no other copy has. Only a witness that is
        // certainly newer than that set proves that the joined log is complete.
        let complete = match inputs.erasure_witness {
            Some(w) => {
                let newer_than_lost = lost.is_none_or(|seq| {
                    let anchor = self.catalog.anchored_at(chain, seq).map(|a| a.anchor);
                    anchor.is_some_and(|a| {
                        inputs.erasure_witness_after_anchor.is_some_and(|w| w >= a)
                    })
                });
                log.check(&w)? && newer_than_lost
            }
            None => {
                self.require(Override::UnwitnessedErasureLog, refused)?;
                found && lost.is_none()
            }
        };
        if !complete {
            self.require(Override::IncompleteErasureLog, refused)?;
        }
        if !log.covers_since(since) {
            return Err(Refusal::ErasureLogInconsistent.into());
        }
        Ok(SignedLog { log, copies })
    }

    /// Verify and join the deletion list of the set and the Z-CORE replica.
    fn deletion_list(
        &self,
        from_set: Zeroizing<Vec<u8>>,
        inputs: &IntakeInputs<'_>,
    ) -> Result<(SignedLog<DeletionRef>, Option<u64>)> {
        let mut copies = vec![from_set];
        copies.extend(inputs.core_replica.map(|r| Zeroizing::new(r.to_vec())));
        let refused = Refusal::DeletionListUnavailable;
        let logs = copies
            .iter()
            .map(|c| inputs.deletion_list.verify(c).map_err(|_| refused.into()))
            .collect::<Result<Vec<_>>>()?;
        let log = MergedLog::merge(LogName::Deletion, logs)?;
        let reached = inputs.deletion_witness.map(|w| log.check(&w)).transpose()?;
        if inputs.core_replica.is_none() {
            // Implies that entries after the backup are lost.
            self.require(Override::NoDeletionListReplica, Refusal::ReplicaUnavailable)?;
        } else if reached.is_none() {
            self.require(Override::UnwitnessedDeletionList, refused)?;
        } else if reached == Some(false) {
            self.require(Override::IncompleteDeletionList, refused)?;
        }
        let missing = inputs
            .deletion_witness
            .map(|w| w.entries.saturating_sub(log.end()));
        Ok((SignedLog { log, copies }, missing))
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
        let wal = self.wal(plan.wal, core_day, inputs.keys)?;
        let oldest = vault.as_ref().map_or(core_day, |v| {
            core_day.min(Day(v.manifest.created_epoch_day))
        });
        let signed = self.erasure_log(inputs, oldest)?;
        let erased = signed.log.items();
        let holds = inputs.holds.current().ok();

        // Everything verified. From here on the target is quarantined until release.
        Self::quarantine(target)?;
        let (_, declared) = core.stream(store, target)?;
        for s in vault.iter().chain(&wal.sets) {
            s.stream(store, target)?;
        }
        target.finish_import()?;
        // Rows written by replayed WAL make the counts of the dump obsolete.
        if wal.sets.is_empty() && !target.row_counts_match(&declared)? {
            return Err(Error::Malformed("restored row counts"));
        }

        target.erase_cases(&erased)?;
        for c in &erased {
            if !target.is_erased(c)? {
                return Err(Refusal::ErasureNotEffective.into());
            }
        }
        target.keep_erasure_log(&signed.copies())?;
        if let Some(h) = signed.log.head()
            && !target.erasure_log_ends_at(&h)?
        {
            return Err(Refusal::LogNotKept.into());
        }

        let holds_as_of = holds.as_ref().map(|h| h.as_of);
        let fresh = holds_as_of == Some(self.env.today);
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
            wal_bundles: wal.sets.len(),
            wal_cut: wal.cut,
            wal_after_compromise: wal.after_compromise,
            erasures_applied: erased.len(),
            cases_without_key,
            holds_applied: held.len(),
            held_but_erased: all.len().saturating_sub(held.len()),
            holds_as_of,
            disposition_frozen: !fresh,
            overrides: self.overrides(),
        };
        audit.restore_performed(&RestoreEvent {
            scope: RestoreScope::Core,
            set: Some(report.core),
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
        let (signed, deletions_missing) = self.deletion_list(capture.single()?, inputs)?;
        if !signed.log.covers_since(Day(set.manifest.created_epoch_day)) {
            return Err(Refusal::DeletionListInconsistent.into());
        }
        let deleted = signed.log.items();

        Self::quarantine(target)?;
        set.stream(store, target)?;
        target.finish_import()?;
        target.apply_deletions(&deleted)?;
        for d in &deleted {
            if !target.is_deleted(d)? {
                return Err(Refusal::DeletionNotEffective.into());
            }
        }
        target.keep_deletion_list(&signed.copies())?;
        if let Some(h) = signed.log.head()
            && !target.deletion_list_ends_at(&h)?
        {
            return Err(Refusal::LogNotKept.into());
        }
        let report = IntakeReport {
            set: set.link.set_id,
            deletions_applied: deleted.len(),
            deletions_missing,
            overrides: self.overrides(),
        };
        audit.restore_performed(&RestoreEvent {
            scope: RestoreScope::Intake,
            set: Some(report.set),
            erasure_log_applied: false,
            intake_deletion_list_applied: true,
            overrides: report.overrides.clone(),
        })?;
        target.set_marker(Marker::Released)?;
        Ok((serving_permit(target)?, report))
    }

    /// Audit event of a restore without a service gate, written before the first item
    /// leaves the engine.
    fn announce(
        &self,
        scope: RestoreScope,
        set: &OpenSet,
        audit: &mut dyn RestoreAudit,
    ) -> Result<()> {
        audit.restore_performed(&RestoreEvent {
            scope,
            set: Some(set.link.set_id),
            erasure_log_applied: false,
            intake_deletion_list_applied: false,
            overrides: self.overrides(),
        })?;
        Ok(())
    }

    /// Restore the BS-SECRETS of one host. After a hostile compromise the onion keys are
    /// withheld: a new address must be generated instead (DR-004).
    pub fn restore_secrets(
        &self,
        host: ProducerRole,
        select: Select,
        hostile: bool,
        keys: &dyn DekUnwrapper,
        sink: &mut dyn ItemSink,
        audit: &mut dyn RestoreAudit,
    ) -> Result<SecretsReport> {
        let (set, _) = self.select(self.env.trust.secrets_of(host)?, select, keys)?;
        self.announce(RestoreScope::Secrets(host), &set, audit)?;
        let mut filter = Withhold::new(sink, hostile || self.env.compromised_since.is_some());
        set.stream(self.store.0, &mut filter)?;
        Ok(SecretsReport {
            set: set.link.set_id,
            onion_keys_withheld: filter.withheld,
            overrides: self.overrides(),
        })
    }

    /// Restore BS-CONFIG (no secrets, no service gate). Overrides are in the audit event.
    pub fn restore_config(
        &self,
        select: Select,
        keys: &dyn DekUnwrapper,
        sink: &mut dyn ItemSink,
        audit: &mut dyn RestoreAudit,
    ) -> Result<SetId> {
        let (set, _) = self.select(self.env.trust.for_type(SetType::Config)?, select, keys)?;
        self.announce(RestoreScope::Config, &set, audit)?;
        set.stream(self.store.0, sink)?;
        Ok(set.link.set_id)
    }
}
