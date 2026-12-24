// SPDX-License-Identifier: AGPL-3.0-or-later
//! Restore engine: ordering, erasure log, deletion list, holds, compromise day, crash.

use super::lab::*;
use crate::error::*;
use crate::frame::tests::{Collect, meta};
use crate::ids::*;
use crate::logs::LogWitness;
use crate::policy::*;
use crate::restore::*;
use crate::store::*;

fn at(d: u32) -> Day {
    Day(DAY.0 + d)
}

/// Night 0, then case 2 is erased, then night 1.
fn erased_after_backup() -> (Lab, Site, [Night; 2]) {
    let (mut lab, mut s) = (Lab::new(), site());
    let a = lab.night(DAY, 1, &s);
    s.erase(2);
    let b = lab.night(at(1), 2, &s);
    (lab, s, [a, b])
}

/// ST-108, ST-158, BAK-033: old core set and old vault set still hold the erased case; it
/// stays unreadable, and the log is applied before release.
#[test]
fn rt1_erased_case_stays_erased() {
    let (lab, s, n) = erased_after_backup();
    let mut a = Attempt::new(&lab, &s, at(1));
    a.plan.core = Select::Exact(n[0].core);
    let (mut t, mut audit) = (Target::new(), Audit::default());
    let r = a.core_audited(&lab.store, &mut t, &mut audit).unwrap();
    assert_eq!((r.vault, r.vault_paired), (Some(n[0].vault), true));
    assert!(t.readable(1) && t.readable(3) && !t.readable(2));
    assert!(!t.keys.contains(&case(2)), "vault key destroyed as well");
    assert_eq!(r.erasures_applied, 1);
    assert_eq!(r.cases_without_key, []);
    let pos = |x| t.log.iter().position(|l| *l == x).unwrap();
    assert!(pos("import") < pos("erase") && pos("erase") < pos("released"));
    assert_eq!(audit.events.len(), 1);
    assert!(audit.events[0].erasure_log_applied);
}

/// ST-158 and ST-108: truncated, forged, reordered, contradicting or missing erasure log.
#[test]
fn erasure_log_must_be_complete() {
    let (mut lab, mut s, _) = erased_after_backup();
    s.erase(3);
    let full = sign_list(&s.erased);
    let why = Some(Refusal::ErasureLogUnavailable.into());
    // The stored log ends one entry before the witnessed head.
    let a = Attempt::new(&lab, &s, at(1));
    let mut t = Target::new();
    assert_eq!(a.core(&lab.store, &mut t).err(), why);
    assert_eq!(t.ops, 0);
    // The running vault still has the newest log.
    let mut with_copy = a.clone();
    with_copy.other_logs = vec![full.clone()];
    with_copy.core(&lab.store, &mut t).unwrap();
    assert!(t.readable(1) && !t.readable(3));
    // Tampered copies stop the restore.
    let mut reordered = full.clone();
    let (x, y) = reordered[LIST_HEAD..].split_at_mut(96);
    x.swap_with_slice(y);
    for bad in [reordered, full[..full.len() - 1].to_vec(), Vec::new()] {
        let mut b = with_copy.clone();
        b.other_logs = vec![full.clone(), bad];
        assert_eq!(b.core(&lab.store, &mut Target::new()).err(), why);
    }
    // A validly signed log with another history contradicts the stored one.
    let mut fork = a.clone();
    fork.other_logs = vec![sign_list(&[[9; 32]])];
    assert_eq!(
        fork.core(&lab.store, &mut Target::new()).err(),
        Some(Refusal::ErasureLogInconsistent.into())
    );
    // No witness: two people must agree.
    let mut blind = a.clone();
    blind.witness = None;
    assert_eq!(blind.core(&lab.store, &mut Target::new()).err(), why);
    blind.approvals = vec![Override::UnwitnessedErasureLog];
    let r = blind.core(&lab.store, &mut Target::new()).unwrap();
    assert_eq!(r.overrides, [Override::UnwitnessedErasureLog]);
    // No log at all: no override exists.
    let chain = lab.states[&SetType::EraseLog].0.chain;
    let c = crate::catalog::Catalog::load(&lab.store, &trust(), lab.floor()).unwrap();
    let logs: Vec<SetId> = c
        .links()
        .filter(|l| l.chain == chain)
        .map(|l| l.set_id)
        .collect();
    for id in logs {
        lab.store.remove_set(id);
    }
    blind.approvals = vec![
        Override::UnwitnessedErasureLog,
        Override::IncompleteErasureLog,
    ];
    assert_eq!(blind.core(&lab.store, &mut Target::new()).err(), why);
}

/// The newest BS-ERASELOG set is gone. An older one is used only if the witness proves
/// that it is complete, or with approval.
#[test]
fn lost_newest_erasure_log_set() {
    let (mut lab, s, _) = erased_after_backup();
    let last = lab.night(at(2), 3, &s);
    lab.store.remove_set(last.log);
    let mut a = Attempt::new(&lab, &s, at(2));
    a.core(&lab.store, &mut Target::new()).unwrap();
    a.witness = None;
    a.approvals = vec![Override::UnwitnessedErasureLog];
    let why = Some(Refusal::ErasureLogUnavailable.into());
    assert_eq!(a.core(&lab.store, &mut Target::new()).err(), why);
    a.approvals.push(Override::IncompleteErasureLog);
    a.core(&lab.store, &mut Target::new()).unwrap();
}

/// The engine does not take the target's word: an erase that did nothing blocks release.
#[test]
fn ineffective_erasure_blocks_release() {
    let (lab, s, n) = erased_after_backup();
    let mut a = Attempt::new(&lab, &s, at(1));
    a.plan.core = Select::Exact(n[0].core);
    let mut t = Target::new();
    t.ignore_erasure = true;
    let why = Some(Refusal::ErasureNotEffective.into());
    assert_eq!(a.core(&lab.store, &mut t).err(), why);
    assert_eq!(t.marker, Marker::InProgress);
    assert!(serving_permit(&t).is_err());
}

/// Legal holds survive a restore from a set that predates them.
#[test]
fn legal_holds_survive() {
    let (lab, s, n) = erased_after_backup();
    let mut a = Attempt::new(&lab, &s, at(1));
    a.plan.core = Select::Exact(n[0].core);
    a.holds = holds(at(1), &[1, 2]);
    let mut t = Target::new();
    let r = a.core(&lab.store, &mut t).unwrap();
    assert!(t.holds.contains(&case(1)));
    assert!(!r.disposition_frozen && !t.frozen);
    // Case 2 was erased before the hold list was read: it stays erased and is reported.
    assert_eq!((r.holds_applied, r.held_but_erased), (1, 1));
    assert!(!t.readable(2));
    // Holds unknown or older than the core set: automatic disposal stops.
    for h in [Holds(None), holds(Day(DAY.0 - 1), &[1])] {
        let mut b = a.clone();
        b.holds = h;
        let mut t = Target::new();
        assert!(b.core(&lab.store, &mut t).unwrap().disposition_frozen && t.frozen);
    }
    let mut t = Target::new();
    t.ignore_holds = true;
    let why = Some(Refusal::HoldNotEffective.into());
    assert_eq!(a.core(&lab.store, &mut t).err(), why);
    assert!(serving_permit(&t).is_err());
}

/// Crash at every mutating step of a core restore: the gate stays closed, and running the
/// restore again gives the same result as an undisturbed one.
#[test]
fn crash_at_every_step_core() {
    let (lab, s, n) = erased_after_backup();
    let mut a = Attempt::new(&lab, &s, at(1));
    a.plan.core = Select::Exact(n[0].core);
    a.holds = holds(at(1), &[1]);
    let mut clean = Target::new();
    a.core(&lab.store, &mut clean).unwrap();
    assert!(clean.ops > 10);
    for k in 0..clean.ops {
        let mut t = Target::new();
        t.fail_at = Some(k);
        assert!(a.core(&lab.store, &mut t).is_err());
        assert_ne!(t.marker, Marker::Released);
        if k > 0 {
            assert!(serving_permit(&t).is_err());
        } else {
            assert!(t.rows.is_empty() && t.staged.is_empty());
        }
        t.fail_at = None;
        a.core(&lab.store, &mut t).unwrap();
        assert!(serving_permit(&t).is_ok());
        assert_eq!(
            (&t.rows, &t.keys, &t.holds),
            (&clean.rows, &clean.keys, &clean.holds)
        );
    }
}

#[test]
fn crash_at_every_step_intake() {
    let (mut lab, mut s) = (Lab::new(), site());
    lab.night(DAY, 1, &s);
    s.delete_account(12);
    let a = Attempt::new(&lab, &s, at(1));
    let mut clean = Target::new();
    a.intake(&lab.store, &mut clean).unwrap();
    for k in 1..clean.ops {
        let mut t = Target::new();
        t.fail_at = Some(k);
        assert!(a.intake(&lab.store, &mut t).is_err());
        assert!(serving_permit(&t).is_err());
        t.fail_at = None;
        a.intake(&lab.store, &mut t).unwrap();
        assert_eq!(t.rows, clean.rows);
    }
}

/// AUD-018: no audit event, no release.
#[test]
fn audit_failure_blocks_release() {
    let (lab, s, _) = erased_after_backup();
    let mut audit = Audit {
        broken: true,
        ..Audit::default()
    };
    let mut t = Target::new();
    let r = Attempt::new(&lab, &s, at(1)).core_audited(&lab.store, &mut t, &mut audit);
    assert!(r.is_err());
    assert!(serving_permit(&t).is_err());
}

/// A restore never runs over a live store, restored or not.
#[test]
fn live_target_is_not_overwritten() {
    let (lab, s, _) = erased_after_backup();
    let a = Attempt::new(&lab, &s, at(1));
    let mut t = Target::new();
    a.core(&lab.store, &mut t).unwrap();
    let mut live = Target::new();
    live.rows.insert(case(42));
    for t in [&mut t, &mut live] {
        let before = (t.rows.clone(), t.marker);
        let why = Some(Refusal::TargetNotEmpty.into());
        assert_eq!(a.core(&lab.store, t).err(), why);
        assert_eq!((t.rows.clone(), t.marker), before);
    }
}

#[test]
fn row_counts_are_compared() {
    let (lab, s, _) = erased_after_backup();
    let mut t = Target::new();
    t.counts_ok = false;
    assert!(
        Attempt::new(&lab, &s, at(1))
            .core(&lab.store, &mut t)
            .is_err()
    );
    assert!(serving_permit(&t).is_err());
}

/// ST-174, BAK-036: an account deleted after the backup does not come back.
#[test]
fn intake_deletions_are_applied() {
    let (mut lab, mut s) = (Lab::new(), site());
    s.delete_account(11);
    lab.night(DAY, 1, &s);
    s.accounts.push(13);
    let n = lab.night(at(1), 2, &s);
    s.delete_account(12);
    let a = Attempt::new(&lab, &s, at(1));
    let mut t = Target::new();
    let r = a.intake(&lab.store, &mut t).unwrap();
    assert_eq!((r.set, r.deletions_applied), (n.intake, 2));
    assert_eq!(t.rows, [case(13)].into());

    let refused = |a: &Attempt, why: Refusal| {
        let mut t = Target::new();
        assert_eq!(a.intake(&lab.store, &mut t).err(), Some(why.into()));
        assert_eq!(t.ops, 0);
    };
    // Withheld, truncated inside an entry, reordered, contradicting replica.
    let mut b = a.clone();
    b.replica = None;
    refused(&b, Refusal::ReplicaUnavailable);
    let good = sign_list(&s.deleted);
    b.replica = Some(good[..good.len() - 1].to_vec());
    refused(&b, Refusal::DeletionListUnavailable);
    let mut swapped = good.clone();
    let (x, y) = swapped[LIST_HEAD..].split_at_mut(96);
    x.swap_with_slice(y);
    b.replica = Some(swapped);
    refused(&b, Refusal::DeletionListUnavailable);
    b.replica = Some(sign_list(&[[99; 32]]));
    refused(&b, Refusal::DeletionListInconsistent);
    // Replica lost: allowed only with dual approval, with the copy from the set.
    b.replica = None;
    b.approvals = vec![Override::NoDeletionListReplica];
    let r = b.intake(&lab.store, &mut Target::new()).unwrap();
    assert_eq!(r.deletions_applied, 1);
    assert_eq!(r.overrides, [Override::NoDeletionListReplica]);

    let mut t = Target::new();
    t.ignore_erasure = true;
    let why = Some(Refusal::DeletionNotEffective.into());
    assert_eq!(a.intake(&lab.store, &mut t).err(), why);
    assert!(serving_permit(&t).is_err());
}

/// A BS-INTAKE without a deletion list cannot be restored.
#[test]
fn intake_set_without_list() {
    let (mut lab, s) = (Lab::new(), site());
    let items: Items = s
        .intake_items()
        .into_iter()
        .filter(|i| i.0.name != "deletion_list")
        .collect();
    lab.backup(SetType::Intake, DAY, 1, &items);
    lab.anchor(DAY);
    let mut t = Target::new();
    assert!(
        Attempt::new(&lab, &s, DAY)
            .intake(&lab.store, &mut t)
            .is_err()
    );
    assert_eq!(t.ops, 0);
}

/// DR-005, DR-012, DR-P4.
#[test]
fn sets_after_the_compromise_need_two_people() {
    let (lab, s, n) = erased_after_backup();
    let mut a = Attempt::new(&lab, &s, at(1));
    a.t0 = Some(at(1));
    let why = Some(Refusal::AfterCompromise.into());
    assert_eq!(a.core(&lab.store, &mut Target::new()).err(), why);
    // The newest set before T0; the newer erasure log is still applied.
    a.plan.core = Select::LatestBeforeCompromise;
    let mut t = Target::new();
    let r = a.core(&lab.store, &mut t).unwrap();
    assert_eq!(r.core, n[0].core);
    assert!(!t.readable(2));
    // Vault from after T0: only with approval for exactly this set.
    a.plan.vault = VaultPlan::Set(Select::Latest);
    assert_eq!(a.core(&lab.store, &mut Target::new()).err(), why);
    a.approvals = vec![Override::PostCompromiseSet(n[1].core)];
    assert_eq!(a.core(&lab.store, &mut Target::new()).err(), why);
    a.approvals = vec![Override::PostCompromiseSet(n[1].vault)];
    let r = a.core(&lab.store, &mut Target::new()).unwrap();
    assert!(!r.vault_paired, "BAK-030: the mismatch is reported");
    a.t0 = Some(DAY);
    a.plan.vault = VaultPlan::Paired;
    let none = Some(Refusal::NoMatchingSet.into());
    assert_eq!(a.core(&lab.store, &mut Target::new()).err(), none);
}

#[test]
fn dual_approval_needs_two_people() {
    let one = ApproverId([1; 16]);
    assert!(DualApproval::new(Override::UnwitnessedAnchors, one, one).is_err());
}

/// RT-5, BAK-030, DB-036: vault lost or too old. Missing keys are reported, erased cases
/// are not among them.
#[test]
fn rt5_vault_loss() {
    let (mut lab, s, n) = erased_after_backup();
    let mut a = Attempt::new(&lab, &s, at(1));
    a.plan.core = Select::Exact(n[0].core);
    a.plan.vault = VaultPlan::Lost;
    let mut t = Target::new();
    let r = a.core(&lab.store, &mut t).unwrap();
    assert_eq!(r.cases_without_key, [case(1), case(3)]);
    assert!(!t.rows.contains(&case(2)));

    // The paired vault set is not in the store: no silent substitute.
    a.plan.vault = VaultPlan::Paired;
    lab.store.remove_set(n[0].vault);
    let none = Some(Refusal::NoMatchingSet.into());
    assert_eq!(a.core(&lab.store, &mut Target::new()).err(), none);

    // A vault set lives 14 days, also on a disk that kept it for longer.
    a.plan.vault = VaultPlan::Set(Select::Exact(n[1].vault));
    a.holds = holds(at(15), &[]);
    a.today = at(15);
    a.core(&lab.store, &mut Target::new()).unwrap();
    a.today = at(16);
    let why = Some(Refusal::Expired.into());
    assert_eq!(a.core(&lab.store, &mut Target::new()).err(), why);
}

/// Two runs on one day: the run id decides which vault set belongs to the core set.
#[test]
fn vault_pairing_on_one_day() {
    let (mut lab, s) = (Lab::new(), site());
    let first = lab.night(DAY, 1, &s);
    let second = lab.night(DAY, 2, &s);
    for n in [first, second] {
        let mut a = Attempt::new(&lab, &s, DAY);
        a.plan.core = Select::Exact(n.core);
        let r = a.core(&lab.store, &mut Target::new()).unwrap();
        assert_eq!(r.vault, Some(n.vault));
    }
}

/// WAL after the core set is replayed in order, up to T0, and a gap is not hidden. The
/// erasure log also covers rows that only the WAL brings back.
#[test]
fn wal_replay() {
    let (mut lab, mut s) = (Lab::new(), site());
    let wal = |n: u8| vec![(meta(ItemKind::WalSegment, "w", 1), vec![n; 32])];
    lab.backup(SetType::CoreWal, DAY, 0, &wal(20));
    let night = lab.night(at(1), 1, &s);
    let ids: Vec<SetId> = (1u8..4)
        .map(|d| {
            let id = lab.backup(SetType::CoreWal, at(d.into()), 0, &wal(20 + d));
            lab.anchor(at(d.into()));
            id
        })
        .collect();
    s.erased.push([22; 32]);
    let mut a = Attempt::new(&lab, &s, at(3));
    a.other_logs = vec![sign_list(&s.erased)];
    a.plan.wal = WalPlan::All;
    let replayed = |t: &Target| -> Vec<u8> {
        let w = t.staged.iter().filter(|i| i.0.kind == ItemKind::WalSegment);
        w.map(|i| i.1[0]).collect()
    };
    let mut t = Target::new();
    let r = a.core(&lab.store, &mut t).unwrap();
    assert_eq!((r.core, r.wal_bundles, r.wal_cut), (night.core, 3, false));
    assert_eq!(replayed(&t), [21, 22, 23]);
    assert!(!t.rows.contains(&case(22)), "erased after WAL replay");

    let mut b = a.clone();
    b.t0 = Some(at(3));
    let mut t = Target::new();
    b.core(&lab.store, &mut t).unwrap();
    assert_eq!(replayed(&t), [21, 22]);

    let mut gap = lab.clone();
    gap.store.remove_set(ids[1]);
    let why = Some(Refusal::WalGap.into());
    assert_eq!(a.core(&gap.store, &mut Target::new()).err(), why);
    a.plan.wal = WalPlan::UpToGap;
    let mut t = Target::new();
    let r = a.core(&gap.store, &mut t).unwrap();
    assert!(r.wal_cut);
    assert_eq!(replayed(&t), [21]);
}

/// RT-3, DR-004: after a hostile compromise no onion key leaves the engine.
#[test]
fn rt3_secrets() {
    let mut lab = Lab::on(StoreTier::Offline);
    let items = vec![
        (meta(ItemKind::OnionKey, "source", 1), vec![0xaa; 64]),
        (meta(ItemKind::Secret, "vmk_escrow", 1), vec![0xbb; 32]),
    ];
    lab.backup(SetType::Secrets, DAY, 1, &items);
    lab.anchor(DAY);
    let run = |t0, hostile| {
        let mut a = Attempt::new(&lab, &site(), DAY);
        a.t0 = t0;
        let e = a.engine(&lab.store).unwrap();
        let mut c = Collect::default();
        let keys = backup_key(KeyClass::Secrets).1;
        let r = e
            .restore_secrets(
                ProducerRole::Core,
                Select::Latest,
                hostile,
                &keys,
                &mut c,
                &mut Audit::default(),
            )
            .unwrap();
        (r.onion_keys_withheld, c.0)
    };
    let (withheld, got) = run(None, false);
    assert_eq!((withheld, got.len()), (0, 2));
    // A declared compromise day implies hostile, even if the caller forgot to say so.
    for (withheld, got) in [run(None, true), run(Some(at(1)), false)] {
        assert_eq!(withheld, 1);
        assert_eq!(got.len(), 1);
        assert!(got.iter().all(|i| i.1 != [0xaa; 64]));
    }
    // The data key does not open it.
    let a = Attempt::new(&lab, &site(), DAY);
    let e = a.engine(&lab.store).unwrap();
    let data = backup_key(KeyClass::Data).1;
    let r = e.restore_secrets(
        ProducerRole::Core,
        Select::Latest,
        false,
        &data,
        &mut Collect::default(),
        &mut Audit::default(),
    );
    assert_eq!(r.err(), Some(Refusal::WrongKeyClass.into()));
}

#[test]
fn config_restore_and_empty_witness() {
    let mut lab = Lab::new();
    let items = vec![(
        meta(ItemKind::ConfigFile, "candor-site.toml", 1),
        b"x = 1".to_vec(),
    )];
    let id = lab.backup(SetType::Config, DAY, 1, &items);
    let s = site();
    lab.night(DAY, 1, &s);
    let mut a = Attempt::new(&lab, &s, DAY);
    // A fresh install has erased nothing yet.
    a.witness = Some(LogWitness {
        entries: 0,
        head: [0; 32],
    });
    a.core(&lab.store, &mut Target::new()).unwrap();
    let e = a.engine(&lab.store).unwrap();
    let mut c = Collect::default();
    let keys = backup_key(KeyClass::Data).1;
    let mut audit = Audit::default();
    let r = e.restore_config(Select::Latest, &keys, &mut c, &mut audit);
    assert_eq!(r, Ok(id));
    assert_eq!(audit.events[0].scope, RestoreScope::Config);
    assert_eq!(c.0[0].1, b"x = 1");
}

/// A witness older than the lost newest BS-ERASELOG proves nothing about that set: the
/// erasures of the last night would come back unnoticed.
#[test]
fn lagging_witness_does_not_hide_a_lost_erasure_log() {
    let (mut lab, mut s, _) = erased_after_backup();
    let old = s.witness();
    s.erase(3);
    let newest = lab.night(at(2), 3, &s);
    let mut a = Attempt::new(&lab, &s, at(2));
    a.witness = Some(old);
    a.witness_after = Some(1);
    // The stored log is longer than the witnessed one: fine.
    let r = a.core(&lab.store, &mut Target::new()).unwrap();
    assert_eq!((r.erasures_applied, r.overrides.len()), (2, 0));
    let mut damaged = lab.clone();
    damaged.store.body(ObjectName::Header(newest.log))[20] ^= 1;
    lab.store.remove_set(newest.log);
    let why = Some(Refusal::ErasureLogUnavailable.into());
    for store in [&lab.store, &damaged.store] {
        for after in [Some(1), None] {
            let mut b = a.clone();
            b.witness_after = after;
            let mut t = Target::new();
            assert_eq!(b.core(store, &mut t).err(), why);
            assert_eq!(t.ops, 0);
            b.approvals = vec![Override::IncompleteErasureLog];
            let r = b.core(store, &mut t).unwrap();
            assert_eq!(r.overrides, [Override::IncompleteErasureLog]);
        }
    }
    // A witness of another history is not a matter of approval.
    a.witness = Some(witness(&[[9; 32]]));
    a.approvals = vec![Override::IncompleteErasureLog];
    let fork = Some(Refusal::ErasureLogInconsistent.into());
    assert_eq!(a.core(&lab.store, &mut Target::new()).err(), fork);
}

/// ST-174: a replica cut between two entries, or an old one, verifies entry by entry.
#[test]
fn deletion_list_cut_at_an_entry_boundary() {
    let (mut lab, mut s) = (Lab::new(), site());
    lab.night(DAY, 1, &s);
    s.delete_account(11);
    s.delete_account(12);
    let a = Attempt::new(&lab, &s, at(1));
    let full = sign_list(&s.deleted);
    let why = Some(Refusal::DeletionListUnavailable.into());
    for cut in [1, 2] {
        let mut b = a.clone();
        b.replica = Some(full[..full.len() - cut * 96].to_vec());
        let mut t = Target::new();
        assert_eq!(b.intake(&lab.store, &mut t).err(), why);
        assert_eq!(t.ops, 0);
        b.approvals = vec![Override::IncompleteDeletionList];
        let r = b.intake(&lab.store, &mut t).unwrap();
        assert_eq!(r.deletions_missing, Some(cut as u64));
        assert_eq!(r.overrides, [Override::IncompleteDeletionList]);
        // Nobody could tell without a witness, so two people must accept that.
        b.approvals.clear();
        b.deletion_witness = None;
        assert_eq!(b.intake(&lab.store, &mut Target::new()).err(), why);
        b.approvals = vec![Override::UnwitnessedDeletionList];
        let r = b.intake(&lab.store, &mut Target::new()).unwrap();
        assert_eq!(r.deletions_missing, None);
        assert_eq!(r.overrides, [Override::UnwitnessedDeletionList]);
    }
    let r = a.intake(&lab.store, &mut Target::new()).unwrap();
    assert_eq!((r.deletions_applied, r.deletions_missing), (2, Some(0)));
}

/// A hold list as old as the backup does not know the holds placed since then.
#[test]
fn old_hold_list_stops_disposal() {
    let (lab, s, n) = erased_after_backup();
    let mut a = Attempt::new(&lab, &s, at(10));
    a.plan.core = Select::Exact(n[0].core);
    for (day, frozen) in [(0, true), (9, true), (10, false), (11, true)] {
        a.holds = holds(at(day), &[1]);
        let mut t = Target::new();
        let r = a.core(&lab.store, &mut t).unwrap();
        assert_eq!((r.disposition_frozen, t.frozen), (frozen, frozen));
        assert_eq!(r.holds_as_of, Some(at(day)));
        assert!(t.holds.contains(&case(1)));
    }
}

/// The restored store continues the joined log, not the older one from the set.
#[test]
fn target_keeps_the_joined_logs() {
    let (mut lab, mut s) = (Lab::new(), site());
    s.erase(2);
    lab.night(DAY, 1, &s);
    s.erase(3);
    s.delete_account(12);
    let mut a = Attempt::new(&lab, &s, at(1));
    a.other_logs = vec![sign_list(&s.erased)];
    let (mut core, mut intake) = (Target::new(), Target::new());
    a.core(&lab.store, &mut core).unwrap();
    a.intake(&lab.store, &mut intake).unwrap();
    assert_eq!(core.running, Some(s.witness()));
    assert_eq!(intake.running, Some(witness(&s.deleted)));
    let why = Some(Refusal::LogNotKept.into());
    let mut t = Target::new();
    t.ignore_log = true;
    assert_eq!(a.core(&lab.store, &mut t).err(), why);
    assert!(serving_permit(&t).is_err());
    let mut t = Target::new();
    t.ignore_log = true;
    assert_eq!(a.intake(&lab.store, &mut t).err(), why);
    assert!(serving_permit(&t).is_err());
}

/// BAK-036: a store that was never restored opens only as an approved first install.
#[test]
fn unrestored_store_needs_a_first_install() {
    let scope = RestoreScope::Intake;
    let good = approve(Override::FirstInstall(scope));
    let mut t = Target::new();
    let never = Some(Refusal::NeverOpened.into());
    assert_eq!(serving_permit(&t).err(), never);
    let mut audit = Audit::default();
    for bad in [
        Override::FirstInstall(RestoreScope::Core),
        Override::NoDeletionListReplica,
    ] {
        let r = first_install(scope, &mut t, &approve(bad), &mut audit);
        assert_eq!(r.err(), never);
    }
    audit.broken = true;
    assert!(first_install(scope, &mut t, &good, &mut audit).is_err());
    assert!(serving_permit(&t).is_err());
    audit.broken = false;
    first_install(scope, &mut t, &good, &mut audit).unwrap();
    assert!(serving_permit(&t).is_ok());
    assert_eq!(audit.events.len(), 1);
    assert_eq!(audit.events[0].overrides, [Override::FirstInstall(scope)]);
    // Neither a second time nor over data or an interrupted restore.
    let mut data = Target::new();
    data.rows.insert(case(1));
    let mut half = Target::new();
    half.marker = Marker::InProgress;
    for mut t in [t, data, half] {
        let r = first_install(scope, &mut t, &good, &mut audit);
        assert_eq!(r.err(), Some(Refusal::TargetNotEmpty.into()));
    }
}

/// 19 §11: no audit event, no secret; overrides are recorded.
#[test]
fn secrets_and_config_are_audited() {
    let mut lab = Lab::on(StoreTier::Offline);
    let key = vec![(meta(ItemKind::OnionKey, "source", 1), vec![0xaa; 64])];
    lab.anchor(DAY);
    let id = lab.backup(SetType::Secrets, DAY, 1, &key);
    let conf = vec![(meta(ItemKind::ConfigFile, "a.toml", 1), vec![1])];
    lab.backup(SetType::Config, DAY, 1, &conf);
    lab.anchor(DAY);
    let tail = lab.backup(SetType::Secrets, DAY, 2, &key);
    let mut a = Attempt::new(&lab, &site(), DAY);
    a.approvals = vec![Override::UnanchoredSet(tail)];
    let e = a.engine(&lab.store).unwrap();
    let keys = backup_key(KeyClass::Secrets).1;
    let role = ProducerRole::Core;
    let run = |s, audit: &mut Audit| {
        let mut c = Collect::default();
        let r = e.restore_secrets(role, s, false, &keys, &mut c, audit);
        (r, c.0.len())
    };
    let mut audit = Audit {
        broken: true,
        ..Audit::default()
    };
    let (r, items) = run(Select::Exact(id), &mut audit);
    assert!(r.is_err());
    assert_eq!(items, 0, "no key leaves without an event");
    let mut c = Collect::default();
    let data = backup_key(KeyClass::Data).1;
    let r = e.restore_config(Select::Latest, &data, &mut c, &mut audit);
    assert!(r.is_err() && c.0.is_empty());
    audit.broken = false;
    let (r, items) = run(Select::Latest, &mut audit);
    assert_eq!(items, 1);
    assert_eq!(r.unwrap().overrides, [Override::UnanchoredSet(tail)]);
    let ev = &audit.events[0];
    assert_eq!(
        (ev.scope, ev.set),
        (RestoreScope::Secrets(role), Some(tail))
    );
    assert_eq!(ev.overrides, [Override::UnanchoredSet(tail)]);
}
