// SPDX-License-Identifier: AGPL-3.0-or-later
//! A stolen producer key and a wrong day in the manifest: only the anchors decide whether
//! a set is older than the compromise (19 §9, DR-005).

use super::lab::*;
use crate::error::*;
use crate::frame::tests::meta;
use crate::ids::*;
use crate::policy::*;
use crate::restore::*;

const EVIL: u8 = 66;
const NEWER: Option<Error> = Some(Error::Refused(Refusal::AfterCompromise));

fn at(d: u32) -> Day {
    Day(DAY.0 + d)
}

fn evil_site() -> Site {
    let mut s = site();
    s.cases.push(EVIL);
    s
}

/// Honest night 0, empty anchors on days 3 and 4, then sets of the attacker that claim
/// `claimed` and are anchored on day 5.
fn backdated(claimed: u32) -> (Lab, Site, [Night; 2]) {
    let (mut lab, s) = (Lab::new(), site());
    let honest = lab.night(DAY, 1, &s);
    lab.anchor(at(3));
    lab.anchor(at(4));
    let e = evil_site();
    let evil = lab.unanchored_night(at(claimed), 1, &e);
    lab.anchor(at(5));
    (lab, s, [honest, evil])
}

#[test]
fn backdated_set_is_refused() {
    let (lab, s, [honest, evil]) = backdated(2);
    let mut a = Attempt::new(&lab, &s, at(5));
    a.t0 = Some(at(3));
    let wrong = Some(Refusal::WrongDay.into());
    for select in [Select::Latest, Select::Exact(evil.core)] {
        a.plan.core = select;
        for t0 in [None, Some(at(3))] {
            a.t0 = t0;
            let mut t = Target::new();
            assert_eq!(a.core(&lab.store, &mut t).err(), wrong);
            assert_eq!(t.ops, 0);
        }
    }
    a.plan.core = Select::LatestBeforeCompromise;
    let mut t = Target::new();
    let r = a.core(&lab.store, &mut t).unwrap();
    assert_eq!((r.core, r.vault), (honest.core, Some(honest.vault)));
    assert!(t.readable(1) && !t.rows.contains(&case(EVIL)));
}

/// The claimed day fits the anchors, but the anchors do not prove it.
#[test]
fn day_inside_the_window_is_no_proof() {
    let (mut lab, s) = (Lab::new(), site());
    let honest = lab.night(DAY, 1, &s);
    lab.anchor(at(2));
    let evil = lab.unanchored_night(at(2), 9, &evil_site());
    lab.anchor(at(3));
    let mut a = Attempt::new(&lab, &s, at(3));
    a.t0 = Some(at(3));
    for select in [Select::Latest, Select::Exact(evil.core)] {
        a.plan.core = select;
        assert_eq!(a.core(&lab.store, &mut Target::new()).err(), NEWER);
    }
    // Vault and intake follow the same rule.
    a.plan.core = Select::LatestBeforeCompromise;
    a.plan.vault = VaultPlan::Set(Select::Latest);
    assert_eq!(a.core(&lab.store, &mut Target::new()).err(), NEWER);
    assert_eq!(a.intake(&lab.store, &mut Target::new()).err(), NEWER);
    a.plan.vault = VaultPlan::Paired;
    let r = a.core(&lab.store, &mut Target::new()).unwrap();
    assert_eq!(r.core, honest.core);
    // Two people can still decide otherwise, and it is on record.
    a.plan.core = Select::Exact(evil.core);
    a.approvals = vec![Override::PostCompromiseSet(evil.core)];
    assert_eq!(a.core(&lab.store, &mut Target::new()).err(), NEWER);
    a.approvals.push(Override::PostCompromiseSet(evil.vault));
    let r = a.core(&lab.store, &mut Target::new()).unwrap();
    assert_eq!(r.overrides.len(), 2);
}

/// A set in the unanchored tail may have been made today.
#[test]
fn tail_counts_as_after_the_compromise() {
    let (mut lab, s) = (Lab::new(), site());
    lab.night(DAY, 1, &s);
    let evil = lab.unanchored_night(at(1), 2, &evil_site());
    let mut a = Attempt::new(&lab, &s, at(2));
    a.t0 = Some(at(2));
    a.approvals = vec![
        Override::UnanchoredSet(evil.core),
        Override::UnanchoredSet(evil.vault),
    ];
    assert_eq!(a.core(&lab.store, &mut Target::new()).err(), NEWER);
    a.t0 = None;
    a.core(&lab.store, &mut Target::new()).unwrap();
}

/// A second vault set with the day and run id of the real pair neither replaces nor hides
/// the real one.
#[test]
fn evil_vault_twin() {
    let (mut lab, s) = (Lab::new(), site());
    let honest = lab.night(DAY, 1, &s);
    let keys = vec![(meta(ItemKind::VaultExport, "keys", 1), vec![EVIL; 32])];
    let twin = lab.backup(SetType::Erasure, DAY, 1, &keys);
    lab.anchor(at(1));
    let mut a = Attempt::new(&lab, &s, at(1));
    a.t0 = Some(at(1));
    a.plan.core = Select::LatestBeforeCompromise;
    let r = a.core(&lab.store, &mut Target::new()).unwrap();
    assert_eq!(r.vault, Some(honest.vault));
    a.approvals = vec![Override::PostCompromiseSet(twin)];
    let r = a.core(&lab.store, &mut Target::new()).unwrap();
    assert_eq!(r.vault, Some(twin));
    assert_eq!(r.overrides, [Override::PostCompromiseSet(twin)]);
    // Only the twin is left.
    a.approvals.clear();
    lab.store.remove_set(honest.vault);
    assert_eq!(a.core(&lab.store, &mut Target::new()).err(), NEWER);
}

#[test]
fn backdated_wal_is_not_replayed() {
    let (mut lab, s) = (Lab::new(), site());
    let wal = |n: u8| vec![(meta(ItemKind::WalSegment, "w", 1), vec![n; 32])];
    lab.night(DAY, 1, &s);
    lab.backup(SetType::CoreWal, at(1), 0, &wal(21));
    lab.anchor(at(1));
    lab.backup(SetType::CoreWal, at(1), 0, &wal(EVIL));
    lab.anchor(at(2));
    let mut a = Attempt::new(&lab, &s, at(2));
    a.t0 = Some(at(2));
    a.plan.core = Select::LatestBeforeCompromise;
    a.plan.wal = WalPlan::All;
    let mut t = Target::new();
    let r = a.core(&lab.store, &mut t).unwrap();
    assert_eq!((r.wal_bundles, r.wal_after_compromise), (1, 1));
    assert!(t.rows.contains(&case(21)) && !t.rows.contains(&case(EVIL)));

    // A day before the core set would end the replay early without a word.
    let (mut lab, s) = (Lab::new(), site());
    lab.night(at(5), 1, &s);
    lab.backup(SetType::CoreWal, at(6), 0, &wal(21));
    lab.anchor(at(6));
    lab.backup(SetType::CoreWal, at(6), 0, &wal(22));
    lab.anchor(at(8));
    lab.states.get_mut(&SetType::CoreWal).unwrap().0.last_day = DAY;
    lab.backup(SetType::CoreWal, DAY, 0, &wal(EVIL));
    lab.anchor(at(9));
    let mut a = Attempt::new(&lab, &s, at(9));
    a.plan.wal = WalPlan::All;
    let e = a.core(&lab.store, &mut Target::new()).err();
    assert_eq!(e, Some(Refusal::WrongDay.into()));
}

/// After T0 the attacker can publish a BS-ERASELOG that carries an old, validly signed
/// log. The one from before T0 is read as well.
#[test]
fn old_erasure_log_in_a_new_set() {
    let (mut lab, mut s) = (Lab::new(), site());
    lab.night(DAY, 1, &s);
    s.erase(2);
    let old = s.witness();
    s.erase(3);
    lab.night(at(1), 2, &s);
    let short = vec![(
        meta(ItemKind::ErasureLog, "erasure_log", 1),
        sign_list(&s.erased[..1]),
    )];
    lab.backup(SetType::EraseLog, at(2), 3, &short);
    lab.anchor(at(2));
    let mut a = Attempt::new(&lab, &s, at(2));
    a.t0 = Some(at(2));
    a.plan.core = Select::LatestBeforeCompromise;
    a.witness = Some(old);
    let mut t = Target::new();
    let r = a.core(&lab.store, &mut t).unwrap();
    assert_eq!(r.erasures_applied, 2);
    assert!(!t.readable(3));
}

/// Set begun before midnight, committed after the anchor of the new day.
#[test]
fn set_across_an_anchor_is_accepted() {
    for (day, good) in [(1, true), (0, false)] {
        let (mut lab, s) = (Lab::new(), site());
        lab.anchor(DAY);
        lab.anchor(at(2));
        lab.unanchored_night(at(day), 1, &s);
        lab.anchor(at(3));
        let e = Attempt::new(&lab, &s, at(3)).core(&lab.store, &mut Target::new());
        assert_eq!(e.is_ok(), good);
    }
    // Nothing is known about the time before the first anchor.
    let (mut lab, s) = (Lab::new(), site());
    lab.unanchored_night(DAY, 1, &s);
    lab.anchor(at(5));
    let r = Attempt::new(&lab, &s, at(5)).core(&lab.store, &mut Target::new());
    assert!(r.is_ok());
}
