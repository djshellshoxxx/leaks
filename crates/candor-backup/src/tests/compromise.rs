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

fn log_items(erased: &[[u8; 32]], first: usize, through: Day) -> Items {
    let log = sign_pruned(erased, first, through);
    vec![(meta(ItemKind::ErasureLog, "erasure_log", 1), log)]
}

/// No compromise is declared and the witness lags: a newest BS-ERASELOG with an older
/// validly signed log must not hide the longer one in the set before.
#[test]
fn stale_newest_erasure_log_does_not_hide_a_longer_one() {
    let (mut lab, mut s) = (Lab::new(), site());
    s.erase(2);
    let old = s.witness();
    lab.night(DAY, 1, &s);
    s.erase(3);
    let full = lab.night(at(1), 2, &s);
    lab.backup(
        SetType::EraseLog,
        at(2),
        3,
        &log_items(&s.erased[..1], 0, DAY),
    );
    lab.anchor(at(2));
    let mut a = Attempt::new(&lab, &s, at(2));
    a.witness = Some(old);
    a.witness_after = None;
    a.plan.core = Select::Latest;
    let mut t = Target::new();
    let r = a.core(&lab.store, &mut t).unwrap();
    assert_eq!((r.erasures_applied, r.overrides.len()), (2, 0));
    assert!(!t.readable(3));
    assert_eq!(t.running, Some(s.witness()));

    // The same with the longest log two sets back and the one between them lost.
    let mut gap = lab.clone();
    let lost = gap.backup(SetType::EraseLog, at(2), 4, &log_items(&s.erased, 0, DAY));
    gap.backup(
        SetType::EraseLog,
        at(2),
        5,
        &log_items(&s.erased[..1], 0, DAY),
    );
    gap.anchor(at(2));
    a.floor = gap.floor();
    gap.store.remove_set(lost);
    let why = Some(Refusal::ErasureLogUnavailable.into());
    assert_eq!(a.core(&gap.store, &mut Target::new()).err(), why);

    // An unreadable set below a complete newest one stays harmless.
    let mut fine = lab.clone();
    fine.backup(SetType::EraseLog, at(2), 4, &log_items(&s.erased, 0, DAY));
    fine.anchor(at(2));
    a.floor = fine.floor();
    fine.store.remove_set(full.log);
    a.core(&fine.store, &mut Target::new()).unwrap();
}

/// Two validly signed histories in the store: refused, whichever is newer or longer.
#[test]
fn diverging_erasure_logs_are_refused() {
    let (mut lab, mut s) = (Lab::new(), site());
    s.erase(2);
    lab.night(DAY, 1, &s);
    let mut other = site();
    other.erase(3);
    other.erase(1);
    lab.night(at(1), 2, &other);
    let mut a = Attempt::new(&lab, &other, at(1));
    a.approvals = vec![Override::IncompleteErasureLog];
    let mut t = Target::new();
    let why = Some(Refusal::ErasureLogInconsistent.into());
    assert_eq!(a.core(&lab.store, &mut t).err(), why);
    assert_eq!(t.ops, 0);
}

/// An old log that ends before the newest one starts was pruned away; the hole between
/// them is no contradiction.
#[test]
fn pruned_newest_log_does_not_need_the_older_ones() {
    let (mut lab, mut s) = (Lab::new(), site());
    s.erase(2);
    lab.night(DAY, 1, &s);
    s.erase(3);
    s.erased.push([44; 32]);
    let run = |lab: &mut Lab, first| {
        let dump = vec![(meta(ItemKind::DatabaseDump, "case_db", 1), vec![1; 32])];
        lab.backup(SetType::Core, at(5), 2, &dump);
        lab.backup(
            SetType::EraseLog,
            at(5),
            2,
            &log_items(&s.erased, first, at(4)),
        );
        lab.anchor(at(5));
        let mut a = Attempt::new(lab, &s, at(5));
        a.plan.vault = VaultPlan::Lost;
        a.core(&lab.store, &mut Target::new()).unwrap()
    };
    assert_eq!(run(&mut lab.clone(), 2).erasures_applied, 1);
    assert_eq!(run(&mut lab, 1).erasures_applied, 3);
}

/// A bundle dated one day back passes the anchor slack. It must not end the walk while
/// older bundles belong to the replay.
#[test]
fn backdated_wal_inside_the_slack_is_not_silent() {
    let wal = |n: u8| vec![(meta(ItemKind::WalSegment, "w", 1), vec![n; 32])];
    let (mut lab, s) = (Lab::new(), site());
    // Honest bundles from before the core set, committed after the anchor of that day.
    lab.anchor(at(4));
    lab.backup(SetType::CoreWal, at(4), 0, &wal(19));
    lab.backup(SetType::CoreWal, at(4), 0, &wal(20));
    lab.night(at(5), 1, &s);
    let honest = lab.backup(SetType::CoreWal, at(5), 0, &wal(21));
    lab.anchor(at(5));
    let mut a = Attempt::new(&lab, &s, at(5));
    a.plan.wal = WalPlan::All;
    let r = a.core(&lab.store, &mut Target::new()).unwrap();
    assert_eq!((r.wal_bundles, r.wal_cut), (1, false));

    lab.states.get_mut(&SetType::CoreWal).unwrap().0.last_day = at(4);
    lab.backup(SetType::CoreWal, at(4), 0, &wal(EVIL));
    lab.backup(SetType::CoreWal, at(5), 0, &wal(22));
    lab.anchor(at(5));
    a.floor = lab.floor();
    let mut t = Target::new();
    let wrong = Some(Refusal::WrongDay.into());
    assert_eq!(a.core(&lab.store, &mut t).err(), wrong);
    assert_eq!(t.ops, 0);
    a.plan.wal = WalPlan::UpToGap;
    let r = a.core(&lab.store, &mut t).unwrap();
    assert_eq!((r.wal_bundles, r.wal_cut), (1, true));
    assert!(t.rows.contains(&case(21)));
    assert!(!t.rows.contains(&case(EVIL)) && !t.rows.contains(&case(22)));

    // The hidden bundle is gone as well: nobody can tell its day.
    lab.store.remove_set(honest);
    let r = a.core(&lab.store, &mut Target::new()).unwrap();
    assert_eq!((r.wal_bundles, r.wal_cut), (0, true));
    a.plan.wal = WalPlan::All;
    let gap = Some(Refusal::WalGap.into());
    assert_eq!(a.core(&lab.store, &mut Target::new()).err(), gap);
}

/// A set that an anchor left out for days can never be restored. Anchoring lists it, so
/// that its chain goes on, and says so.
#[test]
fn late_link_is_reported_when_it_is_anchored() {
    let (mut lab, s) = (Lab::new(), site());
    lab.night(DAY, 1, &s);
    let unrestorable = |lab: &Lab| lab.anchors.0.unrestorable.clone();
    // Committed before midnight, anchored after the anchor of the next day: fine.
    let ok = lab.unanchored_night(at(1), 2, &s);
    let kept = lab.states.clone();
    lab.states = Lab::new().states;
    lab.anchor(at(2));
    lab.states = kept.clone();
    let mut slack = lab.clone();
    slack.anchor(at(3));
    assert_eq!(unrestorable(&slack), []);
    let mut a = Attempt::new(&slack, &s, at(3));
    a.plan.core = Select::Exact(ok.core);
    a.core(&slack.store, &mut Target::new()).unwrap();

    // One more anchor without it, and it is too late.
    lab.states = Lab::new().states;
    lab.anchor(at(3));
    lab.states = kept;
    let before = lab.clone();
    lab.anchor(at(4));
    let late = unrestorable(&lab);
    assert_eq!(late.len(), 4);
    for id in [ok.core, ok.vault, ok.log, ok.intake] {
        assert!(late.contains(&id));
    }
    let mut a = Attempt::new(&lab, &s, at(4));
    a.approvals = vec![Override::UnanchoredSet(ok.core)];
    let wrong = Some(Refusal::WrongDay.into());
    assert_eq!(a.core(&lab.store, &mut Target::new()).err(), wrong);
    // The chain goes on, a new set works and the warning is not repeated.
    let new = lab.night(at(4), 3, &s);
    assert_eq!(unrestorable(&lab), []);
    let a = Attempt::new(&lab, &s, at(4));
    let r = a.core(&lab.store, &mut Target::new()).unwrap();
    assert_eq!(r.core, new.core);

    // A crash between signing and storing does not lose the warning.
    let mut lab = before;
    let links: Vec<_> = lab
        .states
        .values()
        .flat_map(|s| s.0.unanchored.clone())
        .collect();
    let publish = |lab: &mut Lab| {
        let (store, state) = (&mut lab.store, &mut lab.anchors);
        crate::anchor::publish_anchor(&anchor_key(), at(4), [7; 32], &links, store, state)
    };
    lab.store.fail_from = Some(0);
    assert!(publish(&mut lab).is_err());
    lab.store.fail_from = None;
    assert_eq!(publish(&mut lab).unwrap().unrestorable.len(), 4);
}

/// A set dated after its anchor is refused by every restore as well.
#[test]
fn set_dated_after_its_anchor_is_reported() {
    let (mut lab, s) = (Lab::new(), site());
    let n = lab.unanchored_night(at(1), 1, &s);
    lab.anchor(DAY);
    assert!(lab.anchors.0.unrestorable.contains(&n.core));
    let e = Attempt::new(&lab, &s, at(1)).core(&lab.store, &mut Target::new());
    assert_eq!(e.err(), Some(Refusal::WrongDay.into()));
}
