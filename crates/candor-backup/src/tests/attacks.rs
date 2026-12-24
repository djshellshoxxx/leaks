// SPDX-License-Identifier: AGPL-3.0-or-later
//! Attacks on the store: truncation, reorder, rollback, dropped manifest, forged anchor,
//! replayed set. Each one is tried against a restore, not only against a parser.

use super::lab::*;
use crate::anchor::*;
use crate::error::*;
use crate::frame::tests::meta;
use crate::ids::*;
use crate::policy::*;
use crate::producer::*;
use crate::restore::*;
use crate::trust::*;

/// Three nights with one erasure between the second and the third.
fn three_nights() -> (Lab, Site, [Night; 3]) {
    let (mut lab, mut s) = (Lab::new(), site());
    let a = lab.night(DAY, 1, &s);
    let b = lab.night(Day(DAY.0 + 1), 2, &s);
    s.erase(2);
    let c = lab.night(Day(DAY.0 + 2), 3, &s);
    (lab, s, [a, b, c])
}

const TODAY: Day = Day(DAY.0 + 2);

/// The restore is refused for the given reason and the target was never touched.
#[track_caller]
fn refused(a: &Attempt, lab: &Lab, why: Refusal) {
    let mut t = Target::new();
    assert_eq!(a.core(&lab.store, &mut t).err(), Some(why.into()));
    assert_eq!(t.ops, 0, "verification comes before the first write");
    assert_eq!(t.marker, Marker::NeverRestored);
}

#[test]
fn intact_store_restores() {
    let (lab, s, n) = three_nights();
    let mut t = Target::new();
    let r = Attempt::new(&lab, &s, TODAY)
        .core(&lab.store, &mut t)
        .unwrap();
    assert_eq!((r.core, r.vault), (n[2].core, Some(n[2].vault)));
    assert!(t.readable(1) && !t.readable(2));
}

#[test]
fn truncation() {
    let (lab, s, n) = three_nights();
    let a = Attempt::new(&lab, &s, TODAY);
    for set in [n[2].core, n[2].vault] {
        for name in [
            ObjectName::Header(set),
            ObjectName::Manifest(set),
            ObjectName::Segment(set, 0),
            // The last segment is chaff; it is still part of the signed set.
            ObjectName::Segment(set, 3),
        ] {
            let mut gone = lab.clone();
            gone.store.remove(name);
            refused(&a, &gone, Refusal::IncompleteSet);
            let mut short = lab.clone();
            short.store.body(name).pop();
            refused(&a, &short, Refusal::ContentMismatch);
            let mut long = lab.clone();
            long.store.body(name).push(0);
            refused(&a, &long, Refusal::ContentMismatch);
            let mut flipped = lab.clone();
            flipped.store.body(name)[20] ^= 1;
            refused(&a, &flipped, Refusal::ContentMismatch);
        }
    }
}

#[test]
fn reordered_and_foreign_segments() {
    let (lab, s, n) = three_nights();
    let a = Attempt::new(&lab, &s, TODAY);
    for (from, to) in [
        (
            ObjectName::Segment(n[2].core, 0),
            ObjectName::Segment(n[2].core, 1),
        ),
        (
            ObjectName::Segment(n[1].core, 0),
            ObjectName::Segment(n[2].core, 0),
        ),
        (ObjectName::Header(n[1].core), ObjectName::Header(n[2].core)),
        (
            ObjectName::Manifest(n[1].core),
            ObjectName::Manifest(n[2].core),
        ),
    ] {
        let mut lab = lab.clone();
        let x = lab.store.body(from).clone();
        let y = core::mem::replace(lab.store.body(to), x);
        *lab.store.body(from) = y;
        refused(&a, &lab, Refusal::ContentMismatch);
    }
}

/// Reordering two whole sets: the commit records name set id and position.
#[test]
fn reordered_and_replayed_sets() {
    let (lab, s, n) = three_nights();
    // An old set is presented under the name of the newest one.
    let mut replay = lab.clone();
    for name in [
        ObjectName::Header,
        ObjectName::Manifest,
        ObjectName::Signature,
    ] {
        let old = replay.store.body(name(n[0].core)).clone();
        *replay.store.body(name(n[2].core)) = old;
    }
    refused(&Attempt::new(&lab, &s, TODAY), &replay, Refusal::MissingSet);
    let mut exact = Attempt::new(&lab, &s, TODAY);
    exact.plan.core = Select::Exact(n[2].core);
    refused(&exact, &replay, Refusal::ContentMismatch);

    // A copy under a fresh name does not become the newest set.
    let mut copy = lab.clone();
    let fresh = SetId::from_bytes([0xee; 16]);
    let body = copy.store.body(ObjectName::Signature(n[0].core)).clone();
    copy.store
        .plant(&ObjectName::Signature(fresh).to_string(), body);
    let r = Attempt::new(&lab, &s, TODAY).core(&copy.store, &mut Target::new());
    assert_eq!(r.unwrap().core, n[2].core);

    // A set of another chain cannot stand in for BS-CORE.
    let mut cross = Attempt::new(&lab, &s, TODAY);
    cross.plan.core = Select::Exact(n[2].log);
    refused(&cross, &lab, Refusal::WrongSetType);
}

/// "Latest" never silently falls back to an older set.
#[test]
fn dropped_anchored_set() {
    let (mut lab, s, n) = three_nights();
    lab.store.remove_set(n[2].core);
    refused(&Attempt::new(&lab, &s, TODAY), &lab, Refusal::MissingSet);
    // Choosing the older set on purpose works, and the erasure is still applied.
    let mut older = Attempt::new(&lab, &s, TODAY);
    older.plan.core = Select::Exact(n[1].core);
    let mut t = Target::new();
    older.core(&lab.store, &mut t).unwrap();
    assert!(t.readable(1) && !t.readable(2));
}

#[test]
fn dropped_manifest_in_the_unanchored_tail() {
    let (mut lab, s, _) = three_nights();
    let day = Day(DAY.0 + 2);
    let dump = vec![(meta(ItemKind::DatabaseDump, "case_db", 1), vec![1; 32])];
    let x = lab.backup(SetType::Core, day, 4, &dump);
    let y = lab.backup(SetType::Core, day, 5, &dump);
    let mut a = Attempt::new(&lab, &s, TODAY);
    a.plan.vault = VaultPlan::Lost;
    // Not anchored yet: refused without approval, allowed with it.
    refused(&a, &lab, Refusal::NotAnchored);
    a.approvals = vec![Override::UnanchoredSet(x)];
    refused(&a, &lab, Refusal::NotAnchored);
    a.approvals = vec![Override::UnanchoredSet(y)];
    let r = a.core(&lab.store, &mut Target::new()).unwrap();
    assert_eq!(r.overrides, [Override::UnanchoredSet(y)]);
    // The manifest before it disappears.
    lab.store.remove(ObjectName::Signature(x));
    refused(&a, &lab, Refusal::ChainBroken);
}

/// The whole store is put back to an earlier, perfectly valid state.
#[test]
fn rollback_of_the_store() {
    let (mut lab, mut s) = (Lab::new(), site());
    lab.night(DAY, 1, &s);
    let old = lab.clone();
    s.erase(2);
    lab.night(Day(DAY.0 + 1), 2, &s);
    let a = Attempt::new(&lab, &s, Day(DAY.0 + 1));
    refused(&a, &old, Refusal::AnchorRollback);
    // Without a witness the engine asks for two people instead of guessing.
    let mut blind = a.clone();
    blind.floor = AnchorFloor::Unwitnessed;
    refused(&blind, &old, Refusal::AnchorRollback);
    blind.approvals = vec![Override::UnwitnessedAnchors];
    // Even then the witnessed erasure log exposes the rollback.
    refused(&blind, &old, Refusal::ErasureLogUnavailable);
}

#[test]
fn forged_anchor() {
    let (lab, s, n) = three_nights();
    // Signed by a stolen producer key and by nobody.
    let mut store = lab.store.clone();
    let mut states = lab.anchors.clone();
    let core_key = signing_key(ProducerRole::Core);
    let mut forged = Lab::new();
    publish_anchor(
        &core_key,
        TODAY,
        [0; 32],
        &[],
        &mut forged.store,
        &mut states,
    )
    .unwrap();
    for (name, v) in &forged.store.objects {
        store.plant(name, v[0].body.clone());
    }
    store.plant("anchor/aaaaaaaaaaaaaaaaaaaaaaaaaa", vec![0; 300]);
    let a = Attempt::new(&lab, &s, TODAY);
    let r = a.core(&store, &mut Target::new()).unwrap();
    assert_eq!(r.core, n[2].core, "forged anchors are ignored");
    // As the witnessed head it proves nothing.
    let mut only_forged = a.clone();
    only_forged.floor = AnchorFloor::Witnessed(AnchorWitness {
        seq: states.0.next_seq - 1,
        hash: states.0.head,
    });
    let mut t = Target::new();
    let e = only_forged.core(&store, &mut t).err();
    assert_eq!(e, Some(Refusal::AnchorRollback.into()));
}

/// A stolen producer key can sign a replacement for a committed set, but the anchor
/// recorded the original.
#[test]
fn stolen_producer_key_cannot_replace_an_anchored_set() {
    let (mut lab, s, n) = three_nights();
    let p = producer(SetType::Core, signing_key(ProducerRole::Core));
    let old = lab.states[&SetType::Core].0.clone();
    let mut state = ChainState::genesis(chain_id(SetType::Core));
    state.next_seq = old.next_seq - 1;
    let mut states = MemChainState(state, false);
    let mut w = p
        .begin(facts(TODAY, 3), &mut lab.store, &mut states)
        .unwrap();
    w.begin_item(&meta(ItemKind::DatabaseDump, "case_db", 1))
        .unwrap();
    w.end_item().unwrap();
    let evil = w.finish().unwrap().link.set_id;
    // Next to the original: the original wins.
    let a = Attempt::new(&lab, &s, TODAY);
    assert_eq!(
        a.core(&lab.store, &mut Target::new()).unwrap().core,
        n[2].core
    );
    let mut exact = a.clone();
    exact.plan.core = Select::Exact(evil);
    refused(&exact, &lab, Refusal::AnchorMismatch);
    // Instead of the original: refused.
    lab.store.remove_set(n[2].core);
    refused(&a, &lab, Refusal::AnchorMismatch);
}

#[test]
fn forks_are_refused() {
    let (lab, s, _) = three_nights();
    // Two continuations of the tail, both signed by the real key.
    let dump = vec![(meta(ItemKind::DatabaseDump, "case_db", 1), vec![1; 32])];
    let (mut one, mut two) = (lab.clone(), lab.clone());
    one.backup(SetType::Core, TODAY, 4, &dump);
    two.backup(SetType::Core, TODAY, 5, &dump);
    for (k, v) in &two.store.objects {
        one.store.objects.entry(k.clone()).or_insert(v.clone());
    }
    refused(&Attempt::new(&lab, &s, TODAY), &one, Refusal::ChainFork);
    // Two anchors with one number.
    let (mut one, mut two) = (lab.clone(), lab.clone());
    one.anchor(TODAY);
    two.anchor(Day(TODAY.0 + 1));
    for (k, v) in &two.store.objects {
        one.store.objects.entry(k.clone()).or_insert(v.clone());
    }
    refused(
        &Attempt::new(&lab, &s, TODAY),
        &one,
        Refusal::AnchorChainBroken,
    );
}

#[test]
fn missing_anchor_breaks_the_sequence() {
    let (lab, s, _) = three_nights();
    let anchors: Vec<String> = lab
        .store
        .objects
        .keys()
        .filter(|k| k.starts_with("anchor/"))
        .cloned()
        .collect();
    assert_eq!(anchors.len(), 3);
    let mut errors = Vec::new();
    for a in anchors {
        let mut lab = lab.clone();
        lab.store.objects.remove(&a);
        let r = Attempt::new(&lab, &s, TODAY).core(&lab.store, &mut Target::new());
        errors.push(r.err());
    }
    // Oldest: allowed (it can expire). Middle: gap. Newest: below the witness.
    let count = |e: Option<Error>| errors.iter().filter(|x| **x == e).count();
    assert_eq!(count(None), 1);
    assert_eq!(count(Some(Refusal::AnchorChainBroken.into())), 1);
    assert_eq!(count(Some(Refusal::AnchorRollback.into())), 1);
}

/// BAK-027: the key comes from the pinned configuration, never from the set.
#[test]
fn unpinned_signing_key() {
    let (mut lab, s, _) = three_nights();
    let stranger = producer(
        SetType::Core,
        candor_core::sig::SigningKey::from_seed(&[123; 32]),
    );
    let states = lab.states.get_mut(&SetType::Core).unwrap();
    let mut w = stranger
        .begin(facts(TODAY, 3), &mut lab.store, states)
        .unwrap();
    w.begin_item(&meta(ItemKind::DatabaseDump, "case_db", 1))
        .unwrap();
    w.end_item().unwrap();
    let id = w.finish().unwrap().link.set_id;
    let mut a = Attempt::new(&lab, &s, TODAY);
    a.plan.core = Select::Exact(id);
    refused(&a, &lab, Refusal::BadSignature);
}

#[test]
fn trust_configuration_is_validated() {
    let k = |r| signing_key(r).verifying_key_bytes();
    let chain = |t, role, keys| PinnedChain {
        chain: chain_id(t),
        set_type: t,
        role,
        keys,
    };
    let core = chain(
        SetType::Core,
        ProducerRole::Core,
        vec![(0, k(ProducerRole::Core))],
    );
    let ok = |c: Vec<PinnedChain>| TrustStore::new(c, anchor_key().verifying_key_bytes()).is_ok();
    assert!(ok(vec![core.clone()]));
    assert!(!ok(vec![core.clone(), core.clone()]));
    let shared = chain(
        SetType::Intake,
        ProducerRole::Intake,
        vec![(0, k(ProducerRole::Core))],
    );
    assert!(!ok(vec![core.clone(), shared]), "zones do not share keys");
    let mut c = core.clone();
    c.keys = vec![(0, anchor_key().verifying_key_bytes())];
    assert!(!ok(vec![c]), "producer key is not the anchor key");
    for keys in [vec![], vec![(1, [1; 32])], vec![(0, [1; 32]), (0, [2; 32])]] {
        let mut c = core.clone();
        c.keys = keys;
        assert!(!ok(vec![c]));
    }
    let mut c = core;
    c.role = ProducerRole::Intake;
    assert!(!ok(vec![c]));
}

/// Yearly key rotation: each key is valid only from its first sequence number.
#[test]
fn signing_key_rotation() {
    let (mut lab, mut s) = (Lab::new(), site());
    lab.night(DAY, 1, &s);
    let new = candor_core::sig::SigningKey::from_seed(&[55; 32]);
    let new_pk = new.verifying_key_bytes();
    s.cases = vec![1];
    let p = producer(SetType::Core, new);
    let states = lab.states.get_mut(&SetType::Core).unwrap();
    let mut w = p.begin(facts(TODAY, 2), &mut lab.store, states).unwrap();
    w.begin_item(&meta(ItemKind::DatabaseDump, "case_db", 1))
        .unwrap();
    w.end_item().unwrap();
    let id = w.finish().unwrap().link.set_id;
    lab.anchor(TODAY);
    let old_pk = signing_key(ProducerRole::Core).verifying_key_bytes();
    for (from, good) in [(1, true), (2, false)] {
        let mut a = Attempt::new(&lab, &s, TODAY);
        a.plan.vault = VaultPlan::Lost;
        a.plan.core = Select::Exact(id);
        let chains = SetType::ALL.map(|t| PinnedChain {
            keys: if t == SetType::Core {
                vec![(0, old_pk), (from, new_pk)]
            } else {
                trust().for_type(t).unwrap().keys.clone()
            },
            ..trust().for_type(t).unwrap().clone()
        });
        a.trust = TrustStore::new(chains.to_vec(), anchor_key().verifying_key_bytes()).unwrap();
        assert_eq!(a.core(&lab.store, &mut Target::new()).is_ok(), good);
    }
}

/// An anchor crash loses no link and creates no second anchor number.
#[test]
fn anchor_crash() {
    let (mut lab, mut s, _) = three_nights();
    s.cases.push(9);
    lab.backup(SetType::Core, TODAY, 4, &vec![]);
    lab.store.fail_from = Some(0);
    let links = lab.states[&SetType::Core].0.unanchored.clone();
    let r = publish_anchor(
        &anchor_key(),
        TODAY,
        [1; 32],
        &links,
        &mut lab.store,
        &mut lab.anchors,
    );
    assert!(r.is_err());
    lab.store.fail_from = None;
    let w = lab.anchor(Day(TODAY.0 + 1));
    assert_eq!(w.seq, 4, "the interrupted anchor 3 was written first");
    let report = lab.rt0(Day(TODAY.0 + 1));
    assert_eq!(report.newest_anchor, Some((4, Day(TODAY.0 + 1))));
    // This site makes no WAL bundles; nothing else is wrong.
    let no_wal = crate::structural::Finding::NoRecentSet(SetType::CoreWal);
    assert_eq!(report.findings, [no_wal]);
    // A hole in the input is an error.
    let mut links = links;
    links[0].link.seq += 5;
    let r = publish_anchor(
        &anchor_key(),
        Day(TODAY.0 + 1),
        [1; 32],
        &links,
        &mut lab.store,
        &mut lab.anchors,
    );
    assert!(r.is_err());
}
