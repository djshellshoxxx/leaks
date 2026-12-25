// SPDX-License-Identifier: AGPL-3.0-or-later
//! Format, padding, key separation and producer crash tests.

use super::lab::*;
use crate::error::*;
use crate::frame::tests::{Collect, meta};
use crate::ids::*;
use crate::open::OpenSet;
use crate::policy::*;
use crate::producer::*;
use crate::recipient::*;
use crate::store::*;
use crate::structural::Finding;
use candor_core::Suite;
use candor_core::kem::KemKeyPair;

fn dump(len: usize) -> Items {
    vec![(meta(ItemKind::DatabaseDump, "case_db", 1), vec![0x5a; len])]
}

/// BAK-001: nothing that leaves the host is readable, and the store sees neither the set
/// type nor a date. BAK-010: only random or numeric names.
#[test]
fn store_sees_only_ciphertext_and_random_names() {
    let mut lab = Lab::new();
    let canary = b"CANARY-source-account-CANARY";
    let body = canary.repeat(40);
    let items = vec![(meta(ItemKind::Table, "source_account", 40), body)];
    lab.backup(SetType::Intake, DAY, 1, &items);
    for (name, v) in &lab.store.objects {
        assert!(ObjectName::parse(name).is_some());
        for needle in [&canary[..], b"BS-INTAKE", b"source_account", b"17.2"] {
            assert!(!v[0].body.windows(needle.len()).any(|w| w == needle));
        }
    }
}

#[test]
fn every_set_type_round_trips() {
    use ItemKind as K;
    let mut lab = Lab::on(StoreTier::Offline);
    for (t, kind, name) in [
        (SetType::Core, K::AuditStore, "audit"),
        (SetType::CoreWal, K::WalSegment, "w1"),
        (SetType::Intake, K::Table, "intake_meta"),
        (SetType::Erasure, K::VaultExport, "keys"),
        (SetType::Secrets, K::Secret, "vmk_escrow"),
        (SetType::Config, K::ConfigFile, "candor-site.toml"),
        (SetType::EraseLog, K::ErasureLog, "erasure_log"),
    ] {
        // Sizes around the segment and chunk limits, including empty.
        let items: Items = [0usize, 1, 4000, 4064, 4065, 9000]
            .iter()
            .map(|n| (meta(kind, name, 2), vec![3; *n]))
            .collect();
        let set = lab.try_backup(t, DAY, 1, &items).unwrap();
        let trust = trust();
        let keys = backup_key(t.key_class()).1;
        let pinned = trust.for_type(t).unwrap();
        let open = OpenSet::open(&lab.store, GEO, pinned, set.link, &keys).unwrap();
        let mut c = Collect::default();
        open.verify(&lab.store).unwrap();
        open.stream(&lab.store, &mut c).unwrap();
        let got: Items = c.0.into_iter().map(|(m, b, _)| (m, b)).collect();
        assert_eq!(got, items);
    }
}

/// BAK-011, IMP-RM5-012: equal object sizes, a size class per set, and no influence of
/// content or key bytes on the size.
#[test]
fn sizes_reveal_only_the_class() {
    let shape = |items: &Items, t| {
        let mut lab = Lab::new();
        let n = lab.try_backup(t, DAY, 1, items).unwrap().segments;
        let segs = lab
            .store
            .objects
            .iter()
            .filter(|(k, _)| k.contains("/seg/"));
        assert!(segs.clone().all(|(_, v)| v[0].body.len() == 4096));
        assert_eq!(segs.count(), n as usize);
        let mut sizes: Vec<usize> = lab
            .store
            .objects
            .values()
            .map(|v| v[0].body.len())
            .collect();
        sizes.sort_unstable();
        sizes
    };
    let zeros = shape(&dump(9000), SetType::Core);
    let mut random = vec![0u8; 9000];
    candor_core::fill_random(&mut random).unwrap();
    let r = vec![(meta(ItemKind::DatabaseDump, "case_db", 1), random)];
    assert_eq!(zeros, shape(&r, SetType::Core), "independent of content");
    assert_eq!(zeros, shape(&dump(10), SetType::Core), "minimum class");
    // Idle and busy WAL intervals look the same within a class, and an idle interval
    // still produces a bundle.
    let wal = |n| vec![(meta(ItemKind::WalSegment, "w", 1), vec![1; n])];
    assert_eq!(
        shape(&vec![], SetType::CoreWal),
        shape(&wal(3000), SetType::CoreWal)
    );
    assert_eq!(shape(&dump(4096 * 9), SetType::Core).len(), 12 + 3);
}

/// Chaff is not recognisable: no public object says which segments are padding.
#[test]
fn chaff_is_random_and_unlisted() {
    let mut lab = Lab::new();
    let id = lab.backup(SetType::Core, DAY, 1, &dump(10));
    for i in 0..4 {
        let b = lab.store.body(ObjectName::Segment(id, i));
        let distinct: std::collections::BTreeSet<u8> = b.iter().copied().collect();
        assert!(distinct.len() > 200);
    }
}

/// BAK-002, BAK-003.
#[test]
fn keys_are_separated() {
    let (data, data_sk) = backup_key(KeyClass::Data);
    let (secrets, secrets_sk) = backup_key(KeyClass::Secrets);
    check_key_separation(&data, &secrets).unwrap();
    let kp = KemKeyPair::derive(Suite::CandorStd1, &[8; 32]).unwrap();
    let same = |c| BackupRecipient::from_bytes(c, &kp.public.to_bytes()).unwrap();
    assert_ne!(same(KeyClass::Data).id(), same(KeyClass::Secrets).id());
    assert!(check_key_separation(&same(KeyClass::Data), &same(KeyClass::Secrets)).is_err());
    assert!(check_key_separation(&secrets, &data).is_err());

    let mut lab = Lab::new();
    let set = lab.try_backup(SetType::Core, DAY, 1, &dump(5)).unwrap();
    let trust = trust();
    let pinned = trust.for_type(SetType::Core).unwrap();
    let open = |k: &OfflineBackupKey| OpenSet::open(&lab.store, GEO, pinned, set.link, k).err();
    assert_eq!(open(&data_sk), None);
    assert_eq!(open(&secrets_sk), Some(Refusal::WrongKeyClass.into()));
    let other = OfflineBackupKey::new(KeyClass::Data, kp.private);
    assert_eq!(open(&other), Some(Refusal::WrongKeyClass.into()));

    // A producer cannot be configured with the wrong class or role.
    let mk = |t, role, r| {
        let k = signing_key(ProducerRole::Core);
        Producer::new(chain_id(t), t, role, k, r, RetentionPolicy::default()).err()
    };
    assert!(mk(SetType::Core, ProducerRole::Core, vec![secrets]).is_some());
    assert!(mk(SetType::Core, ProducerRole::Core, vec![]).is_some());
    assert!(mk(SetType::Core, ProducerRole::Intake, vec![data]).is_some());
}

/// BAK-004.
#[test]
fn secrets_never_go_online() {
    let items = vec![(meta(ItemKind::OnionKey, "source", 1), vec![1; 64])];
    let mut online = Lab::new();
    assert!(online.try_backup(SetType::Secrets, DAY, 1, &items).is_err());
    assert!(online.store.objects.is_empty());
    let mut offline = Lab::on(StoreTier::Offline);
    offline.backup(SetType::Secrets, DAY, 1, &items);
}

/// BAK-028, BAK-031: a caller that ignores the refusal still cannot commit the set.
#[test]
fn forbidden_content_is_never_committed() {
    for (t, kind, name) in [
        (SetType::Core, ItemKind::VaultExport, "keys"),
        (SetType::Core, ItemKind::Table, "ekv_record"),
        (SetType::Intake, ItemKind::Table, "envelope"),
        (SetType::Intake, ItemKind::Blob, "e1"),
        (SetType::Core, ItemKind::Blob, "../../etc/passwd"),
    ] {
        let mut lab = Lab::new();
        let p = producer(t, signing_key(ProducerRole::Core));
        let states = lab.states.get_mut(&t).unwrap();
        let mut w = p.begin(facts(DAY, 1), &mut lab.store, states).unwrap();
        assert!(w.begin_item(&meta(kind, name, 1)).is_err());
        assert!(w.finish().is_err());
        assert!(!lab.store.objects.keys().any(|k| k.ends_with(".sig")));
    }
}

#[test]
fn chain_state_and_clock_are_checked() {
    let mut lab = Lab::new();
    lab.backup(SetType::Core, DAY, 1, &dump(1));
    let back = lab.try_backup(SetType::Core, Day(DAY.0 - 1), 1, &dump(1));
    assert!(back.is_err());
    let other = ChainState::genesis(ChainId::from_bytes([200; 16]));
    lab.states
        .insert(SetType::Core, MemChainState(other, false));
    assert!(lab.try_backup(SetType::Core, DAY, 1, &dump(1)).is_err());
}

/// A producer crash at every possible write. The next run continues the same chain, and
/// nothing half-written is accepted.
#[test]
fn producer_crash_at_every_write() {
    let mut base = Lab::new();
    base.backup(SetType::Core, DAY, 1, &dump(5000));
    let start = base.store.puts;
    let mut whole = base.clone();
    whole.backup(SetType::Core, DAY, 2, &dump(5000));
    let writes = whole.store.puts - start;
    assert_eq!(writes, 4 + 3);
    for k in 0..writes {
        let mut lab = base.clone();
        lab.store.fail_from = Some(start + k);
        assert!(lab.try_backup(SetType::Core, DAY, 2, &dump(5000)).is_err());
        lab.store.fail_from = None;
        let committed = lab.states[&SetType::Core].0.pending.is_some();
        assert_eq!(committed, k + 1 == writes);
        lab.backup(SetType::Core, DAY, 3, &dump(10));
        // The repaired set is anchored too, although its writer never returned.
        lab.anchor(DAY);
        let n = lab.store.objects.keys().filter(|k| k.ends_with(".sig"));
        assert_eq!(n.count(), if committed { 3 } else { 2 });
        let trust = trust();
        let c = crate::catalog::Catalog::load(&lab.store, &trust, lab.floor()).unwrap();
        let newest = c.newest_first(chain_id(SetType::Core)).unwrap();
        let sets: Vec<_> = newest.map(|(_, r)| r.unwrap().1).collect();
        assert_eq!(sets.len(), if committed { 3 } else { 2 });
        assert!(
            sets.iter()
                .all(|c| *c == crate::catalog::Coverage::Anchored)
        );
    }
}

/// The state store fails: no commit record is written, so the chain cannot fork.
#[test]
fn no_commit_without_durable_state() {
    let mut lab = Lab::new();
    lab.states.get_mut(&SetType::Core).unwrap().1 = true;
    assert!(lab.try_backup(SetType::Core, DAY, 1, &dump(1)).is_err());
    assert!(!lab.store.objects.keys().any(|k| k.ends_with(".sig")));
}

/// The real geometry. Slow without optimisation; the README has the command.
#[test]
#[ignore = "writes and reads 256 MiB; run optimised"]
fn v1_geometry_end_to_end() {
    use crate::padding::Geometry;
    let mut p = producer(SetType::Core, signing_key(ProducerRole::Core));
    p.geometry = Geometry::V1;
    let mut lab = Lab::new();
    let states = lab.states.get_mut(&SetType::Core).unwrap();
    let mut w = p.begin(facts(DAY, 1), &mut lab.store, states).unwrap();
    let body: Vec<u8> = (0..70_000_000u32).map(|i| i as u8).collect();
    w.begin_item(&meta(ItemKind::Blob, "b", 1)).unwrap();
    w.write(&body).unwrap();
    w.end_item().unwrap();
    let set = w.finish().unwrap();
    assert_eq!(set.segments, 4);
    lab.anchor(DAY);
    let trust = trust();
    let pinned = trust.for_type(SetType::Core).unwrap();
    let keys = backup_key(KeyClass::Data).1;
    let open = OpenSet::open(&lab.store, Geometry::V1, pinned, set.link, &keys).unwrap();
    let mut c = Collect::default();
    open.stream(&lab.store, &mut c).unwrap();
    assert!(c.0[0].1 == body);
    // The production entry points use this geometry and no other.
    let report = crate::structural::StructuralCheck {
        trust: &trust,
        floor: lab.floor(),
        retention: RetentionPolicy::default(),
        today: DAY,
    }
    .run(&lab.store)
    .unwrap();
    assert_eq!(report.sets_ok, 1);
    assert!(
        !report
            .findings
            .iter()
            .any(|f| matches!(f, Finding::BadSet(..)))
    );
}
