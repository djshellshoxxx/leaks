// SPDX-License-Identifier: AGPL-3.0-or-later
//! RT-0: every anomaly of 19 §7 leads to a finding, an intact store to none.

use super::lab::*;
use crate::error::*;
use crate::frame::tests::meta;
use crate::ids::*;
use crate::policy::*;
use crate::store::*;
use crate::structural::Finding;

fn wal(n: usize) -> Items {
    vec![(meta(ItemKind::WalSegment, "w", 1), vec![1; n])]
}

/// Fourteen nights, seen on day `DAY + 13`.
fn fortnight() -> (Lab, Vec<Night>) {
    let (mut lab, s) = (Lab::new(), site());
    let nights = (0..14)
        .map(|d| {
            let day = Day(DAY.0 + d);
            lab.backup(SetType::CoreWal, day, 0, &wal(10));
            lab.night(day, d as u8, &s)
        })
        .collect();
    (lab, nights)
}
const TODAY: Day = Day(DAY.0 + 13);

#[test]
fn rt0_intact_store() {
    let (lab, _) = fortnight();
    let r = lab.rt0(TODAY);
    assert_eq!(r.findings, []);
    assert_eq!(r.sets_ok, 14 * 5);
    assert_eq!(r.newest_anchor, Some((13, TODAY)));
}

#[test]
fn rt0_missing_set_and_expiry() {
    let (lab, n) = fortnight();
    let mut gone = lab.clone();
    gone.store.remove_set(n[5].core);
    let chain = chain_id(SetType::Core);
    assert_eq!(
        gone.rt0(TODAY).findings,
        [Finding::MissingSet { chain, seq: 5 }]
    );
    // The lifecycle rule removed vault, WAL and intake sets after 14 days: no alarm.
    let mut later = lab.clone();
    later.night(Day(DAY.0 + 14), 14, &site());
    later.backup(SetType::CoreWal, Day(DAY.0 + 14), 0, &wal(1));
    later.night(Day(DAY.0 + 15), 15, &site());
    let today = Day(DAY.0 + 16);
    later
        .store
        .objects
        .retain(|_, v| v[0].lock.unwrap().retain_until >= today);
    assert_eq!(later.rt0(today).findings, []);
}

#[test]
fn rt0_planted_and_damaged_objects() {
    let (mut lab, n) = fortnight();
    let s = &mut lab.store;
    s.plant("set/readme.txt", vec![1]);
    let rogue = SetId::from_bytes([0xdd; 16]);
    s.plant(&ObjectName::Segment(rogue, 0).to_string(), vec![1; 4096]);
    let extra = ObjectName::Segment(n[3].core, 7);
    s.plant(&extra.to_string(), vec![1; 4096]);
    s.plant("anchor/aaaaaaaaaaaaaaaaaaaaaaaaaa", vec![0; 300]);
    let over = ObjectName::Header(n[4].core);
    s.plant(&over.to_string(), vec![0; 10]);
    s.body(ObjectName::Segment(n[6].intake, 2))[9] ^= 1;
    s.body(ObjectName::Signature(n[13].log))[150] ^= 1;
    let f = lab.rt0(TODAY).findings;
    for want in [
        Finding::UnexpectedObject("set/readme.txt".into()),
        Finding::UncommittedSet(rogue),
        Finding::ExtraObject(extra),
        Finding::ForgedAnchor,
        Finding::Overwritten(over),
        Finding::BadSet(n[6].intake, Refusal::ContentMismatch.into()),
        Finding::BadSet(n[13].log, Refusal::BadSignature.into()),
        Finding::MissingSet {
            chain: chain_id(SetType::EraseLog),
            seq: 13,
        },
    ] {
        assert!(f.contains(&want));
    }
}

#[test]
fn rt0_retention_locks() {
    let (lab, n) = fortnight();
    let name = ObjectName::Segment(n[9].vault, 1);
    let set = |days: Option<u32>, compliance| {
        let mut lab = lab.clone();
        lab.store.objects.get_mut(&name.to_string()).unwrap()[0].lock = days.map(|d| ObjectLock {
            retain_until: Day(DAY.0 + 9 + d),
            compliance,
        });
        lab.rt0(TODAY).findings
    };
    assert_eq!(set(Some(14), true), []);
    assert_eq!(set(None, true), [Finding::RetentionTooShort(name)]);
    assert_eq!(set(Some(14), false), [Finding::RetentionTooShort(name)]);
    assert_eq!(set(Some(5), true), [Finding::RetentionTooShort(name)]);
    // BAK-020, BAK-028: nobody may keep the vault copy longer, a legal hold included.
    assert_eq!(set(Some(15), true), [Finding::RetentionTooLong(name)]);
    // Still present after the lock ended.
    let mut late = lab.clone();
    for d in 14..18 {
        late.backup(SetType::CoreWal, Day(DAY.0 + d), 0, &wal(1));
        late.night(Day(DAY.0 + d), 1, &site());
    }
    let f = late.rt0(Day(DAY.0 + 17)).findings;
    assert!(f.contains(&Finding::Overdue(ObjectName::Header(n[0].vault))));
    assert!(
        !f.iter()
            .any(|x| matches!(x, Finding::Overdue(o) if o.set_id() == Some(n[0].core)))
    );
}

#[test]
fn rt0_silence_rollback_and_size_jump() {
    let (lab, _) = fortnight();
    let f = lab.rt0(Day(TODAY.0 + 3)).findings;
    assert!(f.contains(&Finding::StaleAnchor));
    assert!(f.contains(&Finding::NoRecentSet(SetType::Core)));
    assert!(!f.contains(&Finding::NoRecentSet(SetType::Config)));

    let mut newer = lab.clone();
    newer.anchor(TODAY);
    newer.store = lab.store.clone();
    let f = newer.rt0(TODAY).findings;
    assert_eq!(f, [Finding::AnchorsRefused(Refusal::AnchorRollback)]);

    // BAK-025: two or more classes in one step.
    for (len, jump) in [(4064 * 4, false), (4064 * 6, true)] {
        let mut lab = lab.clone();
        let big = vec![(meta(ItemKind::Blob, "b", 1), vec![1; len])];
        let id = lab.backup(SetType::Core, TODAY, 1, &big);
        let f = lab.rt0(TODAY).findings;
        assert_eq!(f.contains(&Finding::SizeJump(id)), jump);
    }
}

/// BAK-004: a BS-SECRETS set that somebody copied to the online store.
#[test]
fn rt0_secrets_online() {
    let mut off = Lab::on(StoreTier::Offline);
    let id = off.backup(
        SetType::Secrets,
        DAY,
        1,
        &vec![(meta(ItemKind::OnionKey, "source", 1), vec![1; 64])],
    );
    off.anchor(DAY);
    assert!(off.rt0(DAY).findings.contains(&Finding::SecretsOnline(id)));
}

/// 19 §7: anchors must be there, and locked, for the whole anchor retention.
#[test]
fn rt0_anchor_loss_and_short_anchor_locks() {
    let (lab, n) = fortnight();
    let mut anchors: Vec<(Day, String)> = lab
        .store
        .objects
        .iter()
        .filter(|(k, _)| k.starts_with("anchor/"))
        .map(|(k, v)| (v[0].lock.unwrap().retain_until, k.clone()))
        .collect();
    anchors.sort();
    let name = |i: usize| ObjectName::parse(&anchors[i].1).unwrap();
    let lock = |until: Day| {
        let mut lab = lab.clone();
        let v = lab.store.objects.get_mut(&anchors[4].1).unwrap();
        v[0].lock.as_mut().unwrap().retain_until = until;
        lab.rt0(TODAY).findings
    };
    let end = anchors[4].0;
    assert_eq!(lock(end), []);
    for short in [TODAY, Day(end.0 - 1)] {
        assert_eq!(lock(short), [Finding::RetentionTooShort(name(4))]);
    }
    assert_eq!(lock(Day(end.0 + 1)), [Finding::RetentionTooLong(name(4))]);

    // The three oldest anchors disappear together with everything they list.
    let mut cut = lab.clone();
    for i in 0..3 {
        cut.store.objects.remove(&anchors[i].1).unwrap();
        for id in [n[i].core, n[i].vault, n[i].log, n[i].intake] {
            cut.store.remove_set(id);
        }
    }
    let f = cut.rt0(TODAY).findings;
    assert!(f.contains(&Finding::MissingAnchors { oldest: 3 }));
    // Seven years later the same state is normal expiry.
    let gone = |today| {
        let f = cut.rt0(today).findings;
        f.contains(&Finding::MissingAnchors { oldest: 3 })
    };
    assert!(gone(Day(anchors[2].0.0)));
    assert!(!gone(Day(anchors[2].0.0 + 1)));
}
