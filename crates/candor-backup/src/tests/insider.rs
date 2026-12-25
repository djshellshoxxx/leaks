// SPDX-License-Identifier: AGPL-3.0-or-later
//! Attacker or faulty producer with the real signing key: every object is validly signed,
//! but the contents contradict each other or the chain.

use super::lab::*;
use crate::error::*;
use crate::frame::tests::meta;
use crate::header::{SetHeader, manifest_core_header};
use crate::ids::*;
use crate::link::SetLink;
use crate::manifest::{Hex32, Manifest};
use crate::policy::*;
use crate::recipient::{DekUnwrapper, UnwrapRequest};
use crate::restore::*;
use crate::structural::Finding;
use candor_core::Suite;
use candor_core::hash::sha256;
use candor_core::stream::{StreamDecryptor, StreamEncryptor};

const SUITE: Suite = Suite::CandorStd1;

#[track_caller]
fn refused(a: &Attempt, lab: &Lab, why: Error) {
    let mut t = Target::new();
    assert_eq!(a.core(&lab.store, &mut t).err(), Some(why));
    assert_eq!(t.ops, 0);
}

/// Rewrite the newest BS-CORE set, sign it again with the real key and anchor it.
fn rewrite(change: impl FnOnce(&mut Manifest, &mut SetHeader, &mut bool)) -> (Lab, Site) {
    let (mut lab, s) = (Lab::new(), site());
    lab.night(DAY, 1, &s);
    let dump = vec![(meta(ItemKind::DatabaseDump, "case_db", 1), vec![1; 32])];
    let id = lab.backup(SetType::Core, DAY, 1, &dump);
    let (mut link, _) = SetLink::parse(lab.store.body(ObjectName::Signature(id))).unwrap();
    let mut header = SetHeader::decode(lab.store.body(ObjectName::Header(id))).unwrap();
    let req = UnwrapRequest {
        class: header.class,
        chain: link.chain,
        set: id,
        wrap: &header.wraps[0],
    };
    let dek = backup_key(KeyClass::Data).1.unwrap_dek(&req).unwrap();
    let core = &header.manifest;
    let sealed = lab.store.body(ObjectName::Manifest(id)).clone();
    let mut dec =
        StreamDecryptor::for_payload(SUITE, &dek, &core.payload_nonce, core.padded_plaintext_len)
            .unwrap()
            .reader(sealed.as_slice());
    let plain: Vec<u8> = dec.by_ref().flat_map(|c| c.unwrap().to_vec()).collect();
    dec.finish().unwrap();
    let mut manifest = Manifest::decode_padded(&plain).unwrap();

    let mut break_mac = false;
    change(&mut manifest, &mut header, &mut break_mac);

    let plain = manifest.encode_padded().unwrap();
    let len = plain.len() as u64;
    let (enc, nonce) = StreamEncryptor::for_payload(SUITE, &dek, len).unwrap();
    let sealed = enc.encrypt_all(&plain).unwrap();
    header.manifest = manifest_core_header(id, len, nonce);
    header.mac = header.manifest.header_mac(&dek).unwrap();
    header.mac[0] ^= u8::from(break_mac);
    let header = header.encode().unwrap();
    link.header_hash = sha256(&[&header]);
    link.manifest_hash = sha256(&[&sealed]);
    *lab.store.body(ObjectName::Header(id)) = header;
    *lab.store.body(ObjectName::Manifest(id)) = sealed;
    *lab.store.body(ObjectName::Signature(id)) = link.sign(&signing_key(ProducerRole::Core));
    let state = &mut lab.states.get_mut(&SetType::Core).unwrap().0;
    state.unanchored.last_mut().unwrap().link = link;
    state.head = link.link_hash();
    lab.anchor(DAY);
    (lab, s)
}

#[test]
fn manifest_must_agree_with_the_signed_record() {
    let mismatch = Error::from(Refusal::ContentMismatch);
    let run = |(lab, s): (Lab, Site), why: Option<Error>| {
        let mut a = Attempt::new(&lab, &s, DAY);
        a.plan.vault = VaultPlan::Lost;
        match why {
            Some(w) => refused(&a, &lab, w),
            None => assert!(a.core(&lab.store, &mut Target::new()).is_ok()),
        }
    };
    run(rewrite(|_, _, _| ()), None);
    run(
        rewrite(|m, _, _| m.prev_manifest_hash = Hex32([9; 32])),
        Some(mismatch),
    );
    run(
        rewrite(|m, _, _| m.segments[3].sha256 = Hex32([9; 32])),
        Some(mismatch),
    );
    run(
        rewrite(|m, _, _| m.segments[3].blake3 = Hex32([9; 32])),
        Some(mismatch),
    );
    run(
        rewrite(|m, _, _| m.set_type = SetType::CoreWal),
        Some(Refusal::WrongSetType.into()),
    );
    run(
        rewrite(|_, _, mac| *mac = true),
        Some(Error::Crypto(candor_core::Error::Authentication)),
    );
    run(
        rewrite(|m, _, _| m.created_epoch_day += 1),
        Some(Error::Policy("set is dated in the future")),
    );
    run(
        rewrite(|_, h, _| h.class = KeyClass::Secrets),
        Some(Refusal::WrongKeyClass.into()),
    );
    // A segment count between two size classes would reveal the exact size.
    run(
        rewrite(|_, h, _| h.segments.truncate(3)),
        Some(Error::Malformed("segment count is not a size class")),
    );
}

/// Validly signed records that do not continue the chain, before and after anchoring.
#[test]
fn signed_record_off_the_chain() {
    let dump = vec![(meta(ItemKind::DatabaseDump, "case_db", 1), vec![1; 32])];
    for wrong_seq in [false, true] {
        let (mut lab, s) = (Lab::new(), site());
        lab.night(DAY, 1, &s);
        let state = &mut lab.states.get_mut(&SetType::Core).unwrap().0;
        if wrong_seq {
            state.next_seq += 1;
        } else {
            state.head = [9; 32];
        }
        lab.backup(SetType::Core, DAY, 2, &dump);
        refused(
            &Attempt::new(&lab, &s, DAY),
            &lab,
            Refusal::ChainBroken.into(),
        );
        if !wrong_seq {
            lab.anchor(DAY);
            refused(
                &Attempt::new(&lab, &s, DAY),
                &lab,
                Refusal::ChainBroken.into(),
            );
        }
    }
}

/// Anchors signed by the real anchor key that do not continue the anchor sequence.
#[test]
fn signed_anchor_off_the_sequence() {
    for skip_links in [false, true] {
        let (mut lab, s) = (Lab::new(), site());
        lab.night(DAY, 1, &s);
        lab.backup(SetType::Config, DAY, 1, &vec![]);
        if skip_links {
            lab.backup(SetType::Core, DAY, 2, &vec![]);
            lab.backup(SetType::Core, DAY, 3, &vec![]);
            // The anchor job lost its place and leaves one set out.
            let next = &mut lab.anchors.0.next_link;
            *next.get_mut(&chain_id(SetType::Core)).unwrap() += 1;
        } else {
            lab.anchors.0.head = [9; 32];
        }
        lab.anchor(DAY);
        let why = Refusal::AnchorChainBroken.into();
        refused(&Attempt::new(&lab, &s, DAY), &lab, why);
    }
}

/// A pruned erasure log is accepted only if everything erased since the older of the core
/// and the vault set is still in it.
#[test]
fn pruned_erasure_log() {
    let mut s = site();
    s.erase(2);
    s.erase(3);
    let run = |vault_first: bool, through: Day| {
        let mut lab = Lab::new();
        let keys = vec![(meta(ItemKind::VaultExport, "keys", 0), vec![])];
        let dump = vec![(meta(ItemKind::DatabaseDump, "case_db", 1), vec![1; 32])];
        let log = sign_pruned(&s.erased, 1, through);
        let log = vec![(meta(ItemKind::ErasureLog, "erasure_log", 1), log)];
        if vault_first {
            lab.backup(SetType::Erasure, DAY, 1, &keys);
        }
        lab.backup(SetType::Core, Day(DAY.0 + 1), 1, &dump);
        lab.backup(SetType::EraseLog, Day(DAY.0 + 1), 1, &log);
        lab.anchor(Day(DAY.0 + 1));
        let mut a = Attempt::new(&lab, &s, Day(DAY.0 + 1));
        a.plan.vault = if vault_first {
            VaultPlan::Set(Select::Latest)
        } else {
            VaultPlan::Lost
        };
        a.core(&lab.store, &mut Target::new()).err()
    };
    let why = Some(Refusal::ErasureLogInconsistent.into());
    assert_eq!(run(false, DAY), None);
    assert_eq!(run(false, Day(DAY.0 + 1)), why);
    assert_eq!(run(true, Day(DAY.0 - 1)), None);
    assert_eq!(
        run(true, DAY),
        why,
        "the vault set is older than the core set"
    );
}

#[test]
fn pruned_deletion_list() {
    let mut s = site();
    s.delete_account(11);
    s.delete_account(12);
    for (through, why) in [
        (Day(DAY.0 - 1), None),
        (DAY, Some(Refusal::DeletionListInconsistent.into())),
    ] {
        let mut lab = Lab::new();
        let list = sign_pruned(&s.deleted, 1, through);
        let mut items = s.intake_items();
        items[1].1 = list.clone();
        lab.backup(SetType::Intake, DAY, 1, &items);
        lab.anchor(DAY);
        let mut a = Attempt::new(&lab, &s, DAY);
        a.replica = Some(list);
        assert_eq!(a.intake(&lab.store, &mut Target::new()).err(), why);
    }
}

/// An erased case never appears in the list for the Desk re-wrap, whatever the target
/// reports.
#[test]
fn erased_case_is_not_offered_for_rewrap() {
    let (mut lab, mut s) = (Lab::new(), site());
    s.erase(2);
    lab.night(DAY, 1, &s);
    let mut t = Target::new();
    t.also_missing = vec![case(2), case(3)];
    let r = Attempt::new(&lab, &s, DAY)
        .core(&lab.store, &mut t)
        .unwrap();
    assert_eq!(r.cases_without_key, [case(3)]);
}

/// RT-0 has no key to notice it with: the key class is checked against the pinned chain.
#[test]
fn rt0_finds_a_wrong_key_class() {
    let (lab, _) = rewrite(|_, h, _| h.class = KeyClass::Secrets);
    let wrong = Error::from(Refusal::WrongKeyClass);
    let found = lab.rt0(DAY).findings;
    let hit = |f: &Finding| matches!(f, Finding::BadSet(_, e) if *e == wrong);
    assert_eq!(found.iter().filter(|f| hit(f)).count(), 1);
}
