// SPDX-License-Identifier: AGPL-3.0-or-later
//! Sealing: enrolment rules, wrong keys, tampering, AAD mismatch, rollback, fallback warning.

mod common;

use candor_core::secret::{CaseKey, Secret32};
use candor_core::sig::verify_strict;
use candor_desk_keystore::*;
use common::*;

#[test]
fn keys_survive_a_reload_and_either_token_unlocks() {
    let clock = Clock::default();
    let mut ks = hardware_keystore(&clock);
    let id = ks.generate_identity_key().unwrap();
    let enc = ks.generate_encryption_key().unwrap();
    let enc_id = ks.key_ids(KeyRole::Encryption).unwrap()[0];
    let bytes = ks.to_bytes().unwrap();
    for slot in [0u8, 1] {
        let mut ks = load(&clock, &bytes);
        assert!(matches!(
            ks.key_ids(KeyRole::Identity),
            Err(KeystoreError::Locked)
        ));
        let r = ks
            .unlock(
                slot,
                &mut Token::new(slot + 1),
                &TestKdf,
                UnlockContext::default(),
            )
            .unwrap();
        assert_eq!(r.protection, Protection::Hardware);
        assert!(!r.needs_authenticator && !r.rollback_checked);
        let sig = ks
            .with_signing_key(KeyRole::Identity, &id, |k| k.sign(b"m"))
            .unwrap();
        verify_strict(&id, b"m", &sig).unwrap();
        let public = ks
            .with_kem_key(KeyRole::Encryption, &enc_id, |k| k.public_key().to_bytes())
            .unwrap();
        assert_eq!(public, enc.to_bytes());
        // A key cannot be used in another role.
        assert!(
            ks.with_kem_key(KeyRole::MemberEpoch, &enc_id, |_| ())
                .is_err()
        );
        assert!(
            ks.with_signing_key(KeyRole::ChannelIdentity, &id, |_| ())
                .is_err()
        );
        assert!(
            ks.with_signing_key(KeyRole::Encryption, &enc_id, |_| ())
                .is_err()
        );
    }
}

#[test]
fn wrong_token_slot_user_or_device_fails_the_same_way() {
    let clock = Clock::default();
    let bytes = hardware_keystore(&clock).to_bytes().unwrap();
    let cx = UnlockContext::default();
    let mut ks = load(&clock, &bytes);
    // Wrong token, and the right token on the other slot.
    for (slot, t) in [(0, 9), (0, 2), (1, 1)] {
        assert_eq!(
            ks.unlock(slot, &mut Token::new(t), &TestKdf, cx),
            Err(KeystoreError::UnlockFailed)
        );
    }
    for owner in [
        Owner {
            user_id: [0; 16],
            ..OWNER
        },
        Owner {
            device_id: [0; 16],
            ..OWNER
        },
    ] {
        let mut ks = DeskKeystore::load(owner, config(&clock), &bytes).unwrap();
        assert_eq!(unlock(&mut ks), Err(KeystoreError::UnlockFailed));
    }
    // No such slot, wrong kind, failing token, all-zero output.
    assert_eq!(
        ks.unlock(2, &mut Token::new(1), &TestKdf, cx),
        Err(KeystoreError::NoSuchSlot)
    );
    let mut t = Token::new(1);
    t.kind = AuthenticatorKind::PivPin;
    assert_eq!(
        ks.unlock(0, &mut t, &TestKdf, cx),
        Err(KeystoreError::NoSuchSlot)
    );
    let mut t = Token::new(1);
    t.fail = Some(AuthenticatorError::UserVerification);
    assert_eq!(
        ks.unlock(0, &mut t, &TestKdf, cx),
        Err(KeystoreError::Authenticator(
            AuthenticatorError::UserVerification
        ))
    );
    let mut t = Token::new(1);
    t.zero_output = true;
    assert_eq!(
        ks.unlock(0, &mut t, &TestKdf, cx),
        Err(KeystoreError::Authenticator(AuthenticatorError::Device))
    );
    assert!(!ks.poll());
    let _ = unlock(&mut ks).unwrap();
}

/// Every single-byte change anywhere in the file is caught at load or unlock.
#[test]
fn any_tampered_byte_is_refused() {
    let clock = Clock::default();
    let mut ks = hardware_keystore(&clock);
    ks.generate_identity_key().unwrap();
    let bytes = ks.to_bytes().unwrap();
    for at in 0..bytes.len() {
        let mut b = bytes.clone();
        b[at] ^= 1;
        if let Ok(mut ks) = DeskKeystore::load(OWNER, config(&clock), &b) {
            assert!(unlock(&mut ks).is_err(), "offset {at}");
            assert!(!ks.poll());
        }
    }
}

#[test]
fn records_cannot_be_swapped_dropped_or_mixed_between_versions() {
    const RECORD: usize = 79;
    let clock = Clock::default();
    let mut ks = hardware_keystore(&clock);
    ks.generate_identity_key().unwrap();
    let old = ks.to_bytes().unwrap();
    ks.generate_encryption_key().unwrap();
    let new = ks.to_bytes().unwrap();
    // Records start where the common prefix with its count ends.
    let start = 12 + 2 * (1 + 32 + 2 + 16 + RECORD) + 4;
    let mut swapped = new.clone();
    let (a, b) = swapped[start..start + 2 * RECORD].split_at_mut(RECORD);
    a.swap_with_slice(b);
    // The old index does not fit the new records, and the other way round.
    let mut mixed = new[..start + 2 * RECORD].to_vec();
    mixed.extend_from_slice(&old[start + RECORD..]);
    let mut dropped = new[..start].to_vec();
    dropped[start - 1] = 1;
    dropped.extend_from_slice(&new[start + RECORD..]);
    for b in [swapped, mixed, dropped] {
        assert_eq!(unlock(&mut load(&clock, &b)), Err(KeystoreError::Integrity));
    }
    let _ = unlock(&mut load(&clock, &new)).unwrap();
}

#[test]
fn rollback_and_forks_are_refused_against_an_anchor() {
    let clock = Clock::default();
    let mut ks = hardware_keystore(&clock);
    let (old, old_anchor) = (ks.to_bytes().unwrap(), ks.anchor().unwrap());
    ks.generate_identity_key().unwrap();
    let (new, anchor) = (ks.to_bytes().unwrap(), ks.anchor().unwrap());
    // A different change on the old file reaches the same generation.
    let mut fork = load(&clock, &old);
    let _ = unlock(&mut fork).unwrap();
    fork.generate_identity_key().unwrap();
    assert_eq!(fork.anchor().unwrap().generation, anchor.generation);
    let try_open = |bytes: &[u8], a| {
        load(&clock, bytes).unlock(
            0,
            &mut Token::new(1),
            &TestKdf,
            UnlockContext {
                anchor: Some(a),
                ..UnlockContext::default()
            },
        )
    };
    assert!(try_open(&new, anchor).unwrap().rollback_checked);
    // A crash between writing the file and the anchor must not lock the member out.
    assert!(try_open(&new, old_anchor).is_ok());
    assert_eq!(try_open(&old, anchor), Err(KeystoreError::Rollback));
    assert_eq!(
        try_open(&fork.to_bytes().unwrap(), anchor),
        Err(KeystoreError::Rollback)
    );
    // Without an anchor the old file opens; the report says that nothing was checked.
    assert!(!unlock(&mut load(&clock, &old)).unwrap().rollback_checked);
}

/// A file that was opened unchecked must not vouch for itself at the next unlock.
#[test]
fn an_unchecked_file_stays_unchecked_until_an_anchor_arrives() {
    let clock = Clock::default();
    let mut ks = hardware_keystore(&clock);
    let old = ks.to_bytes().unwrap();
    ks.generate_identity_key().unwrap();
    // Created here: its age is known.
    assert!(unlock(&mut ks).unwrap().rollback_checked);
    let mut ks = load(&clock, &old);
    for _ in 0..2 {
        assert!(!unlock(&mut ks).unwrap().rollback_checked);
        ks.lock(LockReason::User);
    }
    // Changing the file does not make its origin known.
    let _ = unlock(&mut ks).unwrap();
    ks.generate_encryption_key().unwrap();
    assert!(!unlock(&mut ks).unwrap().rollback_checked);
    // An external anchor does, and that lasts for later unlocks.
    let cx = UnlockContext {
        anchor: ks.anchor(),
        ..UnlockContext::default()
    };
    let r = ks.unlock(0, &mut Token::new(1), &TestKdf, cx).unwrap();
    assert!(r.rollback_checked);
    assert!(unlock(&mut ks).unwrap().rollback_checked);
}

/// Every record carries exactly the AAD of 04 §9.9 and §9.10 (CRYPTO-011).
#[test]
fn records_are_sealed_with_the_specified_aad() {
    let clock = Clock::default();
    let mut ks = hardware_keystore(&clock);
    let id = ks.generate_identity_key().unwrap();
    ks.apply_erasure_log(&ErasureLog(vec![])).unwrap();
    ks.cache_case_keys(&[([7; 16], 3, &CaseKey::from_bytes([8; 32]))])
        .unwrap();
    let file = ks.to_bytes().unwrap();
    let o = Opened::new(&file);
    assert!(o.open(0, &key_aad(id)).is_ok());
    assert_eq!(o.open(1, &case_aad([7; 16], 3)).unwrap(), [8; 32]);
    for wrong in [key_aad([0; 32]), case_aad([7; 16], 3)] {
        assert!(o.open(0, &wrong).is_err());
    }
    for wrong in [key_aad([0; 32]), case_aad([6; 16], 3), case_aad([7; 16], 4)] {
        assert!(o.open(1, &wrong).is_err());
    }
    // Slots are bound to their number.
    assert_eq!(
        slot_k11(&file, 0, 0).unwrap(),
        slot_k11(&file, 1, 1).unwrap()
    );
    assert!(slot_k11(&file, 1, 0).is_err() && slot_k11(&file, 0, 1).is_err());
}

/// The index is valid here, so only the record's own binding can refuse these files.
#[test]
fn a_record_sealed_for_another_id_is_refused_on_use() {
    let clock = Clock::default();
    let mut ks = hardware_keystore(&clock);
    let id = ks.import_signing_key(KeyRole::Identity, &Secret32::from_bytes([5; 32]));
    let id = id.unwrap();
    ks.apply_erasure_log(&ErasureLog(vec![])).unwrap();
    ks.cache_case_keys(&[([7; 16], 3, &CaseKey::from_bytes([8; 32]))])
        .unwrap();
    let file = ks.to_bytes().unwrap();
    let use_both = |o: &Opened| {
        let mut ks = load(&clock, &o.close());
        let _ = unlock(&mut ks).unwrap();
        ks.apply_erasure_log(&ErasureLog(vec![])).unwrap();
        (
            ks.with_signing_key(KeyRole::Identity, &id, |_| ()),
            ks.with_case_key(&[7; 16], 3, |_| ()),
        )
    };
    let refused = Err(KeystoreError::Integrity);
    // Control: a file built this way without a defect is accepted.
    let mut o = Opened::new(&file);
    o.replace(0, &key_aad(id), &[5; 32]);
    assert_eq!(use_both(&o), (Ok(()), Ok(())));
    o.replace(0, &key_aad([9; 32]), &[5; 32]);
    assert_eq!(use_both(&o), (refused, Ok(())));
    // Right AAD, but the secret does not belong to this public key.
    o.replace(0, &key_aad(id), &[6; 32]);
    assert_eq!(use_both(&o), (refused, Ok(())));
    for wrong in [key_aad([0; 32]), case_aad([6; 16], 3), case_aad([7; 16], 4)] {
        let mut o = Opened::new(&file);
        o.replace(1, &wrong, &[8; 32]);
        assert_eq!(use_both(&o), (Ok(()), refused));
    }
}

#[test]
fn enrolment_rules() {
    let clock = Clock::default();
    let make = |c: KeystoreConfig, e: Enrolment<'_, '_>| {
        DeskKeystore::create(OWNER, c, e, &TestKdf, DeviceCustody::Unknown).map(|_| ())
    };
    let rule = Err(KeystoreError::EnrolmentRule);
    // One token, the same token twice, no credential, oversized credential, wrong variant.
    assert_eq!(
        make(
            config(&clock),
            Enrolment::Hardware(&mut [&mut Token::new(1)])
        ),
        rule
    );
    assert_eq!(
        make(
            config(&clock),
            Enrolment::Hardware(&mut [&mut Token::new(1), &mut Token::new(1)])
        ),
        rule
    );
    for len in [0, MAX_CREDENTIAL_LEN + 1] {
        let mut t = Token::new(3);
        t.credential = vec![3; len];
        assert_eq!(
            make(
                config(&clock),
                Enrolment::Hardware(&mut [&mut Token::new(1), &mut t])
            ),
            rule
        );
    }
    assert_eq!(
        make(
            config(&clock),
            Enrolment::RemainingAfterLoss(&mut Token::new(1))
        ),
        rule
    );
    assert_eq!(
        make(
            ce_config(&clock),
            Enrolment::SoftwareFallback(&mut Token::new(1))
        ),
        rule
    );
    // The fallback cannot pass as hardware.
    let mut pw = SoftwareFallback::new("correct horse battery staple", &TestKdf).unwrap();
    assert_eq!(
        make(
            ce_config(&clock),
            Enrolment::Hardware(&mut [&mut Token::new(1), &mut pw])
        ),
        rule
    );
    assert_eq!(
        make(config(&clock), Enrolment::SoftwareFallback(&mut pw)),
        Err(KeystoreError::FallbackNotAllowed)
    );
}

#[test]
fn software_fallback_works_and_always_warns() {
    let clock = Clock::default();
    assert!(matches!(
        SoftwareFallback::new("short", &TestKdf),
        Err(KeystoreError::WeakPassphrase)
    ));
    let mut pw = SoftwareFallback::new("correct horse battery staple", &TestKdf).unwrap();
    assert_eq!(format!("{pw:?}"), "SoftwareFallback(<redacted>)");
    let ks = DeskKeystore::create(
        OWNER,
        ce_config(&clock),
        Enrolment::SoftwareFallback(&mut pw),
        &TestKdf,
        DeviceCustody::Unknown,
    )
    .unwrap();
    assert_eq!(ks.protection().warning(), Some("Weaker protection"));
    let bytes = ks.to_bytes().unwrap();
    // Hardware-only policy refuses the file before asking for anything.
    assert_eq!(
        load(&clock, &bytes).unlock(0, &mut pw, &TestKdf, UnlockContext::default()),
        Err(KeystoreError::FallbackNotAllowed)
    );
    let mut ks = DeskKeystore::load(OWNER, ce_config(&clock), &bytes).unwrap();
    assert_eq!(ks.protection().warning(), Some("Weaker protection"));
    let mut wrong = SoftwareFallback::new("correct horse battery stapler", &TestKdf).unwrap();
    let cx = UnlockContext::default();
    assert_eq!(
        ks.unlock(0, &mut wrong, &TestKdf, cx),
        Err(KeystoreError::UnlockFailed)
    );
    let r = ks.unlock(0, &mut pw, &TestKdf, cx).unwrap();
    assert!(r.needs_authenticator);
    assert_eq!(r.protection, Protection::SoftwareFallback);
    // Moving to hardware removes the warning.
    let mut tokens: [&mut dyn Authenticator; 2] = [&mut Token::new(1), &mut Token::new(2)];
    ks.re_enrol(Enrolment::Hardware(&mut tokens), &TestKdf)
        .unwrap();
    assert_eq!(ks.protection().warning(), None);
    assert!(!ks.needs_authenticator());
}

#[test]
fn a_lost_token_cannot_open_the_re_enrolled_keystore() {
    let clock = Clock::default();
    let mut ks = hardware_keystore(&clock);
    let id = ks.generate_identity_key().unwrap();
    ks.apply_erasure_log(&ErasureLog(vec![])).unwrap();
    ks.cache_case_keys(&[([7; 16], 1, &CaseKey::from_bytes([8; 32]))])
        .unwrap();
    let before = ks.anchor().unwrap().generation;
    // "Remaining" means already enrolled: a new token, or the same credential claimed by
    // another kind, cannot replace two healthy ones.
    let mut other_kind = Token::new(2);
    other_kind.kind = AuthenticatorKind::PivPin;
    for t in [&mut Token::new(77), &mut other_kind] {
        assert_eq!(
            ks.re_enrol(Enrolment::RemainingAfterLoss(t), &TestKdf),
            Err(KeystoreError::EnrolmentRule)
        );
    }
    assert_eq!(ks.anchor().unwrap().generation, before);
    assert_eq!(ks.slots().count(), 2);
    ks.re_enrol(Enrolment::RemainingAfterLoss(&mut Token::new(2)), &TestKdf)
        .unwrap();
    assert_eq!(ks.anchor().unwrap().generation, before + 1);
    assert!(ks.needs_authenticator());
    // Still usable in this session and after a reload, with the remaining token only.
    ks.with_signing_key(KeyRole::Identity, &id, |_| ()).unwrap();
    let mut ks = load(&clock, &ks.to_bytes().unwrap());
    assert_eq!(ks.slots().count(), 1);
    assert_eq!(unlock(&mut ks), Err(KeystoreError::UnlockFailed));
    let r = ks
        .unlock(0, &mut Token::new(2), &TestKdf, UnlockContext::default())
        .unwrap();
    assert!(r.needs_authenticator);
    ks.with_signing_key(KeyRole::Identity, &id, |_| ()).unwrap();
    ks.apply_erasure_log(&ErasureLog(vec![])).unwrap();
    ks.with_case_key(&[7; 16], 1, |k| assert_eq!(k.expose(), &[8; 32]))
        .unwrap();
}

/// The file shows neither case ids nor owner ids.
#[test]
fn file_contains_no_ids() {
    let clock = Clock::default();
    let mut ks = hardware_keystore(&clock);
    let id = ks.generate_identity_key().unwrap();
    ks.apply_erasure_log(&ErasureLog(vec![])).unwrap();
    ks.cache_case_keys(&[([0xC5; 16], 1, &CaseKey::from_bytes([0xD6; 32]))])
        .unwrap();
    let b = ks.to_bytes().unwrap();
    let absent = |needle: &[u8]| !b.windows(needle.len()).any(|w| w == needle);
    assert!(absent(&[0xC5; 16]) && absent(&[0xD6; 32]) && absent(&id));
    assert!(absent(&OWNER.user_id) && absent(&OWNER.device_id));
    assert_eq!(
        format!("{ks:?} {OWNER:?}"),
        "DeskKeystore(unlocked) Owner(<redacted>)"
    );
}
