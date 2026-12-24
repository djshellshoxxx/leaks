// SPDX-License-Identifier: AGPL-3.0-or-later
//! State machine: idle and OS lock, lock during use, custody, erasure-log-first cache.

mod common;

use candor_core::secret::CaseKey;
use candor_desk_keystore::*;
use common::*;

const TEN_MIN: u64 = 600_000;

#[test]
fn idle_time_locks_and_only_user_activity_extends_it() {
    let clock = Clock::default();
    let mut ks = hardware_keystore(&clock);
    let seen = Listener::default();
    ks.add_lock_listener(Box::new(seen.clone()));
    let id = ks.generate_identity_key().unwrap();
    clock.set(1000 + TEN_MIN - 1);
    // Using a key is not user activity.
    ks.with_signing_key(KeyRole::Identity, &id, |_| ()).unwrap();
    ks.note_user_activity().unwrap();
    clock.set(1000 + TEN_MIN);
    assert!(ks.poll());
    clock.set(1000 + 2 * TEN_MIN - 1);
    assert_eq!(
        ks.with_signing_key(KeyRole::Identity, &id, |_| ()),
        Err(KeystoreError::Locked)
    );
    assert_eq!(ks.note_user_activity(), Err(KeystoreError::Locked));
    assert_eq!(seen.seen(), [LockReason::Idle]);
    // It unlocks again from memory.
    let _ = unlock(&mut ks).unwrap();
    ks.with_signing_key(KeyRole::Identity, &id, |_| ()).unwrap();
}

#[test]
fn clock_failure_or_reversal_locks() {
    let clock = Clock::default();
    for bad in [999, u64::MAX] {
        let mut ks = hardware_keystore(&clock);
        let seen = Listener::default();
        ks.add_lock_listener(Box::new(seen.clone()));
        clock.set(bad);
        assert!(!ks.poll());
        assert_eq!(seen.seen(), [LockReason::ClockFailure]);
    }
    let mut ks = hardware_keystore(&clock);
    clock.set(u64::MAX);
    assert_eq!(unlock(&mut ks), Err(KeystoreError::Locked));
}

#[test]
fn os_events_from_another_thread_lock_once() {
    let clock = Clock::default();
    for reason in [
        LockReason::OsLock,
        LockReason::Suspend,
        LockReason::TokenRemoved,
        LockReason::SessionEnd,
    ] {
        let mut ks = hardware_keystore(&clock);
        let seen = Listener::default();
        ks.add_lock_listener(Box::new(seen.clone()));
        let signal = ks.lock_signal();
        std::thread::spawn(move || signal.raise(reason))
            .join()
            .unwrap();
        assert_eq!(ks.generate_identity_key(), Err(KeystoreError::Locked));
        ks.lock(LockReason::User);
        assert!(!ks.poll());
        assert_eq!(seen.seen(), [reason]);
        assert_eq!(ks.custody(), DeviceCustody::Unknown);
    }
}

#[test]
fn a_lock_during_use_discards_the_result() {
    let clock = Clock::default();
    let mut ks = hardware_keystore(&clock);
    let id = ks.generate_identity_key().unwrap();
    let signal = ks.lock_signal();
    let r = ks.with_signing_key(KeyRole::Identity, &id, |k| {
        signal.raise(LockReason::OsLock);
        k.sign(b"m")
    });
    assert_eq!(r, Err(KeystoreError::LockedDuringUse));
    assert!(!ks.poll());
    // The idle time running out during use has the same effect.
    let _ = unlock(&mut ks).unwrap();
    let r = ks.with_signing_key(KeyRole::Identity, &id, |_| clock.set(1000 + TEN_MIN));
    assert_eq!(r, Err(KeystoreError::LockedDuringUse));
}

#[test]
fn a_lock_while_the_user_touches_the_token_wins() {
    let clock = Clock::default();
    let mut ks = hardware_keystore(&clock);
    ks.lock(LockReason::User);
    let raise = |ks: &DeskKeystore, n| {
        let signal = ks.lock_signal();
        let mut t = Token::new(n);
        t.during = Some(Box::new(move || signal.raise(LockReason::OsLock)));
        t
    };
    let mut t = raise(&ks, 1);
    assert_eq!(
        ks.unlock(0, &mut t, &TestKdf, UnlockContext::default()),
        Err(KeystoreError::Locked)
    );
    assert!(!ks.poll());
    let _ = unlock(&mut ks).unwrap();
    // Re-enrolment interrupted by a lock leaves the old file intact.
    let before = ks.to_bytes().unwrap();
    let (mut a, mut b) = (Token::new(3), raise(&ks, 4));
    assert_eq!(
        ks.re_enrol(Enrolment::Hardware(&mut [&mut a, &mut b]), &TestKdf),
        Err(KeystoreError::Locked)
    );
    assert_eq!(ks.to_bytes().unwrap(), before);
    let _ = unlock(&mut ks).unwrap();
}

/// A lock event that nobody has handled yet refuses the attempt, before the token is asked,
/// and listeners learn the real reason.
#[test]
fn a_pending_lock_signal_refuses_the_unlock() {
    let clock = Clock::default();
    let mut ks = hardware_keystore(&clock);
    let seen = Listener::default();
    ks.add_lock_listener(Box::new(seen.clone()));
    for expected in [vec![LockReason::OsLock], vec![LockReason::OsLock]] {
        // First with an open session, then with a locked keystore.
        ks.lock_signal().raise(LockReason::OsLock);
        let mut t = Token::new(1);
        t.during = Some(Box::new(|| panic!("token was asked")));
        assert_eq!(
            ks.unlock(0, &mut t, &TestKdf, UnlockContext::default()),
            Err(KeystoreError::Locked)
        );
        assert!(!ks.poll());
        assert_eq!(seen.seen(), expected);
    }
    // The event is handled now, so the next attempt works.
    let _ = unlock(&mut ks).unwrap();
}

/// A purge that fails must leave the cache closed, not open with an erased case in it.
#[test]
fn a_failed_purge_keeps_cached_cases_closed() {
    let clock = Clock::default();
    let mut ks = hardware_keystore(&clock);
    ks.apply_erasure_log(&ErasureLog(vec![])).unwrap();
    ks.cache_case_keys(&[([7; 16], 1, &CaseKey::from_bytes([8; 32]))])
        .unwrap();
    // At the last generation no further change can be sealed.
    let mut o = Opened::new(&ks.to_bytes().unwrap());
    o.index[1..9].fill(0xFF);
    let mut ks = load(&clock, &o.close());
    let _ = unlock(&mut ks).unwrap();
    ks.apply_erasure_log(&ErasureLog(vec![])).unwrap();
    ks.with_case_key(&[7; 16], 1, |_| ()).unwrap();
    assert_eq!(
        ks.apply_erasure_log(&ErasureLog(vec![[7; 16]])),
        Err(KeystoreError::Full)
    );
    assert_eq!(
        ks.with_case_key(&[7; 16], 1, |_| ()),
        Err(KeystoreError::ErasureLogUnverified)
    );
}

#[test]
fn a_failed_unlock_closes_an_open_session() {
    let clock = Clock::default();
    let mut ks = hardware_keystore(&clock);
    assert!(
        ks.unlock(0, &mut Token::new(9), &TestKdf, UnlockContext::default())
            .is_err()
    );
    assert!(!ks.poll());
}

#[test]
fn custody_gates_epoch_keys_of_independent_channels() {
    use {ChannelClass as Ch, CustodyException as Ex};
    let clock = Clock::default();
    let mut ks = hardware_keystore(&clock);
    assert_eq!(ks.custody(), DeviceCustody::IndependentAttested);
    ks.generate_member_epoch_key(Ch::Independent, Ex::None)
        .unwrap();
    // Custody is given at each unlock and defaults to unknown.
    let _ = unlock(&mut ks).unwrap();
    assert_eq!(ks.custody().label(), "Custody: unknown");
    assert!(matches!(
        ks.generate_member_epoch_key(Ch::Independent, Ex::None),
        Err(KeystoreError::CustodyBlocked)
    ));
    ks.generate_member_epoch_key(Ch::Independent, Ex::Active)
        .unwrap();
    ks.generate_member_epoch_key(Ch::Standard, Ex::None)
        .unwrap();
    let ids = ks.key_ids(KeyRole::MemberEpoch).unwrap();
    assert_eq!(ids.len(), 3);
    // Retirement removes the key from the file.
    ks.remove_key(KeyRole::MemberEpoch, &ids[0]).unwrap();
    assert_eq!(
        ks.remove_key(KeyRole::MemberEpoch, &ids[0]),
        Err(KeystoreError::NotFound)
    );
    let mut ks = load(&clock, &ks.to_bytes().unwrap());
    let _ = unlock(&mut ks).unwrap();
    assert_eq!(ks.key_ids(KeyRole::MemberEpoch).unwrap(), ids[1..]);
}

#[test]
fn cached_cases_wait_for_the_erasure_log() {
    let clock = Clock::default();
    let mut ks = hardware_keystore(&clock);
    let (a, b, c) = ([1u8; 16], [2u8; 16], [3u8; 16]);
    let key = |n| CaseKey::from_bytes([n; 32]);
    let closed = Err(KeystoreError::ErasureLogUnverified);
    assert_eq!(ks.cache_case_keys(&[(a, 1, &key(1))]), closed);
    assert_eq!(ks.apply_erasure_log(&ErasureLog(vec![])), Ok(0));
    ks.cache_case_keys(&[
        (a, 1, &key(1)),
        (a, 2, &key(2)),
        (b, 1, &key(3)),
        (c, 1, &key(4)),
    ])
    .unwrap();
    assert_eq!(ks.cached_case_count(), Ok(3));
    assert_eq!(
        ks.cache_case_keys(&[(a, 1, &key(9))]),
        Err(KeystoreError::AlreadyExists)
    );
    // Closed again after every unlock and at the start of every sync.
    let _ = unlock(&mut ks).unwrap();
    assert_eq!(ks.with_case_key(&a, 1, |_| ()), closed);
    ks.apply_erasure_log(&ErasureLog(vec![])).unwrap();
    ks.with_case_key(&a, 2, |k| assert_eq!(k.expose(), &[2; 32]))
        .unwrap();
    ks.begin_sync().unwrap();
    assert_eq!(ks.with_case_key(&a, 2, |_| ()), closed);
    // Removal from a case works even while closed.
    assert_eq!(ks.purge_case(&c), Ok(1));
    // Erased cases go, stay gone, and cannot be cached again.
    assert_eq!(ks.apply_erasure_log(&ErasureLog(vec![a])), Ok(2));
    assert_eq!(
        ks.with_case_key(&a, 1, |_| ()),
        Err(KeystoreError::NotFound)
    );
    assert_eq!(
        ks.cache_case_keys(&[(b, 2, &key(5)), (a, 3, &key(6))]),
        Err(KeystoreError::CaseErased)
    );
    let mut ks = load(&clock, &ks.to_bytes().unwrap());
    let _ = unlock(&mut ks).unwrap();
    assert_eq!(ks.cached_case_count(), Ok(1));
}
