// SPDX-License-Identifier: AGPL-3.0-or-later
//! Lock triggers: idle time, OS events and the injected clock (12 §4.1, AUTH-017, RUI-005).

use crate::error::{KeystoreError, Result};
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};

/// Why the keystore locked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum LockReason {
    /// The user asked.
    User = 1,
    /// No user activity for `DESK_IDLE_LOCK`.
    Idle = 2,
    /// The OS session was locked.
    OsLock = 3,
    /// The computer is going to sleep.
    Suspend = 4,
    /// An authenticator was removed.
    TokenRemoved = 5,
    /// The staff session ended or the Desk is closing.
    SessionEnd = 6,
    /// The clock failed or ran backwards, so idle time cannot be trusted.
    ClockFailure = 7,
}

impl LockReason {
    fn from_code(c: u8) -> Option<Self> {
        Some(match c {
            0 => return None,
            1 => Self::User,
            2 => Self::Idle,
            3 => Self::OsLock,
            4 => Self::Suspend,
            5 => Self::TokenRemoved,
            6 => Self::SessionEnd,
            _ => Self::ClockFailure,
        })
    }
}

/// Raises a lock from any thread, including while a key is in use.
///
/// It never blocks. New operations are refused at once and the result of a running one is
/// discarded. Keys are zeroized when the owner next touches the keystore, so whoever raises
/// the signal must also wake the owner to call [`DeskKeystore::poll`](crate::DeskKeystore::poll).
#[derive(Debug, Clone, Default)]
pub struct LockSignal(Arc<AtomicU8>);

impl LockSignal {
    /// Request a lock.
    pub fn raise(&self, reason: LockReason) {
        self.0.store(reason as u8, Ordering::SeqCst);
    }

    pub(crate) fn take(&self) -> Option<LockReason> {
        LockReason::from_code(self.0.swap(0, Ordering::SeqCst))
    }
}

/// Told about every transition to locked, after the keys are gone. The Desk clears the webview
/// DOM and plaintext caches here.
pub trait LockListener: Send {
    /// The keystore has just locked.
    fn on_lock(&mut self, reason: LockReason);
}

/// Monotonic time source. It should count time spent suspended.
pub trait MonotonicClock: Send {
    /// Milliseconds since an arbitrary origin, or `None` on failure (which locks).
    fn now_ms(&self) -> Option<u64>;
}

/// `CLOCK_BOOTTIME`: monotonic and includes suspend, so a missed suspend event still locks.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, Default)]
pub struct BoottimeClock;

#[cfg(target_os = "linux")]
impl MonotonicClock for BoottimeClock {
    fn now_ms(&self) -> Option<u64> {
        let t = rustix::time::clock_gettime(rustix::time::ClockId::Boottime);
        let ms = u64::try_from(t.tv_sec).ok()?.checked_mul(1000)?;
        ms.checked_add(u64::try_from(t.tv_nsec).ok()?.checked_div(1_000_000)?)
    }
}

/// `DESK_IDLE_LOCK`, 5 to 30 minutes (the range that both 12 §4.1 and AUTH-017 allow).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdleTimeout(u64);

impl IdleTimeout {
    /// From whole minutes.
    pub fn from_minutes(m: u8) -> Result<Self> {
        if !(5..=30).contains(&m) {
            return Err(KeystoreError::IdleTimeoutRange);
        }
        Ok(Self(u64::from(m).saturating_mul(60_000)))
    }

    /// Whether the time since `last` calls for a lock at `now`.
    pub(crate) fn check(self, last: u64, now: Option<u64>) -> Option<LockReason> {
        match now.and_then(|n| n.checked_sub(last)) {
            None => Some(LockReason::ClockFailure),
            Some(d) if d >= self.0 => Some(LockReason::Idle),
            Some(_) => None,
        }
    }
}

impl Default for IdleTimeout {
    /// 10 minutes.
    fn default() -> Self {
        Self(600_000)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn idle_range_and_boundaries() {
        for m in [0, 4, 31, 255] {
            assert_eq!(
                IdleTimeout::from_minutes(m),
                Err(KeystoreError::IdleTimeoutRange)
            );
        }
        let t = IdleTimeout::default();
        assert_eq!(IdleTimeout::from_minutes(10), Ok(t));
        assert_eq!(t.check(5, Some(600_004)), None);
        assert_eq!(t.check(5, Some(600_005)), Some(LockReason::Idle));
        assert_eq!(t.check(5, Some(4)), Some(LockReason::ClockFailure));
        assert_eq!(t.check(5, None), Some(LockReason::ClockFailure));
    }

    #[test]
    fn every_reason_survives_the_signal() {
        let s = LockSignal::default();
        assert_eq!(s.take(), None);
        for r in [
            LockReason::User,
            LockReason::Idle,
            LockReason::OsLock,
            LockReason::Suspend,
            LockReason::TokenRemoved,
            LockReason::SessionEnd,
            LockReason::ClockFailure,
        ] {
            s.clone().raise(r);
            assert_eq!(s.take(), Some(r));
            assert_eq!(s.take(), None);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn boottime_clock_advances() {
        let a = BoottimeClock.now_ms().unwrap();
        assert!(BoottimeClock.now_ms().unwrap() >= a);
    }
}
