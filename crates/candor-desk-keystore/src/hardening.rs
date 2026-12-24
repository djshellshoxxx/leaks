// SPDX-License-Identifier: AGPL-3.0-or-later
//! Process hardening for the Desk on Linux (RM4-12, IMP-RM4-006, 12 §4.1): no core dumps, no
//! same-user `ptrace` or `/proc/<pid>/mem`, and locked memory where the limit allows it.
//!
//! Only safe wrappers are used. Windows and macOS need an `unsafe` shim and return
//! [`HardeningError::Unsupported`]. Root and the kernel can still read process memory.

/// What to do about `mlockall`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemoryLockPolicy {
    /// Fail if memory cannot be locked.
    Required,
    /// Lock if `RLIMIT_MEMLOCK` is unlimited, otherwise report it. With a finite limit,
    /// `MCL_FUTURE` would make later allocations of a desktop process fail.
    IfUnlimited,
}

/// What was applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub struct HardeningReport {
    /// All current and future pages are locked. When `false`, keys may reach swap and the
    /// Desk must rely on encrypted swap.
    pub memory_locked: bool,
}

/// Hardening failure: the Desk must not unlock a keystore.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HardeningError {
    /// `PR_SET_DUMPABLE` failed or did not take effect.
    Dumpable,
    /// `RLIMIT_CORE` could not be set to zero.
    CoreLimit,
    /// `mlockall` failed under [`MemoryLockPolicy::Required`].
    MemoryLock,
    /// This platform has no implementation yet.
    Unsupported,
}

impl core::fmt::Display for HardeningError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Dumpable => "process could not be made non-dumpable",
            Self::CoreLimit => "core dumps could not be disabled",
            Self::MemoryLock => "memory could not be locked",
            Self::Unsupported => "process hardening is not implemented on this platform",
        })
    }
}

impl std::error::Error for HardeningError {}

/// Apply the hardening. Call once at start, before any key is unlocked.
#[cfg(target_os = "linux")]
pub fn harden_process(policy: MemoryLockPolicy) -> Result<HardeningReport, HardeningError> {
    use rustix::mm::{MlockAllFlags, mlockall};
    use rustix::process::{
        DumpableBehavior, Resource, Rlimit, dumpable_behavior, getrlimit, set_dumpable_behavior,
        setrlimit,
    };
    set_dumpable_behavior(DumpableBehavior::NotDumpable).map_err(|_| HardeningError::Dumpable)?;
    if dumpable_behavior() != Ok(DumpableBehavior::NotDumpable) {
        return Err(HardeningError::Dumpable);
    }
    let zero = Rlimit {
        current: Some(0),
        maximum: Some(0),
    };
    setrlimit(Resource::Core, zero).map_err(|_| HardeningError::CoreLimit)?;
    let attempt =
        policy == MemoryLockPolicy::Required || getrlimit(Resource::Memlock).current.is_none();
    let memory_locked = attempt && mlockall(MlockAllFlags::CURRENT | MlockAllFlags::FUTURE).is_ok();
    if policy == MemoryLockPolicy::Required && !memory_locked {
        return Err(HardeningError::MemoryLock);
    }
    Ok(HardeningReport { memory_locked })
}

/// Apply the hardening. Not implemented on this platform: always an error.
#[cfg(not(target_os = "linux"))]
pub fn harden_process(_policy: MemoryLockPolicy) -> Result<HardeningReport, HardeningError> {
    Err(HardeningError::Unsupported)
}
