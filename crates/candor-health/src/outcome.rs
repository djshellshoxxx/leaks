// SPDX-License-Identifier: AGPL-3.0-or-later
//! What a check can say: status, code, bucket, and which combinations each
//! check may use (32 §5.1: "anything else is rejected").

use candor_log::codes::LoggingCheck;

use crate::catalogue::CheckId;

macro_rules! names {
    ($(#[$m:meta])* $ty:ident { $($v:ident => $name:literal),+ $(,)? }) => {
        $(#[$m])*
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
        #[allow(missing_docs)]
        pub enum $ty { $($v),+ }

        impl $ty {
            /// Every variant.
            pub const ALL: &'static [Self] = &[$(Self::$v),+];

            /// Wire name.
            #[must_use]
            pub const fn name(self) -> &'static str {
                match self { $(Self::$v => $name),+ }
            }
        }
    };
}

names!(
    /// Check status.
    Status { Ok => "OK", Warn => "WARN", Fail => "FAIL" }
);

names!(
    /// Threshold states and bands of 32 §5.2.
    Bucket {
        DiskAtLeast50 => "50-100",
        Disk30To50 => "30-50",
        Disk20To30 => "20-30",
        Disk10To20 => "10-20",
        DiskUnder10 => "0-10",
        LatencyUnder5s => "lt5s",
        Latency5To15s => "5-15s",
        Latency15To60s => "15-60s",
        LatencyOver60s => "gt60s",
        ClockUnder1s => "lt1s",
        Clock1To5s => "1-5s",
        Clock5To30s => "5-30s",
        ClockOver30s => "gt30s",
        RelaySlotOk => "slot-ok",
        RelayMissed1 => "missed-1",
        RelayMissed2OrMore => "missed-ge2",
        QueueUnder50 => "lt50",
        Queue50To80 => "50-80",
        QueueOver80 => "gt80",
        EpochAtLeast14d => "ge14d",
        Epoch7To14d => "7-14d",
        Epoch1To7d => "1-7d",
        EpochNone => "0d",
        HoldersUpTo1 => "0-1",
        Holders2OrMore => "ge2",
        KdUnder3d => "lt3d",
        Kd3To7d => "3-7d",
        KdOver7d => "gt7d",
        CertOver30d => "gt30d",
        Cert7To30d => "7-30d",
        CertUnder7d => "lt7d",
        CertExpired => "expired",
        StatementUnder25d => "age-lt25d",
        Statement25To30d => "age-25-30d",
        StatementOver30d => "age-gt30d",
    }
);

macro_rules! codes {
    ($($v:ident => $name:literal),+ $(,)?) => {
        /// Closed reason code.
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
        #[allow(missing_docs)]
        pub enum Code {
            $($v,)+
            /// The LOG-018 codes, owned by `candor-log`.
            Logging(LoggingCheck),
        }

        impl Code {
            const PLAIN: &'static [Self] = &[$(Self::$v),+];

            /// Wire name.
            #[must_use]
            pub const fn name(self) -> &'static str {
                match self {
                    $(Self::$v => $name,)+
                    Self::Logging(l) => l.code(),
                }
            }
        }
    };
}

codes!(
    Ok => "OK",
    Threshold => "THRESHOLD",
    CheckFailed => "CHECK_FAILED",
    Unavailable => "CHECK_UNAVAILABLE",
    NotBootstrapped => "NOT_BOOTSTRAPPED",
    NotPublished => "NOT_PUBLISHED",
    ProbeFailed => "PROBE_FAILED",
    Unreachable => "UNREACHABLE",
    HashMismatch => "HASH_MISMATCH",
    EgressViolation => "EGRESS_VIOLATION",
    UnexpectedListener => "UNEXPECTED_LISTENER",
    ClockSkew => "CLOCK_SKEW",
    ClockBackwards => "CLOCK_BACKWARDS",
    ClockDisagreement => "CLOCK_DISAGREEMENT",
    BandAtLeast50 => "BAND_GE_50",
    BandUnder50 => "BAND_30_50",
    BandUnder30 => "BAND_20_30",
    BandUnder20 => "BAND_10_20",
    BandUnder10 => "BAND_LT_10",
    AttestationStale => "ATTESTATION_STALE",
    PermissionMismatch => "PERMISSION_MISMATCH",
    SecretViolation => "SECRET_VIOLATION",
    UpdateAvailable => "UPDATE_AVAILABLE",
    SecurityUpdatePending => "SECURITY_PENDING_GT_72H",
    MetadataStale => "METADATA_STALE_GT_7D",
    BelowFloor => "BELOW_FLOOR",
    PackageExtra => "EXTRA",
    PackageMissing => "MISSING",
    PackageHash => "HASH",
    PackageSource => "SOURCE",
    Alarm => "ALARM",
    Exit10 => "EXIT_10",
    Exit20 => "EXIT_20",
    Exit30 => "EXIT_30",
    AttestationWarn => "ATTESTATION_WARN",
    Dangerous => "DANGEROUS",
);

impl Code {
    /// Every code.
    pub fn all() -> impl Iterator<Item = Self> {
        Self::PLAIN
            .iter()
            .copied()
            .chain(LoggingCheck::ALL.iter().copied().map(Self::Logging))
    }
}

/// One result: closed values only.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Outcome {
    status: Status,
    code: Code,
    bucket: Option<Bucket>,
}

impl Outcome {
    /// Passed, nothing to add.
    pub const OK: Self = Self::new(Status::Ok, Code::Ok, None);
    /// The check could not be made. A failure, never a pass.
    pub const UNAVAILABLE: Self = Self::new(Status::Fail, Code::Unavailable, None);

    /// Any combination. [`allowed`] decides whether a check may report it.
    #[must_use]
    pub const fn new(status: Status, code: Code, bucket: Option<Bucket>) -> Self {
        Self {
            status,
            code,
            bucket,
        }
    }

    /// Failed with a reason.
    #[must_use]
    pub const fn fail(code: Code) -> Self {
        Self::new(Status::Fail, code, None)
    }

    /// Status.
    #[must_use]
    pub const fn status(self) -> Status {
        self.status
    }

    /// Reason code.
    #[must_use]
    pub const fn code(self) -> Code {
        self.code
    }

    /// Band, where the check has one.
    #[must_use]
    pub const fn bucket(self) -> Option<Bucket> {
        self.bucket
    }
}

/// Whether `check` may report `o`: the "Output (allowed)" column of 32 §5.2.
#[must_use]
pub fn allowed(check: CheckId, o: Outcome) -> bool {
    use Bucket as B;
    use CheckId as C;
    use Code as K;
    use Status::{Fail, Ok, Warn};

    if o == Outcome::UNAVAILABLE {
        return true;
    }
    let (s, k, b) = (o.status, o.code, o.bucket);
    let plain_ok = s == Ok && k == K::Ok && b.is_none();
    let banded = |ok: &[B], warn: &[B], fail: &[B]| {
        let Some(b) = b else { return false };
        match (s, k) {
            (Ok, K::Ok) => ok.contains(&b),
            (Warn, K::Threshold) => warn.contains(&b),
            (Fail, K::Threshold) => fail.contains(&b),
            _ => false,
        }
    };
    // Pass, or FAIL with one of `codes`.
    let fails = |codes: &[K]| plain_ok || (s == Fail && b.is_none() && codes.contains(&k));
    let warns = |code: K| s == Warn && b.is_none() && k == code;

    match check {
        C::TorDaemon => fails(&[K::NotBootstrapped, K::CheckFailed]),
        C::TorOnionPublished => plain_ok || warns(K::NotPublished),
        C::TorOnionReachable => match (s, k) {
            (Ok, K::Ok) => matches!(
                b,
                Some(B::LatencyUnder5s | B::Latency5To15s | B::Latency15To60s | B::LatencyOver60s)
            ),
            (Fail, K::ProbeFailed | K::Unreachable) => b.is_none(),
            _ => false,
        },
        C::TorConfigHash => fails(&[K::HashMismatch, K::CheckFailed]),
        C::TorPowVanguards
        | C::StorageFde
        | C::CryptoSelftest
        | C::KeyAvailability
        | C::IntakeChaff
        | C::IntakeDeletionList => fails(&[K::CheckFailed]),
        C::NetEgress => fails(&[K::EgressViolation, K::HashMismatch]),
        C::NetListeners => fails(&[K::UnexpectedListener]),
        C::ClockOffset => match (s, k) {
            (Ok, K::Ok) => matches!(b, Some(B::ClockUnder1s | B::Clock1To5s | B::Clock5To30s)),
            (Warn, K::Threshold) | (Fail, K::ClockSkew) => b == Some(B::ClockOver30s),
            _ => false,
        },
        C::ClockIndependentFloor => {
            fails(&[K::ClockSkew, K::ClockBackwards]) || warns(K::ClockDisagreement)
        }
        C::DiskFree => matches!(
            (s, k, b),
            (Ok, K::BandAtLeast50, Some(B::DiskAtLeast50))
                | (Ok, K::BandUnder50, Some(B::Disk30To50))
                | (Ok, K::BandUnder30, Some(B::Disk20To30))
                | (Warn, K::BandUnder20, Some(B::Disk10To20))
                | (Fail, K::BandUnder10, Some(B::DiskUnder10))
        ),
        C::StorageHealth | C::BackupStatus => fails(&[K::CheckFailed]) || warns(K::CheckFailed),
        C::RelayLag => banded(
            &[B::RelaySlotOk],
            &[B::RelayMissed1],
            &[B::RelayMissed2OrMore],
        ),
        C::QueueCapacity => banded(&[B::QueueUnder50], &[B::Queue50To80], &[B::QueueOver80]),
        C::EpochRunway => banded(
            &[B::EpochAtLeast14d],
            &[B::Epoch7To14d, B::Epoch1To7d],
            &[B::EpochNone],
        ),
        C::HolderLoss => banded(&[B::HoldersUpTo1], &[B::Holders2OrMore], &[]),
        C::KdSnapshotAge => {
            banded(&[B::KdUnder3d], &[B::Kd3To7d], &[B::KdOver7d])
                || (s == Fail && k == K::AttestationStale && b.is_none())
        }
        C::CertsExpiry => banded(
            &[B::CertOver30d, B::Cert7To30d],
            &[B::CertUnder7d],
            &[B::CertExpired],
        ),
        C::SecretPermissions => fails(&[K::PermissionMismatch]),
        C::SecretPlacement => fails(&[K::SecretViolation]),
        C::LoggingConfig => plain_ok || (s == Fail && b.is_none() && matches!(k, K::Logging(_))),
        C::UpdateStatus => {
            plain_ok
                || (s == Ok && k == K::UpdateAvailable && b.is_none())
                || warns(K::SecurityUpdatePending)
                || warns(K::MetadataStale)
        }
        C::SecurityFloor => fails(&[K::BelowFloor]),
        C::PlatformManifest => fails(&[
            K::PackageExtra,
            K::PackageMissing,
            K::PackageHash,
            K::PackageSource,
        ]),
        C::RunningManifest | C::Packages | C::Attestation | C::CanaryFiles => {
            fails(&[K::HashMismatch])
        }
        C::Intrusion => fails(&[K::Alarm]),
        C::ConfigChecker => fails(&[K::Exit20, K::Exit30]) || warns(K::Exit10),
        C::AttestInfrastructure => fails(&[K::Dangerous]) || warns(K::AttestationWarn),
        C::OperatorStatement => banded(
            &[B::StatementUnder25d],
            &[B::Statement25To30d],
            &[B::StatementOver30d],
        ),
        C::Custody => plain_ok || warns(K::CheckFailed),
    }
}
