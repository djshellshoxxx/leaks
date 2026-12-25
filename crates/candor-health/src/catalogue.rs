// SPDX-License-Identifier: AGPL-3.0-or-later
//! The check catalogue of 32 §5.2: names, hosts and cadence.

use std::time::Duration;

use candor_log::codes::HostRole;

macro_rules! checks {
    ($($v:ident => $name:literal),+ $(,)?) => {
        /// Check id (32 §5.2).
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
        #[allow(missing_docs)]
        pub enum CheckId { $($v),+ }

        impl CheckId {
            /// Every check.
            pub const ALL: &'static [Self] = &[$(Self::$v),+];

            /// Wire name.
            #[must_use]
            pub const fn name(self) -> &'static str {
                match self { $(Self::$v => $name),+ }
            }
        }
    };
}

checks!(
    TorDaemon => "tor.daemon",
    TorOnionPublished => "tor.onion_published",
    TorOnionReachable => "tor.onion_reachable",
    TorConfigHash => "tor.config_hash",
    TorPowVanguards => "tor.pow_vanguards",
    NetEgress => "net.egress",
    NetListeners => "net.listeners",
    ClockOffset => "clock.offset",
    ClockIndependentFloor => "clock.independent_floor",
    DiskFree => "storage.disk_free",
    StorageHealth => "storage.health",
    StorageFde => "storage.fde",
    RelayLag => "relay.lag",
    QueueCapacity => "intake.queue_capacity",
    BackupStatus => "backup.status",
    CryptoSelftest => "crypto.selftest",
    EpochRunway => "keys.epoch_runway",
    HolderLoss => "keys.holder_loss",
    KeyAvailability => "keys.availability",
    IntakeChaff => "intake.chaff",
    KdSnapshotAge => "kd.snapshot_age",
    IntakeDeletionList => "intake.deletion_list",
    CertsExpiry => "certs.expiry",
    SecretPermissions => "perm.secrets",
    SecretPlacement => "secret.placement",
    LoggingConfig => "logging.config",
    UpdateStatus => "update.status",
    SecurityFloor => "update.security_floor",
    PlatformManifest => "integrity.platform_manifest",
    RunningManifest => "integrity.running_manifest",
    Packages => "integrity.packages",
    Attestation => "integrity.attestation",
    Intrusion => "hw.intrusion",
    ConfigChecker => "config.checker",
    CanaryFiles => "canary.files",
    AttestInfrastructure => "attest.infrastructure",
    OperatorStatement => "governance.operator_statement",
    Custody => "governance.custody",
);

/// The "Host(s)" column of 32 §5.2. "all" means the three server roles; Desks do
/// not run the agent.
#[must_use]
pub fn applies_to(check: CheckId, host: HostRole) -> bool {
    use CheckId as C;
    use HostRole::{Core, Desk, Intake, Monitor};
    let hosts: &[HostRole] = match check {
        C::TorDaemon
        | C::TorConfigHash
        | C::CryptoSelftest
        | C::KeyAvailability
        | C::Attestation => &[Intake, Core],
        C::TorOnionPublished
        | C::TorPowVanguards
        | C::ClockIndependentFloor
        | C::QueueCapacity
        | C::IntakeChaff
        | C::KdSnapshotAge
        | C::RunningManifest => &[Intake],
        C::TorOnionReachable => &[Monitor],
        C::RelayLag
        | C::EpochRunway
        | C::HolderLoss
        | C::IntakeDeletionList
        | C::AttestInfrastructure
        | C::OperatorStatement
        | C::Custody => &[Core],
        C::BackupStatus => &[Core, Monitor],
        C::CanaryFiles => &[Core, Intake],
        C::NetEgress
        | C::NetListeners
        | C::ClockOffset
        | C::DiskFree
        | C::StorageHealth
        | C::StorageFde
        | C::CertsExpiry
        | C::SecretPermissions
        | C::SecretPlacement
        | C::LoggingConfig
        | C::UpdateStatus
        | C::SecurityFloor
        | C::PlatformManifest
        | C::Packages
        | C::Intrusion
        | C::ConfigChecker => &[Intake, Core, Monitor],
    };
    host != Desk && hosts.contains(&host)
}

/// Results that may not leave the host one by one: the intake queue fill is the
/// relay backlog, which leaves only inside the daily band (BE-073, ADR-038(5)).
#[must_use]
pub fn is_local_only(check: CheckId) -> bool {
    check == CheckId::QueueCapacity
}

/// How often a check runs.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Cadence {
    /// Mean interval.
    pub interval: Duration,
    /// Uniform jitter on either side of the interval.
    pub jitter: Duration,
}

/// The "Freq." column of 32 §5.2. Checks without a stated jitter get the ± 60 s
/// of §5.1. "Daily + after every update" and "at start" triggers are the
/// caller's: every check also runs when the agent starts.
#[must_use]
pub fn cadence(check: CheckId) -> Cadence {
    use CheckId as C;
    const MIN: u64 = 60;
    const HOUR: u64 = 3600;
    let (interval, jitter) = match check {
        C::TorOnionReachable => (15 * MIN, 5 * MIN),
        C::ClockIndependentFloor => (5 * MIN, MIN),
        C::TorConfigHash
        | C::NetEgress
        | C::QueueCapacity
        | C::SecretPermissions
        | C::Attestation => (15 * MIN, MIN),
        C::TorPowVanguards
        | C::StorageHealth
        | C::StorageFde
        | C::BackupStatus
        | C::EpochRunway
        | C::HolderLoss
        | C::KeyAvailability
        | C::KdSnapshotAge
        | C::LoggingConfig
        | C::UpdateStatus
        | C::SecurityFloor
        | C::RunningManifest => (HOUR, MIN),
        C::CryptoSelftest
        | C::IntakeChaff
        | C::CertsExpiry
        | C::PlatformManifest
        | C::Packages
        | C::ConfigChecker
        | C::AttestInfrastructure
        | C::OperatorStatement
        | C::Custody => (24 * HOUR, MIN),
        // "per slot" checks are polled at the base cadence.
        C::TorDaemon
        | C::TorOnionPublished
        | C::NetListeners
        | C::ClockOffset
        | C::DiskFree
        | C::RelayLag
        | C::IntakeDeletionList
        | C::SecretPlacement
        | C::Intrusion
        | C::CanaryFiles => (5 * MIN, MIN),
    };
    Cadence {
        interval: Duration::from_secs(interval),
        jitter: Duration::from_secs(jitter),
    }
}
