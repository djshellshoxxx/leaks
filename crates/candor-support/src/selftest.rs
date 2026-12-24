// SPDX-License-Identifier: AGPL-3.0-or-later
//! Self-test result records (32 §5.1–§5.2) as closed enums.

use candor_log::codes::HostRole;
use candor_log::ids::UtcMillis;

macro_rules! names {
    ($(#[$m:meta])* $ty:ident { $($v:ident => $name:literal),+ $(,)? }) => {
        $(#[$m])*
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
        #[allow(missing_docs)]
        pub enum $ty { $($v),+ }

        impl $ty {
            /// Every variant.
            pub const ALL: &'static [Self] = &[$(Self::$v),+];

            /// Name as used in a bundle.
            #[must_use]
            pub const fn name(self) -> &'static str {
                match self { $(Self::$v => $name),+ }
            }
        }
    };
}

names!(
    /// Check id (32 §5.2).
    CheckId {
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
    }
);

impl CheckId {
    /// Results that follow relay, import or source-load activity. They are
    /// never put into a bundle, so no hour is ever attached to them
    /// (32 §8, RVW-B-06, 24 §9.4).
    #[must_use]
    pub const fn is_source_linked(self) -> bool {
        matches!(
            self,
            Self::RelayLag | Self::QueueCapacity | Self::IntakeDeletionList
        )
    }
}

names!(
    /// Check status.
    CheckStatus { Ok => "OK", Warn => "WARN", Fail => "FAIL" }
);

names!(
    /// The allowed `code` / `bucket` outputs of 32 §5.2.
    CheckDetail {
        DiskAtLeast50 => "DISK_GE_50",
        Disk30To50 => "DISK_30_50",
        Disk20To30 => "DISK_20_30",
        Disk10To20 => "DISK_10_20",
        DiskUnder10 => "DISK_LT_10",
        LatencyUnder5s => "LATENCY_LT_5S",
        Latency5To15s => "LATENCY_5_15S",
        Latency15To60s => "LATENCY_15_60S",
        LatencyOver60s => "LATENCY_GT_60S",
        ClockUnder1s => "CLOCK_LT_1S",
        Clock1To5s => "CLOCK_1_5S",
        Clock5To30s => "CLOCK_5_30S",
        ClockOver30s => "CLOCK_GT_30S",
        CertOver30d => "CERT_GT_30D",
        Cert7To30d => "CERT_7_30D",
        CertUnder7d => "CERT_LT_7D",
        CertExpired => "CERT_EXPIRED",
        PackageExtra => "EXTRA",
        PackageMissing => "MISSING",
        PackageHash => "HASH",
        PackageSource => "SOURCE",
        UpdateCurrent => "CURRENT",
        UpdateAvailable => "UPDATE_AVAILABLE",
        SecurityUpdatePending => "SECURITY_PENDING_GT_72H",
        MetadataStale => "METADATA_STALE_GT_7D",
        EpochAtLeast14d => "EPOCH_GE_14D",
        Epoch7To14d => "EPOCH_7_14D",
        Epoch1To7d => "EPOCH_1_7D",
        EpochNone => "EPOCH_0",
        HolderLossUpTo1 => "HOLDERS_0_1",
        HolderLoss2OrMore => "HOLDERS_GE_2",
        StatementUnder25d => "STATEMENT_LT_25D",
        Statement25To30d => "STATEMENT_25_30D",
        StatementOver30d => "STATEMENT_GT_30D",
        KdUnder3d => "KD_LT_3D",
        Kd3To7d => "KD_3_7D",
        KdOver7d => "KD_GT_7D",
    }
);

/// One result as delivered by the collector.
#[derive(Clone, Copy, Debug)]
pub struct SelfTestRecord {
    /// Check.
    pub check: CheckId,
    /// Host role (never a hostname).
    pub host: HostRole,
    /// Status.
    pub status: CheckStatus,
    /// Optional closed code or bucket.
    pub detail: Option<CheckDetail>,
    /// The agent's schedule time.
    pub scheduled_at: UtcMillis,
}
