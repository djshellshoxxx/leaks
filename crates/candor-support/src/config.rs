// SPDX-License-Identifier: AGPL-3.0-or-later
//! The closed set of configuration keys (32 §7) and, per key, the values that
//! may appear in clear (RVW-B-18: enumerated and boolean values only).
//!
//! A key that is not listed cannot be named in a bundle. A value that is not
//! one of the listed tokens is hashed. Channel, role and tenant ids are never
//! part of a key name.

const BOOL: &[&str] = &["on", "off", "true", "false"];
/// Numbers, times, lists and other free values: always hashed.
const HASHED: &[&str] = &[];
const ATTESTED: &[&str] = &["attested_off", "on", "not_attested", "expired"];

macro_rules! config_keys {
    ($($v:ident => $name:literal, $tokens:expr;)+) => {
        /// A configuration key of 32 §7.
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
        #[allow(missing_docs)]
        pub enum ConfigKey { $($v),+ }

        impl ConfigKey {
            /// Every key.
            pub const ALL: &'static [Self] = &[$(Self::$v),+];

            /// Key name as in 32 §7.
            #[must_use]
            pub const fn name(self) -> &'static str {
                match self { $(Self::$v => $name),+ }
            }

            /// Values allowed in clear.
            #[must_use]
            pub const fn clear_values(self) -> &'static [&'static str] {
                match self { $(Self::$v => $tokens),+ }
            }
        }
    };
}

config_keys! {
    IntakeClearnetConfidential => "intake.clearnet_confidential", BOOL;
    TorPow => "tor.pow", BOOL;
    TorVanguards => "tor.vanguards", &["lite", "full"];
    TorLogLevel => "tor.log_level", &["warn", "notice", "info", "debug"];
    TierWEnabled => "intake.tier_w.enabled", BOOL;
    IntakeJsRequired => "intake.js_required", BOOL;
    MaxSubmissionSize => "intake.max_submission_size", HASHED;
    TierWStagingBytes => "intake.tierw_staging_bytes", HASHED;
    TierWDraftQuota => "intake.tier_w.draft_quota", HASHED;
    LoginFloor => "intake.login_floor", HASHED;
    DualRender => "evidence.dual_render", BOOL;
    RateLimits => "intake.rate_limits", &["defaults", "tuned", "disabled"];
    ResumableUploads => "intake.resumable_uploads", BOOL;
    UploadSessionTtl => "intake.upload_session_ttl", HASHED;
    PassphraseMultiReport => "intake.passphrase_multi_report", BOOL;
    MinRecipients => "intake.min_recipients", HASHED;
    CoiChecklist => "intake.coi_checklist", &["shown", "hidden"];
    ImportSlots => "relay.import_slots", HASHED;
    SlotCommitOffset => "relay.slot_commit_offset", HASHED;
    DelayedDelivery => "intake.delayed_delivery.enabled", BOOL;
    ChaffMeanInterval => "intake.chaff.mean_interval", HASHED;
    ChaffFollowupShare => "intake.chaff.followup_share", HASHED;
    Wordlists => "intake.passphrase.wordlists", HASHED;
    KdSnapshotMaxAge => "intake.kd_snapshot_max_age", HASHED;
    SealerAttestationMaxAge => "intake.sealer_attestation_max_age", HASHED;
    IdentifiedMode => "intake.identified_mode", &["offered", "not_offered"];
    NotifyMode => "notify.mode", &["off", "daily_digest", "hourly", "per_event"];
    NotifyDailyTime => "notify.daily_time", HASHED;
    NotifyTransport => "notify.transport",
        &["none", "smtp_pinned", "webhook_tor", "smtp_plaintext", "smtp_unpinned"];
    DiagnosticMode => "ir.diagnostic_mode", BOOL;
    JournaldIntakeStorage => "journald.intake_storage", &["volatile", "persistent"];
    SiemExport => "siem.export", BOOL;
    Telemetry => "telemetry", BOOL;
    RecoveryQuorum => "recovery_quorum", BOOL;
    CaseMinKeyHolders => "case.min_key_holders", HASHED;
    Retention => "retention", HASHED;
    BackupRetentionDays => "backup.retention_days", HASHED;
    OnlineRestoreTestKey => "backup.online_restore_test_key", BOOL;
    IncrementalBlobSets => "backup.incremental_blob_sets", BOOL;
    FdeUnlockMode => "fde.unlock_mode", &["U1", "U2", "U3", "U4", "U5", "U6", "U7"];
    Swap => "swap", &["off", "encrypted", "plain"];
    IntakeSnapshots => "hypervisor.intake_snapshots", BOOL;
    CoreVaultBackupExclusion => "infra.core_vault_backup_exclusion", ATTESTED;
    HypervisorSnapshotsCore => "infra.hypervisor_snapshots_core", ATTESTED;
    IntakePortMirroring => "infra.intake_port_mirroring", ATTESTED;
    IntakeLunSnapshots => "infra.intake_lun_snapshots", ATTESTED;
    BmcConsoleLogging => "infra.bmc_console_logging", ATTESTED;
    SealerConfidentialVm => "intake.sealer_confidential_vm", BOOL;
    SiteSignedUki => "boot.site_signed_uki", BOOL;
    CeSingleSeparation => "ce_single.separation", &["vms", "containers"];
    UplinkIndependent => "site.uplink_independent", BOOL;
    RcpPath => "rcp.path", &["rcp_onion", "rcp_lan"];
    RcpPathIndependent => "rcp.path.independent", &["rcp_onion", "rcp_lan_padded", "rcp_lan"];
    CustodyIndependentChannels => "custody.independent_channels", &["required", "managed_devices"];
    SyncedPasskeys => "auth.synced_passkeys", BOOL;
    TotpFallback => "auth.totp_fallback", BOOL;
    BreakGlass => "authz.break_glass", &["enabled", "disabled"];
    ViewerContainment => "viewer.containment", &["microvm", "airgapped", "system_app"];
    EdrSampleUpload => "edr.sample_upload_candor_paths", BOOL;
    MetricsKThreshold => "metrics.k_threshold", HASHED;
    ExternalWitness => "keydir.external_witness", BOOL;
    RosterTimelockDays => "kd.roster_timelock_days", HASHED;
    PublicationSlot => "kd.publication_slot", HASHED;
    CaseKeyCache => "desk.case_key_cache", BOOL;
    MetadataErasure => "case.metadata_erasure", BOOL;
    DeletionList => "intake.deletion_list", BOOL;
    AuditExportKey => "audit.export_key", &["customer", "vendor"];
    IntrusionAction => "intake.physical.intrusion_action", &["poweroff", "alert_only"];
    AutoSecurityUpdates => "updates.auto_security", &["on", "manual"];
    UpdateWindow => "update.window", HASHED;
    DeskDirectVendorMirror => "update.desk_direct_vendor_mirror", BOOL;
    SelftestSchedule => "selftest.schedule", HASHED;
    OfflineMaxAgeDays => "update.offline.max_age_days", HASHED;
    VendorRemoteAccess => "vendor.remote_access", &["off", "two_person", "standing"];
    Tenancy => "tenancy", &["dedicated", "shared"];
    CloudFlowLogs => "cloud.intake_flow_logs", BOOL;
    CloudProviderKms => "cloud.provider_kms_for_candor_keys", BOOL;
    BundleIntakeLogs => "support.bundle.include_intake_logs", BOOL;
    BundleRecipient => "support.bundle.recipient", &["vendor", "internal", "oversight"];
    SmallOrgMode => "smallorg.mode", &["automatic", "off"];
}

/// A configuration checker rule (`candorctl check`): rule id only, never the
/// checker's message.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub enum RuleId {
    /// A rule named after its 32 §7 key.
    Setting(ConfigKey),
    /// `intake.dedicated` (18 DEP-002).
    IntakeDedicated,
    /// `mon.no_uplink` (18 DEP-046).
    MonNoUplink,
    /// `attest.infrastructure` (32 §5.2).
    AttestInfrastructure,
}

impl RuleId {
    /// Rule name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Setting(k) => k.name(),
            Self::IntakeDedicated => "intake.dedicated",
            Self::MonNoUplink => "mon.no_uplink",
            Self::AttestInfrastructure => "attest.infrastructure",
        }
    }
}
