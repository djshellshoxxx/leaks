// SPDX-License-Identifier: AGPL-3.0-or-later
//! Set types, zones, content allow-lists and retention (19 §3, §8).

use crate::error::{Error, Result};
use serde::{Deserialize, Serialize};

/// A backup set type (19 §3). BS-ANCHOR is not listed: anchors are signed objects, not
/// encrypted sets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum SetType {
    /// Case database dump, blobs, key directory and audit store. Never the vault.
    #[serde(rename = "BS-CORE")]
    Core,
    /// Fixed-cadence WAL bundles.
    #[serde(rename = "BS-CORE-WAL")]
    CoreWal,
    /// Source accounts, deletion list and intake metadata. Never envelopes.
    #[serde(rename = "BS-INTAKE")]
    Intake,
    /// Erasure Key Vault export (at most 14 days on every tier).
    #[serde(rename = "BS-ERASURE")]
    Erasure,
    /// Onion keys and other host secrets. Offline media only.
    #[serde(rename = "BS-SECRETS")]
    Secrets,
    /// Non-secret configuration and manifests.
    #[serde(rename = "BS-CONFIG")]
    Config,
    /// Signed erasure log.
    #[serde(rename = "BS-ERASELOG")]
    EraseLog,
}

/// The producing role (19 §9: every zone produces its own sets).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProducerRole {
    /// H-CORE.
    Core,
    /// H-INTAKE.
    Intake,
    /// WS-ADM.
    Admin,
}

/// Class of the offline backup key a set is wrapped to (19 §4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum KeyClass {
    /// BK-DATA.
    Data = 1,
    /// BK-SECRETS.
    Secrets = 2,
}

/// What an item inside a set is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ItemKind {
    /// Logical database dump (`pg_dump -Fc`).
    DatabaseDump = 1,
    /// One exported table.
    Table = 2,
    /// One ciphertext object of the blob store.
    Blob = 3,
    /// Key directory and transparency log.
    KeyDirectory = 4,
    /// Audit store.
    AuditStore = 5,
    /// PostgreSQL WAL segment.
    WalSegment = 6,
    /// Vault export: Erasure Keys, readable only through the set encryption.
    VaultExport = 7,
    /// Signed erasure log.
    ErasureLog = 8,
    /// Configuration file or manifest.
    ConfigFile = 9,
    /// Host secret other than an onion key.
    Secret = 10,
    /// Onion service key. Withheld in a restore after hostile compromise (DR-004).
    OnionKey = 11,
}

impl ItemKind {
    pub(crate) fn from_u8(v: u8) -> Result<Self> {
        Ok(match v {
            1 => Self::DatabaseDump,
            2 => Self::Table,
            3 => Self::Blob,
            4 => Self::KeyDirectory,
            5 => Self::AuditStore,
            6 => Self::WalSegment,
            7 => Self::VaultExport,
            8 => Self::ErasureLog,
            9 => Self::ConfigFile,
            10 => Self::Secret,
            11 => Self::OnionKey,
            _ => return Err(Error::Malformed("item kind")),
        })
    }

    /// Manifest key under which items of this kind are counted; `None` counts per name.
    pub(crate) const fn count_key(self) -> Option<&'static str> {
        match self {
            Self::Table => None,
            Self::DatabaseDump => Some("database_dumps"),
            Self::KeyDirectory => Some("key_directory_entries"),
            Self::AuditStore => Some("audit_entries"),
            Self::Blob => Some("blobs"),
            Self::WalSegment => Some("wal_segments"),
            Self::VaultExport => Some("vault_records"),
            Self::ErasureLog => Some("erasure_log_entries"),
            Self::ConfigFile => Some("config_files"),
            Self::Secret | Self::OnionKey => Some("secrets"),
        }
    }
}

/// Count keys that a table name may not take.
pub(crate) const RESERVED_COUNT_KEYS: [&str; 9] = [
    "database_dumps",
    "key_directory_entries",
    "audit_entries",
    "blobs",
    "wal_segments",
    "vault_records",
    "erasure_log_entries",
    "config_files",
    "secrets",
];

/// Names under which the intake deletion list may appear in BS-INTAKE: 19 §3 and
/// 09 §5.6 use different names for the same table.
pub(crate) const DELETION_LIST_TABLES: [&str; 2] = ["deletion_list", "deletion_tombstone"];
const INTAKE_TABLES: [&str; 2] = ["source_account", "intake_meta"];

impl SetType {
    /// Every set type.
    pub const ALL: [Self; 7] = [
        Self::Core,
        Self::CoreWal,
        Self::Intake,
        Self::Erasure,
        Self::Secrets,
        Self::Config,
        Self::EraseLog,
    ];

    /// Smallest size class in segments (19 §5.2, §5.3).
    #[must_use]
    pub const fn min_segments(self) -> u32 {
        match self {
            Self::CoreWal => 1,
            _ => 4,
        }
    }

    /// The offline key class the set must be wrapped to.
    #[must_use]
    pub const fn key_class(self) -> KeyClass {
        match self {
            Self::Secrets => KeyClass::Secrets,
            _ => KeyClass::Data,
        }
    }

    /// Whether `role` may produce this set.
    #[must_use]
    pub const fn allows_role(self, role: ProducerRole) -> bool {
        match self {
            Self::Core | Self::CoreWal | Self::Erasure | Self::EraseLog => {
                matches!(role, ProducerRole::Core)
            }
            Self::Intake => matches!(role, ProducerRole::Intake),
            Self::Config => matches!(role, ProducerRole::Admin),
            Self::Secrets => true,
        }
    }

    /// Content allow-list. Checked when a set is written and again when it is restored:
    /// the vault never enters BS-CORE or WAL (BAK-028) and BS-INTAKE holds exactly three
    /// tables (BAK-031).
    #[must_use]
    pub fn allows_item(self, kind: ItemKind, name: &str) -> bool {
        match self {
            Self::Core => {
                matches!(
                    kind,
                    ItemKind::DatabaseDump
                        | ItemKind::Table
                        | ItemKind::Blob
                        | ItemKind::KeyDirectory
                        | ItemKind::AuditStore
                ) && (kind == ItemKind::Blob || !names_vault(name))
            }
            Self::CoreWal => kind == ItemKind::WalSegment,
            Self::Intake => {
                kind == ItemKind::Table
                    && (INTAKE_TABLES.contains(&name) || DELETION_LIST_TABLES.contains(&name))
            }
            Self::Erasure => kind == ItemKind::VaultExport,
            Self::Secrets => matches!(kind, ItemKind::Secret | ItemKind::OnionKey),
            Self::Config => kind == ItemKind::ConfigFile,
            Self::EraseLog => kind == ItemKind::ErasureLog,
        }
    }
}

/// BS-CORE must not even declare rows of a table that looks like the vault.
pub(crate) fn names_vault(name: &str) -> bool {
    name.split(['.', '_', '-'])
        .any(|part| matches!(part, "ekv" | "vault"))
}

/// Retention per set type in days (19 §8).
///
/// There is no legal-hold input on purpose: a hold is kept in production by keeping the
/// case key and never extends backup retention (BAK-020).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetentionPolicy {
    core_days: u32,
}

/// Hard limit of every copy of the Erasure Key Vault (BAK-028).
pub const ERASURE_MAX_DAYS: u32 = 14;
const CORE_DEFAULT_DAYS: u32 = 35;
const CORE_ADVANCED_MAX_DAYS: u32 = 366;

impl Default for RetentionPolicy {
    fn default() -> Self {
        Self {
            core_days: CORE_DEFAULT_DAYS,
        }
    }
}

impl RetentionPolicy {
    /// ADVANCED setting: keep BS-CORE for longer than 35 days, at most 12 months. Only
    /// BS-CORE (and with it the erasure log) can be extended.
    pub fn advanced_core_days(days: u32) -> Result<Self> {
        if (1..=CORE_ADVANCED_MAX_DAYS).contains(&days) {
            Ok(Self { core_days: days })
        } else {
            Err(Error::Policy("BS-CORE retention out of range"))
        }
    }

    /// Days a set of type `t` is retained. BS-SECRETS is generation-based and offline
    /// only, so it carries no lock.
    #[must_use]
    pub const fn days(self, t: SetType) -> u32 {
        match t {
            SetType::Core => self.core_days,
            SetType::CoreWal | SetType::Intake => 14,
            SetType::Erasure => ERASURE_MAX_DAYS,
            // Longest BS-CORE retention + 7 days (BAK-033).
            SetType::EraseLog => self.core_days.saturating_add(7),
            SetType::Config => 90,
            SetType::Secrets => 0,
        }
    }

    /// Days an anchor is retained (7 years).
    #[must_use]
    pub const fn anchor_days(self) -> u32 {
        2557
    }
}

/// Item name rule: 1 to 128 bytes of `[a-z0-9_.-]`, no leading dot, no `..`. A restore
/// target can therefore never be steered to another path by a name.
pub(crate) fn check_item_name(name: &str) -> Result<()> {
    let ok = (1..=128).contains(&name.len())
        && !name.starts_with('.')
        && !name.contains("..")
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_.-".contains(&b));
    if ok {
        Ok(())
    } else {
        Err(Error::Malformed("item name"))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    /// 19 §8 table; BAK-019, BAK-028, BAK-033.
    #[test]
    fn retention_table() {
        let p = RetentionPolicy::default();
        let v: Vec<u32> = SetType::ALL.iter().map(|t| p.days(*t)).collect();
        assert_eq!(v, [35, 14, 14, 14, 0, 90, 42]);
        let adv = RetentionPolicy::advanced_core_days(366).unwrap();
        assert_eq!(adv.days(SetType::Erasure), 14, "never extended");
        assert_eq!(adv.days(SetType::Intake), 14);
        assert_eq!(adv.days(SetType::EraseLog), 373);
        assert!(RetentionPolicy::advanced_core_days(367).is_err());
        assert!(RetentionPolicy::advanced_core_days(0).is_err());
    }

    /// BAK-028, BAK-031, BAK-004.
    #[test]
    fn content_allow_lists() {
        use ItemKind::*;
        assert!(SetType::Core.allows_item(DatabaseDump, "case_db"));
        assert!(!SetType::Core.allows_item(VaultExport, "x"));
        assert!(!SetType::Core.allows_item(Table, "ekv.record"));
        assert!(!SetType::Core.allows_item(OnionKey, "source"));
        assert!(!SetType::CoreWal.allows_item(VaultExport, "x"));
        assert!(SetType::Intake.allows_item(Table, "source_account"));
        for t in ["envelope", "reply", "chaff", "upload_session", "draft_part"] {
            assert!(!SetType::Intake.allows_item(Table, t), "{t}");
        }
        assert!(!SetType::Intake.allows_item(Blob, "source_account"));
        assert_eq!(SetType::Secrets.key_class(), KeyClass::Secrets);
    }

    #[test]
    fn names_cannot_traverse() {
        for bad in [
            "", ".", "..", "a/b", "a..b", ".hidden", "A", "a b", "a\\b", "\u{e9}",
        ] {
            assert!(check_item_name(bad).is_err(), "{bad}");
        }
        assert!(check_item_name("case_db.v3-1").is_ok());
        assert!(check_item_name(&"a".repeat(129)).is_err());
    }
}
