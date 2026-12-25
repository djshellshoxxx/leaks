// SPDX-License-Identifier: AGPL-3.0-or-later
//! Allow-list intake. Every method takes typed values; the only free strings
//! are configuration values, which are either matched against the key's closed
//! token list or replaced by a keyed hash or address pseudonym.

use std::collections::BTreeSet;

use candor_log::AuditEvent;
use candor_log::codes::{
    CapacityResource, Component, ConfigClass, HealthStatus, HostRole, Service,
};
use candor_log::field::{PercentBucket, Version};
use candor_log::ids::UtcMillis;

use crate::config::{ConfigKey, RuleId};
use crate::error::{Error, Result};
use crate::events;
use crate::prepared::PreparedBundle;
use crate::pseudonym::{BundleKey, Digest};
use crate::scan::Canaries;
use crate::schema::{
    ConfigEntry, ConfigValueOut, Document, EventEntry, HourStamp, PlatformEntry, ResourceEntry,
    RuleEntry, SelfTestEntry, ServiceEntry, VersionEntry,
};
use crate::selftest::SelfTestRecord;

/// Schema name written into every bundle.
const SCHEMA: &str = "candor-support-bundle/1";
/// Logs and self-test results older than this are not included (32 §8).
const WINDOW_MS: u64 = 7 * 86_400_000;
/// Longest accepted configuration value.
const MAX_VALUE_LEN: usize = 4096;
/// Entry bound per section; exceeding it aborts rather than truncates.
const MAX_ENTRIES: usize = 20_000;
/// Bound on the rendered bundle.
pub(crate) const MAX_TEXT_LEN: usize = 8 * 1024 * 1024;

/// Where the bundle is made.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Origin {
    /// `candorctl support-bundle` on a server.
    Server,
    /// Candor Desk diagnostics.
    Desk {
        /// The user is a member of an INDEPENDENT channel (RVW-C-13).
        independent_channel_member: bool,
    },
}

impl Origin {
    /// Fixed-width tag bound into the confirmation challenge.
    pub(crate) const fn tag(self) -> u8 {
        match self {
            Self::Server => 0,
            Self::Desk {
                independent_channel_member: false,
            } => 1,
            Self::Desk {
                independent_channel_member: true,
            } => 2,
        }
    }
}

/// Builder options.
#[derive(Clone, Copy, Debug)]
pub struct Options {
    /// Origin.
    pub origin: Origin,
    /// CFG `support.bundle.include_intake_logs` (ADVANCED, default off).
    pub include_intake_logs: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            origin: Origin::Server,
            include_intake_logs: false,
        }
    }
}

/// Whether an offered record entered the bundle.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Inclusion {
    /// It is in the bundle.
    Included,
    /// The allow-list, the host rule or the time window left it out.
    Excluded,
}

/// Platform Manifest comparison result (32 §5.2).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PlatformResult {
    /// Installed set equals the manifest.
    Match,
    /// Extra package.
    Extra,
    /// Missing package.
    Missing,
    /// Hash mismatch.
    Hash,
    /// Unapproved package source.
    Source,
}

impl PlatformResult {
    const fn name(self) -> &'static str {
        match self {
            Self::Match => "OK",
            Self::Extra => "EXTRA",
            Self::Missing => "MISSING",
            Self::Hash => "HASH",
            Self::Source => "SOURCE",
        }
    }
}

fn insert<T: Ord>(set: &mut BTreeSet<T>, value: T) -> Result<()> {
    set.insert(value);
    if set.len() > MAX_ENTRIES {
        return Err(Error::TooLarge);
    }
    Ok(())
}

/// Collects allow-listed facts for one bundle.
pub struct BundleBuilder {
    key: BundleKey,
    now: UtcMillis,
    options: Options,
    doc: Document,
}

impl core::fmt::Debug for BundleBuilder {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("BundleBuilder(..)")
    }
}

impl BundleBuilder {
    /// A new bundle with a fresh HMAC key.
    pub fn new(now: UtcMillis, options: Options) -> Result<Self> {
        let key = BundleKey::generate(now.day())?;
        let origin = match options.origin {
            Origin::Server => "server",
            Origin::Desk { .. } => "desk",
        };
        Ok(Self {
            key,
            now,
            options,
            doc: Document {
                schema: SCHEMA,
                created: HourStamp::of(now),
                origin,
                versions: BTreeSet::new(),
                sbom_sha256: None,
                platform_manifest: BTreeSet::new(),
                config: BTreeSet::new(),
                check_results: BTreeSet::new(),
                self_tests: BTreeSet::new(),
                system_events: BTreeSet::new(),
                services: BTreeSet::new(),
                resources: BTreeSet::new(),
            },
        })
    }

    /// A component version.
    pub fn version(&mut self, component: Component, version: Version) -> Result<()> {
        insert(
            &mut self.doc.versions,
            VersionEntry {
                component: component.code(),
                version: events::version_parts(version),
            },
        )
    }

    /// SHA-256 of the release SBOM.
    pub fn sbom_hash(&mut self, sha256: [u8; 32]) {
        self.doc.sbom_sha256 = Some(Digest(sha256));
    }

    /// A Platform Manifest comparison result.
    pub fn platform_result(&mut self, host: HostRole, result: PlatformResult) -> Result<()> {
        insert(
            &mut self.doc.platform_manifest,
            PlatformEntry {
                host: host.code(),
                result: result.name(),
            },
        )
    }

    /// An effective configuration value. `value` appears in clear only if it
    /// equals one of [`ConfigKey::clear_values`].
    pub fn config(&mut self, key: ConfigKey, class: ConfigClass, value: &str) -> Result<()> {
        if value.len() > MAX_VALUE_LEN {
            return Err(Error::TooLarge);
        }
        let out = if let Some(token) = key.clear_values().iter().find(|t| **t == value) {
            ConfigValueOut::Clear(token)
        } else if let Some(address) = self.key.address_pseudonym(value)? {
            ConfigValueOut::Address(address)
        } else {
            ConfigValueOut::Hashed(self.key.value_hash(key.name(), value)?)
        };
        insert(
            &mut self.doc.config,
            ConfigEntry {
                key: key.name(),
                class: class.code(),
                value: out,
            },
        )
    }

    /// A configuration checker finding: rule id and class only.
    pub fn check_result(&mut self, rule: RuleId, class: ConfigClass) -> Result<()> {
        insert(
            &mut self.doc.check_results,
            RuleEntry {
                rule: rule.name(),
                class: class.code(),
            },
        )
    }

    fn in_window(&self, t: UtcMillis) -> bool {
        t <= self.now && self.now.0.saturating_sub(t.0) <= WINDOW_MS
    }

    /// A self-test result.
    pub fn self_test(&mut self, record: SelfTestRecord) -> Result<Inclusion> {
        if record.is_source_linked() || !self.in_window(record.scheduled_at) {
            return Ok(Inclusion::Excluded);
        }
        insert(
            &mut self.doc.self_tests,
            SelfTestEntry {
                hour: HourStamp::of(record.scheduled_at),
                host: record.host.code(),
                check: record.check.name(),
                status: record.status.name(),
                detail: record.exportable_detail().map(|d| d.name()),
            },
        )?;
        Ok(Inclusion::Included)
    }

    /// Whether logs from `host` belong in this bundle.
    fn log_host_allowed(&self, host: HostRole) -> bool {
        match (self.options.origin, host) {
            (Origin::Server, HostRole::Core | HostRole::Monitor) => true,
            (Origin::Server, HostRole::Intake) => self.options.include_intake_logs,
            (Origin::Desk { .. }, HostRole::Desk) => true,
            _ => false,
        }
    }

    /// An audit log record. Only allow-listed SYSTEM events are kept, at hour
    /// precision, without their order or multiplicity within the hour.
    /// `host` is the host that emitted the record, not one that forwarded it:
    /// the source-load rules depend on it.
    pub fn event(
        &mut self,
        host: HostRole,
        at: UtcMillis,
        event: &AuditEvent,
    ) -> Result<Inclusion> {
        if !self.log_host_allowed(host) || !self.in_window(at) {
            return Ok(Inclusion::Excluded);
        }
        let Some(event) = events::allow(host, event) else {
            return Ok(Inclusion::Excluded);
        };
        insert(
            &mut self.doc.system_events,
            EventEntry {
                hour: HourStamp::of(at),
                host: host.code(),
                event,
            },
        )?;
        Ok(Inclusion::Included)
    }

    /// The current state of a service.
    pub fn service_state(
        &mut self,
        host: HostRole,
        service: Service,
        status: HealthStatus,
    ) -> Result<()> {
        insert(
            &mut self.doc.services,
            ServiceEntry {
                host: host.code(),
                service: service.code(),
                status: status.code(),
            },
        )
    }

    /// A resource utilisation band of `host`. Queue fill and every intake band
    /// follow source load and are left out.
    pub fn resource_band(
        &mut self,
        host: HostRole,
        resource: CapacityResource,
        band: PercentBucket,
    ) -> Result<Inclusion> {
        if !events::capacity_exportable(host, resource) {
            return Ok(Inclusion::Excluded);
        }
        insert(
            &mut self.doc.resources,
            ResourceEntry {
                host: host.code(),
                resource: resource.code(),
                band: band.value(),
            },
        )?;
        Ok(Inclusion::Included)
    }

    /// Render the bundle and scan the exact bytes. Any hit aborts.
    pub fn finish(self, canaries: &Canaries) -> Result<PreparedBundle> {
        // Serializing this document cannot fail; treat failure as a bound.
        let text = serde_json::to_string_pretty(&self.doc).map_err(|_| Error::TooLarge)?;
        if text.len() > MAX_TEXT_LEN {
            return Err(Error::TooLarge);
        }
        canaries.scan(&text).map_err(Error::ScanHit)?;
        Ok(PreparedBundle::new(
            text,
            self.key,
            self.options.origin,
            self.now.day(),
        ))
    }
}
