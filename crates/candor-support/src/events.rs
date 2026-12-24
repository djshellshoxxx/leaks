// SPDX-License-Identifier: AGPL-3.0-or-later
//! Allow-list over the audit catalogue: which SYSTEM events may enter a bundle
//! and which of their fields (32 §8, LOG-019).
//!
//! The default is exclusion: a catalogue variant added later is left out until
//! it is listed here.

use candor_log::codes::{CapacityResource, HealthCheck, HostRole, Service};
use candor_log::event::TimePolicy;
use candor_log::field::Version;
use candor_log::{AuditEvent, AuditField, EventClass};
use serde::Serialize;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(tag = "type")]
pub(crate) enum SystemEvent {
    #[serde(rename = "sys.service_started")]
    ServiceStarted(ServiceEvent),
    #[serde(rename = "sys.service_stopped")]
    ServiceStopped(ServiceEvent),
    #[serde(rename = "sys.service_crashed")]
    ServiceCrashed(ServiceEvent),
    #[serde(rename = "sys.health")]
    Health {
        service: &'static str,
        status: &'static str,
        check: &'static str,
    },
    #[serde(rename = "sys.capacity")]
    Capacity { resource: &'static str, band: u8 },
    #[serde(rename = "sys.tor_status")]
    TorStatus {
        bootstrapped: bool,
        onion_published: bool,
        pow_enabled: bool,
    },
    #[serde(rename = "sys.job")]
    Job {
        kind: &'static str,
        outcome: &'static str,
    },
    #[serde(rename = "sys.clock")]
    Clock { drift: &'static str, sources: u8 },
    #[serde(rename = "sys.sandbox_image")]
    SandboxImage { image_code: u16, age_days: u16 },
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub(crate) struct ServiceEvent {
    service: &'static str,
    version: [u16; 3],
    exit_code: Option<u8>,
}

pub(crate) fn version_parts(v: Version) -> [u16; 3] {
    let (a, b, c) = v.parts();
    [a, b, c]
}

/// Whether a capacity band of `host` may leave the instance. Intake memory
/// holds the Tier W staging area and intake disk the stored envelopes, so every
/// intake band follows source load, as queue fill does on any host (BE-073,
/// 24 §9.2 class H, 20 §13). This is stricter than the general "resource
/// bands" of 32 §8.
pub(crate) fn capacity_exportable(host: HostRole, resource: CapacityResource) -> bool {
    host != HostRole::Intake && resource != CapacityResource::Queue
}

/// The bundle form of `event` from `host`, or `None` if it must not leave the
/// instance.
pub(crate) fn allow(host: HostRole, event: &AuditEvent) -> Option<SystemEvent> {
    // Date-only events are those tied to imports or source load; they are
    // never given an hour, so they are not included at all.
    if event.class() != EventClass::System
        || event.is_import_related()
        || event.time_policy() == TimePolicy::DateOnly
    {
        return None;
    }
    let service_event = |s: Service, v: Version, exit: Option<u8>| {
        (s != Service::Relay).then(|| ServiceEvent {
            service: s.code(),
            version: version_parts(v),
            exit_code: exit,
        })
    };
    Some(match event {
        AuditEvent::SysServiceStarted {
            service,
            version,
            exit_code,
        } => SystemEvent::ServiceStarted(service_event(
            *service,
            *version,
            exit_code.map(|e| e.get()),
        )?),
        AuditEvent::SysServiceStopped {
            service,
            version,
            exit_code,
        } => SystemEvent::ServiceStopped(service_event(
            *service,
            *version,
            exit_code.map(|e| e.get()),
        )?),
        AuditEvent::SysServiceCrashed {
            service,
            version,
            exit_code,
        } => SystemEvent::ServiceCrashed(service_event(
            *service,
            *version,
            exit_code.map(|e| e.get()),
        )?),
        AuditEvent::SysHealth {
            service,
            status,
            check_code,
        } => {
            if *service == Service::Relay
                || *check_code == HealthCheck::RelaySchedule
                || check_code.is_source_load_derived()
                || (host == HostRole::Intake && *check_code == HealthCheck::Disk)
            {
                return None;
            }
            SystemEvent::Health {
                service: service.code(),
                status: status.code(),
                check: check_code.code(),
            }
        }
        AuditEvent::SysCapacity {
            resource,
            percent_bucket,
        } => {
            if !capacity_exportable(host, *resource) {
                return None;
            }
            SystemEvent::Capacity {
                resource: resource.code(),
                band: percent_bucket.value(),
            }
        }
        AuditEvent::SysTorStatus {
            bootstrap_percent,
            onion_published,
            pow_enabled,
        } => SystemEvent::TorStatus {
            bootstrapped: matches!(
                bootstrap_percent.to_value(),
                candor_log::cbor::Value::Uint(100)
            ),
            onion_published: *onion_published,
            pow_enabled: *pow_enabled,
        },
        AuditEvent::SysJob { job_kind, outcome } => SystemEvent::Job {
            kind: job_kind.code(),
            outcome: outcome.code(),
        },
        AuditEvent::SysClock {
            drift_ms_bucket,
            source_count,
        } => SystemEvent::Clock {
            drift: drift_ms_bucket.code(),
            sources: source_count.get(),
        },
        AuditEvent::SysSandboxImage {
            image_name,
            age_days,
        } => SystemEvent::SandboxImage {
            image_code: image_name.get(),
            age_days: age_days.get(),
        },
        _ => return None,
    })
}
