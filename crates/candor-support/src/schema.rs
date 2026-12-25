// SPDX-License-Identifier: AGPL-3.0-or-later
//! The complete bundle document. This file is the allow-list of fields: there
//! is no `String` in it, so no caller-supplied text can be carried. Sets give
//! a canonical order, which removes the order of events within an hour.

use std::collections::BTreeSet;

use candor_log::ids::UtcMillis;
use serde::{Serialize, Serializer};

use crate::events::SystemEvent;
use crate::pseudonym::{Digest, Pseudonym};

/// A UTC time truncated to the hour.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct HourStamp(UtcMillis);

impl HourStamp {
    pub(crate) fn of(t: UtcMillis) -> Self {
        Self(t.to_hour())
    }
}

impl Serialize for HourStamp {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let hour = (self.0.0 % 86_400_000) / 3_600_000;
        s.serialize_str(&format!("{}T{hour:02}:00Z", self.0.day().iso()))
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub(crate) enum ConfigValueOut {
    #[serde(rename = "clear")]
    Clear(&'static str),
    #[serde(rename = "value_hash")]
    Hashed(Digest),
    #[serde(rename = "address")]
    Address(Pseudonym),
}

#[derive(PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub(crate) struct VersionEntry {
    pub(crate) component: &'static str,
    pub(crate) version: [u16; 3],
}

#[derive(PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub(crate) struct PlatformEntry {
    pub(crate) host: &'static str,
    pub(crate) result: &'static str,
}

#[derive(PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub(crate) struct ConfigEntry {
    pub(crate) key: &'static str,
    pub(crate) class: &'static str,
    pub(crate) value: ConfigValueOut,
}

#[derive(PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub(crate) struct RuleEntry {
    pub(crate) rule: &'static str,
    pub(crate) class: &'static str,
}

#[derive(PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub(crate) struct SelfTestEntry {
    pub(crate) hour: HourStamp,
    pub(crate) host: &'static str,
    pub(crate) check: &'static str,
    pub(crate) status: &'static str,
    pub(crate) detail: Option<&'static str>,
}

#[derive(PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub(crate) struct EventEntry {
    pub(crate) hour: HourStamp,
    pub(crate) host: &'static str,
    pub(crate) event: SystemEvent,
}

#[derive(PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub(crate) struct ServiceEntry {
    pub(crate) host: &'static str,
    pub(crate) service: &'static str,
    pub(crate) status: &'static str,
}

#[derive(PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub(crate) struct ResourceEntry {
    pub(crate) host: &'static str,
    pub(crate) resource: &'static str,
    pub(crate) band: u8,
}

#[derive(Serialize)]
pub(crate) struct Document {
    pub(crate) schema: &'static str,
    pub(crate) created: HourStamp,
    pub(crate) origin: &'static str,
    pub(crate) versions: BTreeSet<VersionEntry>,
    pub(crate) sbom_sha256: Option<Digest>,
    pub(crate) platform_manifest: BTreeSet<PlatformEntry>,
    pub(crate) config: BTreeSet<ConfigEntry>,
    pub(crate) check_results: BTreeSet<RuleEntry>,
    pub(crate) self_tests: BTreeSet<SelfTestEntry>,
    pub(crate) system_events: BTreeSet<EventEntry>,
    pub(crate) services: BTreeSet<ServiceEntry>,
    pub(crate) resources: BTreeSet<ResourceEntry>,
}
