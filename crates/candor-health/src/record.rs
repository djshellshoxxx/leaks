// SPDX-License-Identifier: AGPL-3.0-or-later
//! The result record of 32 §5.3. Every value is closed; the fields are private
//! so that only a permitted combination exists.

use candor_log::codes::HostRole;
use candor_log::ids::{DayStamp, MS_PER_DAY, UtcMillis};
use serde::ser::{SerializeSeq, SerializeStruct};
use serde::{Serialize, Serializer};

use crate::catalogue::{CheckId, applies_to, is_local_only};
use crate::outcome::{Outcome, allowed};

const MS_PER_MINUTE: u64 = 60_000;
const MAX_PART: u16 = 999;

/// `major.minor.patch`, each at most 999.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct AgentVersion([u16; 3]);

impl AgentVersion {
    /// `None` when a part is above 999.
    #[must_use]
    pub fn new(major: u16, minor: u16, patch: u16) -> Option<Self> {
        let v = [major, minor, patch];
        v.iter().all(|p| *p <= MAX_PART).then_some(Self(v))
    }

    fn text(self) -> String {
        let [a, b, c] = self.0;
        format!("{a}.{b}.{c}")
    }

    /// Only the canonical text form parses.
    pub(crate) fn parse(s: &str) -> Option<Self> {
        let mut parts = s.split('.').map(|p| {
            let digits = !p.is_empty() && p.len() <= 3 && p.bytes().all(|b| b.is_ascii_digit());
            digits.then(|| p.parse::<u16>().ok()).flatten()
        });
        let v = Self::new(parts.next()??, parts.next()??, parts.next()??)?;
        (parts.next().is_none() && v.text() == s).then_some(v)
    }
}

/// The agent's schedule time in whole minutes since the epoch (32 §5.1 rule 5).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct SchedMinute(u64);

impl SchedMinute {
    /// Rounded down; `None` past the last day `candor-log` accepts.
    fn of(t: UtcMillis) -> Option<Self> {
        let day = u32::try_from(t.0 / MS_PER_DAY).ok()?;
        DayStamp::from_days(day)?;
        Some(Self(t.0 / MS_PER_MINUTE))
    }

    fn time(self) -> UtcMillis {
        UtcMillis(self.0.saturating_mul(MS_PER_MINUTE))
    }

    fn text(self) -> String {
        let t = self.time();
        let minute = (t.0 % MS_PER_DAY) / MS_PER_MINUTE;
        format!("{}T{:02}:{:02}Z", t.day().iso(), minute / 60, minute % 60)
    }

    /// Only `YYYY-MM-DDTHH:MMZ` of a real date from 1970 parses.
    pub(crate) fn parse(s: &str) -> Option<Self> {
        let num = |from: usize, to: usize| -> Option<u32> {
            let p = s.get(from..to)?;
            p.bytes()
                .all(|b| b.is_ascii_digit())
                .then(|| p.parse().ok())
                .flatten()
        };
        let year = i32::try_from(num(0, 4)?).ok()?;
        let day = DayStamp::from_ymd(year, num(5, 7)?, num(8, 10)?)?;
        let (hour, minute) = (num(11, 13)?, num(14, 16)?);
        if hour > 23 || minute > 59 {
            return None;
        }
        let in_day = u64::from(hour.saturating_mul(60).saturating_add(minute));
        let v = Self::of(UtcMillis(
            day.start()
                .0
                .saturating_add(in_day.saturating_mul(MS_PER_MINUTE)),
        ))?;
        // Separators, length and padding: compare with the canonical form.
        (v.text() == s).then_some(v)
    }
}

/// Why a record cannot be built.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RecordError {
    /// The check does not run on that host, or may not report that outcome.
    NotAllowed,
    /// The result stays on the host ([`is_local_only`]).
    LocalOnly,
}

/// One result as it crosses the wire.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct HealthRecord {
    check: CheckId,
    host: HostRole,
    outcome: Outcome,
    sched: SchedMinute,
    version: AgentVersion,
}

impl HealthRecord {
    /// `scheduled` is rounded down to the minute.
    ///
    /// # Errors
    /// [`RecordError`] when the combination is not permitted.
    pub fn new(
        check: CheckId,
        host: HostRole,
        outcome: Outcome,
        scheduled: UtcMillis,
        version: AgentVersion,
    ) -> Result<Self, RecordError> {
        let sched = SchedMinute::of(scheduled).ok_or(RecordError::NotAllowed)?;
        Self::checked(check, host, outcome, sched, version)
    }

    pub(crate) fn checked(
        check: CheckId,
        host: HostRole,
        outcome: Outcome,
        sched: SchedMinute,
        version: AgentVersion,
    ) -> Result<Self, RecordError> {
        if !applies_to(check, host) || !allowed(check, outcome) {
            return Err(RecordError::NotAllowed);
        }
        if is_local_only(check) {
            return Err(RecordError::LocalOnly);
        }
        Ok(Self {
            check,
            host,
            outcome,
            sched,
            version,
        })
    }

    /// Check.
    #[must_use]
    pub fn check(&self) -> CheckId {
        self.check
    }

    /// Host role, never a host name.
    #[must_use]
    pub fn host(&self) -> HostRole {
        self.host
    }

    /// Result.
    #[must_use]
    pub fn outcome(&self) -> Outcome {
        self.outcome
    }

    /// Schedule time, on a minute boundary.
    #[must_use]
    pub fn scheduled(&self) -> UtcMillis {
        self.sched.time()
    }

    /// Agent version.
    #[must_use]
    pub fn version(&self) -> AgentVersion {
        self.version
    }
}

impl Serialize for HealthRecord {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let bucket = self.outcome.bucket();
        let len = if bucket.is_some() { 7 } else { 6 };
        let mut r = s.serialize_struct("HealthRecord", len)?;
        r.serialize_field("check_id", self.check.name())?;
        r.serialize_field("host_role", self.host.code())?;
        r.serialize_field("status", self.outcome.status().name())?;
        r.serialize_field("code", self.outcome.code().name())?;
        if let Some(b) = bucket {
            r.serialize_field("bucket", b.name())?;
        }
        r.serialize_field("sched_ts", &self.sched.text())?;
        r.serialize_field("agent_version", &self.version.text())?;
        r.end()
    }
}

struct Events<'a>(&'a [HealthRecord]);

impl Serialize for Events<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut seq = s.serialize_seq(Some(self.0.len()))?;
        for r in self.0 {
            seq.serialize_element(r)?;
        }
        seq.end()
    }
}

struct Batch<'a>(&'a [HealthRecord]);

impl Serialize for Batch<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut b = s.serialize_struct("Batch", 1)?;
        b.serialize_field("events", &Events(self.0))?;
        b.end()
    }
}

/// The body of `POST /collector/v1/events` (08 HE-02).
#[must_use]
pub fn encode_batch(records: &[HealthRecord]) -> Vec<u8> {
    // Only string fields into a Vec: serialisation cannot fail. An empty body
    // would be rejected by the collector, never read as "all passed".
    serde_json::to_vec(&Batch(records)).unwrap_or_default()
}
