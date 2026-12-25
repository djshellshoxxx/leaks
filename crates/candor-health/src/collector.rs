// SPDX-License-Identifier: AGPL-3.0-or-later
//! The receiving side on H-MON (32 §5.1, OPS-001, API-031, 08 HE-02). A body is
//! accepted whole or not at all, and a refusal carries nothing from the input.

use std::collections::BTreeMap;
use std::fmt;

use candor_log::codes::HostRole;
use candor_log::ids::{DayStamp, MS_PER_DAY, UtcMillis};
use serde::de::{Deserialize, Deserializer, Error, IgnoredAny, MapAccess, SeqAccess, Visitor};

use crate::catalogue::CheckId;
use crate::outcome::{Bucket, Code, Outcome, Status};
use crate::policy::{Alert, alert};
use crate::record::{AgentVersion, HealthRecord, RecordError, SchedMinute};

/// Largest request body.
pub const MAX_BODY: usize = 256 * 1024;
/// Most events per request (08 HE-02).
pub const MAX_BATCH: usize = 500;
/// Most agents tracked.
pub const MAX_AGENTS: usize = 64;
/// Requests per agent per minute (08 HE-02).
const MAX_PER_MINUTE: u32 = 60;
/// Days a result is kept (32 §5.1 rule 6).
const RETENTION_DAYS: u32 = 30;

/// Why a request was refused.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Reject {
    /// Body above [`MAX_BODY`].
    TooLarge,
    /// A byte that no valid body needs: non-ASCII, control or escape.
    Encoding,
    /// Not the schema: syntax, unknown, duplicate or missing field, or a value
    /// outside its closed set.
    Malformed,
    /// No events, or more than [`MAX_BATCH`].
    BatchSize,
    /// The check may not report that from that host.
    NotAllowed,
    /// A result that must stay on its host.
    LocalOnly,
    /// The claimed host role is not the certificate's.
    WrongHost,
    /// Too many requests from this agent.
    RateLimited,
    /// Too many agents.
    Capacity,
}

/// A closed value given as a plain string. No other JSON form is accepted.
struct Named<T>(T);

trait FromName: Sized {
    fn from_name(s: &str) -> Option<Self>;
}

fn find<T>(all: impl IntoIterator<Item = T>, name: impl Fn(&T) -> &str, s: &str) -> Option<T> {
    all.into_iter().find(|v| name(v) == s)
}

impl FromName for CheckId {
    fn from_name(s: &str) -> Option<Self> {
        find(Self::ALL.iter().copied(), |v| v.name(), s)
    }
}
impl FromName for Status {
    fn from_name(s: &str) -> Option<Self> {
        find(Self::ALL.iter().copied(), |v| v.name(), s)
    }
}
impl FromName for Bucket {
    fn from_name(s: &str) -> Option<Self> {
        find(Self::ALL.iter().copied(), |v| v.name(), s)
    }
}
impl FromName for Code {
    fn from_name(s: &str) -> Option<Self> {
        find(Self::all(), |v| v.name(), s)
    }
}
impl FromName for HostRole {
    fn from_name(s: &str) -> Option<Self> {
        find(Self::ALL.iter().copied(), |v| v.code(), s)
    }
}
impl FromName for SchedMinute {
    fn from_name(s: &str) -> Option<Self> {
        Self::parse(s)
    }
}
impl FromName for AgentVersion {
    fn from_name(s: &str) -> Option<Self> {
        Self::parse(s)
    }
}

impl<'de, T: FromName> Deserialize<'de> for Named<T> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V<T>(std::marker::PhantomData<T>);
        impl<T: FromName> Visitor<'_> for V<T> {
            type Value = Named<T>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a registered value")
            }
            fn visit_str<E: Error>(self, s: &str) -> Result<Self::Value, E> {
                T::from_name(s)
                    .map(Named)
                    .ok_or_else(|| E::custom("unregistered value"))
            }
        }
        d.deserialize_str(V(std::marker::PhantomData))
    }
}

struct Wire {
    check: CheckId,
    host: HostRole,
    outcome: Outcome,
    sched: SchedMinute,
    version: AgentVersion,
}

fn put<'de, A: MapAccess<'de>, T: Deserialize<'de>>(
    slot: &mut Option<T>,
    map: &mut A,
) -> Result<(), A::Error> {
    if slot.is_some() {
        return Err(A::Error::custom("duplicate field"));
    }
    *slot = Some(map.next_value()?);
    Ok(())
}

fn need<T, E: Error>(v: Option<T>) -> Result<T, E> {
    v.ok_or_else(|| E::custom("missing field"))
}

/// Written by hand: a derived struct would also accept a positional array.
impl<'de> Deserialize<'de> for Wire {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Wire;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a result record")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Wire, A::Error> {
                let mut check: Option<Named<CheckId>> = None;
                let mut host: Option<Named<HostRole>> = None;
                let mut status: Option<Named<Status>> = None;
                let mut code: Option<Named<Code>> = None;
                let mut bucket: Option<Option<Named<Bucket>>> = None;
                let mut sched: Option<Named<SchedMinute>> = None;
                let mut version: Option<Named<AgentVersion>> = None;
                while let Some(key) = map.next_key::<&str>()? {
                    match key {
                        "check_id" => put(&mut check, &mut map)?,
                        "host_role" => put(&mut host, &mut map)?,
                        "status" => put(&mut status, &mut map)?,
                        "code" => put(&mut code, &mut map)?,
                        "bucket" => put(&mut bucket, &mut map)?,
                        "sched_ts" => put(&mut sched, &mut map)?,
                        "agent_version" => put(&mut version, &mut map)?,
                        _ => return Err(A::Error::custom("unknown field")),
                    }
                }
                Ok(Wire {
                    check: need(check)?.0,
                    host: need(host)?.0,
                    outcome: Outcome::new(
                        need(status)?.0,
                        need(code)?.0,
                        bucket.flatten().map(|b| b.0),
                    ),
                    sched: need(sched)?.0,
                    version: need(version)?.0,
                })
            }
        }
        d.deserialize_map(V)
    }
}

/// At most [`MAX_BATCH`] records are kept; `over` marks a longer list.
struct Events {
    records: Vec<Wire>,
    over: bool,
}

impl<'de> Deserialize<'de> for Events {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Events;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a list of result records")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Events, A::Error> {
                let mut records = Vec::new();
                while records.len() < MAX_BATCH {
                    let Some(r) = seq.next_element()? else {
                        return Ok(Events {
                            records,
                            over: false,
                        });
                    };
                    records.push(r);
                }
                let mut over = false;
                while seq.next_element::<IgnoredAny>()?.is_some() {
                    over = true;
                }
                Ok(Events { records, over })
            }
        }
        d.deserialize_seq(V)
    }
}

struct Envelope(Events);

impl<'de> Deserialize<'de> for Envelope {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Envelope;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an event batch")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Envelope, A::Error> {
                let mut events: Option<Events> = None;
                while let Some(key) = map.next_key::<&str>()? {
                    match key {
                        "events" => put(&mut events, &mut map)?,
                        _ => return Err(A::Error::custom("unknown field")),
                    }
                }
                Ok(Envelope(need(events)?))
            }
        }
        d.deserialize_map(V)
    }
}

/// Parse a request body.
///
/// # Errors
/// [`Reject`]; one bad record refuses the whole body.
pub fn decode_batch(body: &[u8]) -> Result<Vec<HealthRecord>, Reject> {
    if body.len() > MAX_BODY {
        return Err(Reject::TooLarge);
    }
    let plain = |b: &u8| matches!(b, b' '..=b'~' | b'\n' | b'\r' | b'\t') && *b != b'\\';
    if !body.iter().all(plain) {
        return Err(Reject::Encoding);
    }
    // The parser's message can quote the input, so it is dropped here.
    let Envelope(events) = serde_json::from_slice(body).map_err(|_| Reject::Malformed)?;
    if events.over || events.records.is_empty() {
        return Err(Reject::BatchSize);
    }
    events
        .records
        .into_iter()
        .map(|w| {
            HealthRecord::checked(w.check, w.host, w.outcome, w.sched, w.version).map_err(|e| {
                match e {
                    RecordError::NotAllowed => Reject::NotAllowed,
                    RecordError::LocalOnly => Reject::LocalOnly,
                }
            })
        })
        .collect()
}

/// Who is sending, taken from the mTLS certificate by the transport (INC-103).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct AgentIdentity {
    /// Certified host role.
    pub role: HostRole,
    /// Certified opaque host id.
    pub agent: [u8; 16],
}

/// Latest result per agent and check, in memory.
#[derive(Debug, Default)]
pub struct Collector {
    latest: BTreeMap<([u8; 16], CheckId), (DayStamp, HealthRecord)>,
    /// Per tracked agent: the current minute and the requests seen in it.
    requests: BTreeMap<[u8; 16], (u64, u32)>,
}

impl Collector {
    /// Empty.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Take one request and return the alerts to send (32 §6), each distinct
    /// alert once. Repeats across requests are for the delivery layer.
    ///
    /// # Errors
    /// [`Reject`]; nothing of a refused body is kept.
    pub fn accept(
        &mut self,
        from: AgentIdentity,
        body: &[u8],
        now: UtcMillis,
    ) -> Result<Vec<Alert>, Reject> {
        self.admit(from.agent, now)?;
        let records = decode_batch(body)?;
        if records.iter().any(|r| r.host() != from.role) {
            return Err(Reject::WrongHost);
        }
        let today = now.day();
        let mut alerts = Vec::new();
        for r in records {
            if let Some(a) = alert(r.check(), r.host(), r.outcome())
                && !alerts.contains(&a)
            {
                alerts.push(a);
            }
            self.latest.insert((from.agent, r.check()), (today, r));
        }
        Ok(alerts)
    }

    fn admit(&mut self, agent: [u8; 16], now: UtcMillis) -> Result<(), Reject> {
        if !self.requests.contains_key(&agent) && self.requests.len() >= MAX_AGENTS {
            return Err(Reject::Capacity);
        }
        let minute = now.0 / 60_000;
        let slot = self.requests.entry(agent).or_insert((minute, 0));
        if slot.0 != minute {
            *slot = (minute, 0);
        }
        if slot.1 >= MAX_PER_MINUTE {
            return Err(Reject::RateLimited);
        }
        slot.1 = slot.1.saturating_add(1);
        Ok(())
    }

    /// Latest result of `check` from `agent`.
    #[must_use]
    pub fn latest(&self, agent: [u8; 16], check: CheckId) -> Option<&HealthRecord> {
        self.latest.get(&(agent, check)).map(|(_, r)| r)
    }

    /// Drop results received more than 30 days ago, and free the slots of
    /// agents silent for as long.
    pub fn prune(&mut self, now: UtcMillis) {
        let keep = u64::from(RETENTION_DAYS).saturating_mul(MS_PER_DAY);
        let today = now.day().start().0;
        let recent = |day: DayStamp| today.saturating_sub(day.start().0) <= keep;
        self.latest.retain(|_, (received, _)| recent(*received));
        self.requests
            .retain(|_, (minute, _)| recent(UtcMillis(minute.saturating_mul(60_000)).day()));
    }
}
