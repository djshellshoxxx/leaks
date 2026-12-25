// SPDX-License-Identifier: AGPL-3.0-or-later
//! Measured values become threshold states or bands (32 §5.1 rule 3, OPS-003).
//! The number itself goes no further than these functions.

use std::time::Duration;

use crate::outcome::{Bucket, Code, Outcome, Status};

const DAY: i64 = 86_400;
const DAY_U: u64 = 86_400;

fn band(status: Status, bucket: Bucket) -> Outcome {
    let code = if status == Status::Ok {
        Code::Ok
    } else {
        Code::Threshold
    };
    Outcome::new(status, code, Some(bucket))
}

/// `part` of `total` in percent compared with `pct`, without rounding.
fn below_percent(part: u64, total: u64, pct: u64) -> bool {
    u128::from(part).saturating_mul(100) < u128::from(total).saturating_mul(u128::from(pct))
}

/// `storage.disk_free`: below 20 % warns, below 10 % fails.
#[must_use]
pub fn disk_free(available: u64, total: u64) -> Outcome {
    if total == 0 || available > total {
        return Outcome::UNAVAILABLE;
    }
    let below = |pct| below_percent(available, total, pct);
    let (status, code, bucket) = if below(10) {
        (Status::Fail, Code::BandUnder10, Bucket::DiskUnder10)
    } else if below(20) {
        (Status::Warn, Code::BandUnder20, Bucket::Disk10To20)
    } else if below(30) {
        (Status::Ok, Code::BandUnder30, Bucket::Disk20To30)
    } else if below(50) {
        (Status::Ok, Code::BandUnder50, Bucket::Disk30To50)
    } else {
        (Status::Ok, Code::BandAtLeast50, Bucket::DiskAtLeast50)
    };
    Outcome::new(status, code, Some(bucket))
}

/// `intake.queue_capacity` (local only, see [`crate::is_local_only`]).
#[must_use]
pub fn queue_capacity(used: u64, capacity: u64) -> Outcome {
    if capacity == 0 {
        return Outcome::UNAVAILABLE;
    }
    if below_percent(used, capacity, 50) {
        band(Status::Ok, Bucket::QueueUnder50)
    } else if u128::from(used).saturating_mul(100) <= u128::from(capacity).saturating_mul(80) {
        band(Status::Warn, Bucket::Queue50To80)
    } else {
        band(Status::Fail, Bucket::QueueOver80)
    }
}

/// `clock.offset` from the absolute offset: over 30 s warns, over 30 min fails.
#[must_use]
pub fn clock_offset(offset: Duration) -> Outcome {
    let s = Duration::from_secs;
    if offset > s(30 * 60) {
        Outcome::new(Status::Fail, Code::ClockSkew, Some(Bucket::ClockOver30s))
    } else if offset > s(30) {
        band(Status::Warn, Bucket::ClockOver30s)
    } else if offset >= s(5) {
        band(Status::Ok, Bucket::Clock5To30s)
    } else if offset >= s(1) {
        band(Status::Ok, Bucket::Clock1To5s)
    } else {
        band(Status::Ok, Bucket::ClockUnder1s)
    }
}

/// Latency of a successful onion probe.
#[must_use]
pub fn latency(d: Duration) -> Outcome {
    let s = Duration::from_secs;
    let bucket = if d < s(5) {
        Bucket::LatencyUnder5s
    } else if d < s(15) {
        Bucket::Latency5To15s
    } else if d <= s(60) {
        Bucket::Latency15To60s
    } else {
        Bucket::LatencyOver60s
    };
    band(Status::Ok, bucket)
}

/// `relay.lag`: missed import slots.
#[must_use]
pub fn relay_missed(slots: u32) -> Outcome {
    match slots {
        0 => band(Status::Ok, Bucket::RelaySlotOk),
        1 => band(Status::Warn, Bucket::RelayMissed1),
        _ => band(Status::Fail, Bucket::RelayMissed2OrMore),
    }
}

/// `keys.epoch_runway`: whole days for which enough member keys stay valid,
/// for the worst channel.
#[must_use]
pub fn epoch_runway(days: u32) -> Outcome {
    match days {
        0 => band(Status::Fail, Bucket::EpochNone),
        1..=6 => band(Status::Warn, Bucket::Epoch1To7d),
        7..=13 => band(Status::Warn, Bucket::Epoch7To14d),
        _ => band(Status::Ok, Bucket::EpochAtLeast14d),
    }
}

/// `keys.holder_loss`: members who lost key access in 7 days.
#[must_use]
pub fn holder_loss(members: u32) -> Outcome {
    if members < 2 {
        band(Status::Ok, Bucket::HoldersUpTo1)
    } else {
        band(Status::Warn, Bucket::Holders2OrMore)
    }
}

/// `certs.expiry`: seconds left, zero or negative once expired.
#[must_use]
pub fn cert_expiry(seconds_left: i64) -> Outcome {
    if seconds_left <= 0 {
        band(Status::Fail, Bucket::CertExpired)
    } else if seconds_left < 7 * DAY {
        band(Status::Warn, Bucket::CertUnder7d)
    } else if seconds_left <= 30 * DAY {
        band(Status::Ok, Bucket::Cert7To30d)
    } else {
        band(Status::Ok, Bucket::CertOver30d)
    }
}

/// `kd.snapshot_age` by the independent time floor.
#[must_use]
pub fn kd_snapshot_age(age: Duration) -> Outcome {
    if age < Duration::from_secs(3 * DAY_U) {
        band(Status::Ok, Bucket::KdUnder3d)
    } else if age <= Duration::from_secs(7 * DAY_U) {
        band(Status::Warn, Bucket::Kd3To7d)
    } else {
        band(Status::Fail, Bucket::KdOver7d)
    }
}

/// `governance.operator_statement`: age in days.
#[must_use]
pub fn statement_age(days: u32) -> Outcome {
    match days {
        0..=24 => band(Status::Ok, Bucket::StatementUnder25d),
        25..=30 => band(Status::Warn, Bucket::Statement25To30d),
        _ => band(Status::Fail, Bucket::StatementOver30d),
    }
}
