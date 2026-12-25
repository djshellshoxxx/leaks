// SPDX-License-Identifier: AGPL-3.0-or-later
//! Band functions (OPS-003): boundaries and hostile inputs.
#![allow(clippy::unwrap_used)]

use std::time::Duration;

use candor_health::{Bucket, CheckId, Code, Outcome, Status, allowed, bands};

fn got(o: Outcome) -> (Status, Option<Bucket>) {
    (o.status(), o.bucket())
}

fn secs(s: u64) -> Duration {
    Duration::from_secs(s)
}

#[test]
fn disk_bands_and_thresholds() {
    use Bucket::*;
    for (avail, status, bucket) in [
        (1000, Status::Ok, DiskAtLeast50),
        (500, Status::Ok, DiskAtLeast50),
        (499, Status::Ok, Disk30To50),
        (300, Status::Ok, Disk30To50),
        (299, Status::Ok, Disk20To30),
        (200, Status::Ok, Disk20To30),
        (199, Status::Warn, Disk10To20),
        (100, Status::Warn, Disk10To20),
        (99, Status::Fail, DiskUnder10),
        (0, Status::Fail, DiskUnder10),
    ] {
        let o = bands::disk_free(avail, 1000);
        assert_eq!(got(o), (status, Some(bucket)), "{avail}");
        assert!(allowed(CheckId::DiskFree, o));
    }
    assert_eq!(bands::disk_free(0, 0), Outcome::UNAVAILABLE);
    assert_eq!(bands::disk_free(2, 1), Outcome::UNAVAILABLE);
    assert_eq!(
        got(bands::disk_free(u64::MAX, u64::MAX)),
        (Status::Ok, Some(DiskAtLeast50))
    );
}

#[test]
fn clock_offset_bands() {
    use Bucket::*;
    for (d, status, bucket) in [
        (Duration::from_millis(999), Status::Ok, ClockUnder1s),
        (secs(1), Status::Ok, Clock1To5s),
        (secs(5), Status::Ok, Clock5To30s),
        (secs(30), Status::Ok, Clock5To30s),
        (Duration::from_millis(30_001), Status::Warn, ClockOver30s),
        (secs(1800), Status::Warn, ClockOver30s),
        (secs(1801), Status::Fail, ClockOver30s),
        (Duration::MAX, Status::Fail, ClockOver30s),
    ] {
        let o = bands::clock_offset(d);
        assert_eq!(got(o), (status, Some(bucket)), "{d:?}");
        assert!(allowed(CheckId::ClockOffset, o));
    }
}

#[test]
fn queue_runway_cert_and_age_bands() {
    use Bucket::*;
    let cases = [
        (
            CheckId::QueueCapacity,
            bands::queue_capacity(49, 100),
            Status::Ok,
            QueueUnder50,
        ),
        (
            CheckId::QueueCapacity,
            bands::queue_capacity(50, 100),
            Status::Warn,
            Queue50To80,
        ),
        (
            CheckId::QueueCapacity,
            bands::queue_capacity(80, 100),
            Status::Warn,
            Queue50To80,
        ),
        (
            CheckId::QueueCapacity,
            bands::queue_capacity(81, 100),
            Status::Fail,
            QueueOver80,
        ),
        (
            CheckId::QueueCapacity,
            bands::queue_capacity(u64::MAX, 1),
            Status::Fail,
            QueueOver80,
        ),
        (
            CheckId::EpochRunway,
            bands::epoch_runway(14),
            Status::Ok,
            EpochAtLeast14d,
        ),
        (
            CheckId::EpochRunway,
            bands::epoch_runway(13),
            Status::Warn,
            Epoch7To14d,
        ),
        (
            CheckId::EpochRunway,
            bands::epoch_runway(7),
            Status::Warn,
            Epoch7To14d,
        ),
        (
            CheckId::EpochRunway,
            bands::epoch_runway(6),
            Status::Warn,
            Epoch1To7d,
        ),
        (
            CheckId::EpochRunway,
            bands::epoch_runway(1),
            Status::Warn,
            Epoch1To7d,
        ),
        (
            CheckId::EpochRunway,
            bands::epoch_runway(0),
            Status::Fail,
            EpochNone,
        ),
        (
            CheckId::HolderLoss,
            bands::holder_loss(1),
            Status::Ok,
            HoldersUpTo1,
        ),
        (
            CheckId::HolderLoss,
            bands::holder_loss(2),
            Status::Warn,
            Holders2OrMore,
        ),
        (
            CheckId::CertsExpiry,
            bands::cert_expiry(30 * 86_400 + 1),
            Status::Ok,
            CertOver30d,
        ),
        (
            CheckId::CertsExpiry,
            bands::cert_expiry(30 * 86_400),
            Status::Ok,
            Cert7To30d,
        ),
        (
            CheckId::CertsExpiry,
            bands::cert_expiry(7 * 86_400),
            Status::Ok,
            Cert7To30d,
        ),
        (
            CheckId::CertsExpiry,
            bands::cert_expiry(7 * 86_400 - 1),
            Status::Warn,
            CertUnder7d,
        ),
        (
            CheckId::CertsExpiry,
            bands::cert_expiry(0),
            Status::Fail,
            CertExpired,
        ),
        (
            CheckId::CertsExpiry,
            bands::cert_expiry(i64::MIN),
            Status::Fail,
            CertExpired,
        ),
        (
            CheckId::KdSnapshotAge,
            bands::kd_snapshot_age(secs(3 * 86_400 - 1)),
            Status::Ok,
            KdUnder3d,
        ),
        (
            CheckId::KdSnapshotAge,
            bands::kd_snapshot_age(secs(3 * 86_400)),
            Status::Warn,
            Kd3To7d,
        ),
        (
            CheckId::KdSnapshotAge,
            bands::kd_snapshot_age(secs(7 * 86_400)),
            Status::Warn,
            Kd3To7d,
        ),
        (
            CheckId::KdSnapshotAge,
            bands::kd_snapshot_age(secs(7 * 86_400 + 1)),
            Status::Fail,
            KdOver7d,
        ),
        (
            CheckId::OperatorStatement,
            bands::statement_age(24),
            Status::Ok,
            StatementUnder25d,
        ),
        (
            CheckId::OperatorStatement,
            bands::statement_age(25),
            Status::Warn,
            Statement25To30d,
        ),
        (
            CheckId::OperatorStatement,
            bands::statement_age(30),
            Status::Warn,
            Statement25To30d,
        ),
        (
            CheckId::OperatorStatement,
            bands::statement_age(31),
            Status::Fail,
            StatementOver30d,
        ),
        (
            CheckId::RelayLag,
            bands::relay_missed(0),
            Status::Ok,
            RelaySlotOk,
        ),
        (
            CheckId::RelayLag,
            bands::relay_missed(1),
            Status::Warn,
            RelayMissed1,
        ),
        (
            CheckId::RelayLag,
            bands::relay_missed(2),
            Status::Fail,
            RelayMissed2OrMore,
        ),
    ];
    for (check, o, status, bucket) in cases {
        assert_eq!(got(o), (status, Some(bucket)), "{check:?} {o:?}");
        assert!(allowed(check, o), "{check:?} {o:?}");
    }
    assert_eq!(bands::queue_capacity(0, 0), Outcome::UNAVAILABLE);
    let ok = bands::latency(secs(4));
    assert_eq!(got(ok), (Status::Ok, Some(LatencyUnder5s)));
    assert_eq!(bands::latency(secs(5)).bucket(), Some(Latency5To15s));
    assert_eq!(bands::latency(secs(15)).bucket(), Some(Latency15To60s));
    assert_eq!(bands::latency(secs(60)).bucket(), Some(Latency15To60s));
    assert_eq!(bands::latency(secs(61)).bucket(), Some(LatencyOver60s));
    assert_eq!(ok.code(), Code::Ok);
}
