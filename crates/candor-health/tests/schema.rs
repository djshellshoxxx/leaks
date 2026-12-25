// SPDX-License-Identifier: AGPL-3.0-or-later
//! Result-record types against 32 §5.2.
#![allow(clippy::unwrap_used)]

use std::collections::BTreeSet;

use candor_health::{
    AgentVersion, Bucket, CheckId, Code, HealthRecord, Outcome, RecordError, Status, allowed,
    decode_batch, encode_batch,
};
use candor_log::codes::HostRole;
use candor_log::ids::UtcMillis;

#[test]
fn check_names_match_the_support_bundle_reader() {
    let ours: Vec<&str> = CheckId::ALL.iter().map(|c| c.name()).collect();
    let theirs: Vec<&str> = candor_support::selftest::CheckId::ALL
        .iter()
        .map(|c| c.name())
        .collect();
    assert_eq!(ours, theirs);
    assert_eq!(ours.len(), 38);
}

#[test]
fn every_wire_name_is_unique_and_from_a_narrow_alphabet() {
    for names in [
        CheckId::ALL.iter().map(|c| c.name()).collect::<Vec<_>>(),
        Code::all().map(Code::name).collect(),
        Bucket::ALL.iter().map(|b| b.name()).collect(),
        Status::ALL.iter().map(|s| s.name()).collect(),
    ] {
        let set: BTreeSet<&str> = names.iter().copied().collect();
        assert_eq!(set.len(), names.len());
        for n in names {
            assert!(n.len() <= 32, "{n}");
            assert!(
                n.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)),
                "{n}"
            );
        }
    }
}

/// Every record that can be built is accepted by the collector's decoder, and
/// nothing else can be built.
#[test]
fn every_allowed_combination_round_trips_and_no_other_does() {
    let version = AgentVersion::new(0, 1, 0).unwrap();
    let mut buckets: Vec<Option<Bucket>> = vec![None];
    buckets.extend(Bucket::ALL.iter().copied().map(Some));
    let mut built = 0u32;
    for &check in CheckId::ALL {
        for host in [HostRole::Intake, HostRole::Core, HostRole::Monitor] {
            for &status in Status::ALL {
                for code in Code::all() {
                    for &bucket in &buckets {
                        let o = Outcome::new(status, code, bucket);
                        let r = HealthRecord::new(check, host, o, UtcMillis(61_000), version);
                        let Ok(r) = r else { continue };
                        assert!(allowed(check, o));
                        let body = encode_batch(&[r]);
                        assert_eq!(decode_batch(&body).unwrap(), vec![r]);
                        built = built.saturating_add(1);
                    }
                }
            }
        }
    }
    assert!(built > 100);
}

#[test]
fn schedule_time_is_rounded_down_to_the_minute() {
    let r = HealthRecord::new(
        CheckId::TorDaemon,
        HostRole::Intake,
        Outcome::OK,
        UtcMillis(1_790_820_959_999),
        AgentVersion::new(1, 0, 0).unwrap(),
    )
    .unwrap();
    let body = String::from_utf8(encode_batch(&[r])).unwrap();
    assert!(body.contains(r#""sched_ts":"2026-10-01T02:15Z""#), "{body}");
}

#[test]
fn construction_refuses_local_only_and_foreign_checks() {
    let v = AgentVersion::new(1, 0, 0).unwrap();
    let t = UtcMillis(0);
    assert_eq!(
        HealthRecord::new(
            CheckId::RelayLag,
            HostRole::Intake,
            Outcome::UNAVAILABLE,
            t,
            v
        ),
        Err(RecordError::NotAllowed)
    );
    assert_eq!(
        HealthRecord::new(
            CheckId::QueueCapacity,
            HostRole::Intake,
            Outcome::UNAVAILABLE,
            t,
            v
        ),
        Err(RecordError::LocalOnly)
    );
    assert!(AgentVersion::new(1000, 0, 0).is_none());
}
