// SPDX-License-Identifier: AGPL-3.0-or-later
//! Strict collector (32 §5.1, OPS-001/002, IMP-RM5-011, API-031): schema fuzz
//! by hand-written hostile bodies.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use candor_health::{
    AgentIdentity, AgentVersion, Bucket, CheckId, Code, Collector, HealthRecord, MAX_AGENTS,
    MAX_BATCH, MAX_BODY, Outcome, Reject, Route, Status, alert, decode_batch, encode_batch,
};
use candor_log::codes::HostRole;
use candor_log::ids::{MS_PER_DAY, UtcMillis};

const NOW: UtcMillis = UtcMillis(1_790_820_900_000);

/// The 32 §5.3 example, field for field.
const EXAMPLE: &str = r#"{"check_id":"storage.disk_free","host_role":"intake","status":"WARN","code":"BAND_10_20","bucket":"10-20","sched_ts":"2026-10-01T02:15Z","agent_version":"1.0.0"}"#;

fn batch(records: &[&str]) -> Vec<u8> {
    format!(r#"{{"events":[{}]}}"#, records.join(",")).into_bytes()
}

fn one(record: &str) -> Result<Vec<HealthRecord>, Reject> {
    decode_batch(&batch(&[record]))
}

fn ident(role: HostRole, n: u8) -> AgentIdentity {
    AgentIdentity {
        role,
        agent: [n; 16],
    }
}

#[test]
fn spec_example_is_accepted_and_round_trips() {
    let r = one(EXAMPLE).unwrap();
    assert_eq!(r.len(), 1);
    assert_eq!(r[0].check(), CheckId::DiskFree);
    assert_eq!(r[0].host(), HostRole::Intake);
    assert_eq!(r[0].outcome().status(), Status::Warn);
    assert_eq!(r[0].outcome().code(), Code::BandUnder20);
    assert_eq!(r[0].outcome().bucket(), Some(Bucket::Disk10To20));
    assert_eq!(r[0].version(), AgentVersion::new(1, 0, 0).unwrap());
    assert_eq!(encode_batch(&r), batch(&[EXAMPLE]));
}

#[test]
fn a_bucket_may_be_omitted_or_null_only_where_the_check_has_none() {
    let none = r#"{"check_id":"tor.config_hash","host_role":"intake","status":"OK","code":"OK","sched_ts":"2026-10-01T02:15Z","agent_version":"1.0.0"}"#;
    assert!(one(none).is_ok());
    let null = none.replace(r#""code":"OK","#, r#""code":"OK","bucket":null,"#);
    assert!(one(&null).is_ok());
    let missing = EXAMPLE.replace(r#""bucket":"10-20","#, "");
    assert_eq!(one(&missing), Err(Reject::NotAllowed));
}

#[test]
fn unknown_missing_duplicate_and_wrongly_typed_fields_are_rejected() {
    let cases = [
        // unknown field, free text
        EXAMPLE.replace('{', r#"{"note":"reporter is in room 4","#),
        EXAMPLE.replace('{', r#"{"hostname":"db01","#),
        // duplicate field
        EXAMPLE.replace('{', r#"{"status":"OK","#),
        // missing required field
        EXAMPLE.replace(r#""status":"WARN","#, ""),
        EXAMPLE.replace(r#","agent_version":"1.0.0""#, ""),
        // wrong types
        EXAMPLE.replace(r#""WARN""#, "1"),
        EXAMPLE.replace(r#""WARN""#, "null"),
        EXAMPLE.replace(r#""WARN""#, r#"{"WARN":null}"#),
        EXAMPLE.replace(r#""storage.disk_free""#, r#"["storage.disk_free"]"#),
        // the record as a positional array
        r#"["storage.disk_free","intake","WARN","BAND_10_20","10-20","2026-10-01T02:15Z","1.0.0"]"#
            .to_owned(),
        r#""storage.disk_free""#.to_owned(),
        "null".to_owned(),
    ];
    for c in cases {
        assert_eq!(one(&c), Err(Reject::Malformed), "{c}");
    }
}

#[test]
fn free_text_in_any_value_is_rejected() {
    for (from, to) in [
        ("storage.disk_free", "storage.disk_free: 17 uploads"),
        ("intake", "intake-7.example.onion"),
        ("WARN", "warn"),
        ("BAND_10_20", "disk is 87 percent full"),
        ("10-20", "13"),
        ("2026-10-01T02:15Z", "2026-10-01T02:15:33Z"),
        ("2026-10-01T02:15Z", "2026-10-01T02:15+02:00"),
        ("2026-10-01T02:15Z", "2026-13-01T02:15Z"),
        ("2026-10-01T02:15Z", "2026-02-30T02:15Z"),
        ("2026-10-01T02:15Z", "2026-10-01T24:00Z"),
        ("2026-10-01T02:15Z", "2026-10-01T02:60Z"),
        ("2026-10-01T02:15Z", "1969-12-31T23:59Z"),
        ("2026-10-01T02:15Z", "+026-10-01T02:15Z"),
        ("1.0.0", "1.0.0-rc.secret"),
        ("1.0.0", "1.0"),
        ("1.0.0", "1.0.0.0"),
        ("1.0.0", "01.0.0"),
        ("1.0.0", "1000.0.0"),
        ("1.0.0", "+1.0.0"),
        ("1.0.0", ""),
    ] {
        let c = EXAMPLE.replace(from, to);
        assert_eq!(one(&c), Err(Reject::Malformed), "{c}");
    }
}

#[test]
fn escapes_and_non_ascii_bytes_are_refused_before_parsing() {
    let escaped = EXAMPLE.replace("storage.disk_free", "storage\\u002edisk_free");
    assert_eq!(one(&escaped), Err(Reject::Encoding));
    let accented = EXAMPLE.replace("1.0.0", "1.0.0\u{e9}");
    assert_eq!(one(&accented), Err(Reject::Encoding));
    let mut nul = batch(&[EXAMPLE]);
    nul.push(0);
    assert_eq!(decode_batch(&nul), Err(Reject::Encoding));
}

#[test]
fn a_value_from_another_check_is_rejected() {
    for c in [
        EXAMPLE.replace("storage.disk_free", "tor.daemon"),
        EXAMPLE.replace("10-20", "lt5s"),
        EXAMPLE.replace("BAND_10_20", "OK"),
        EXAMPLE.replace("WARN", "OK"),
    ] {
        assert_eq!(one(&c), Err(Reject::NotAllowed), "{c}");
    }
}

#[test]
fn a_check_that_does_not_run_on_the_host_is_rejected() {
    let c = r#"{"check_id":"relay.lag","host_role":"intake","status":"OK","code":"OK","bucket":"slot-ok","sched_ts":"2026-10-01T02:15Z","agent_version":"1.0.0"}"#;
    assert_eq!(one(c), Err(Reject::NotAllowed));
    let desk = EXAMPLE.replace("intake", "desk");
    assert_eq!(one(&desk), Err(Reject::NotAllowed));
}

#[test]
fn queue_capacity_never_leaves_the_intake_host() {
    // BE-073: backlog state leaves only as the global daily band.
    let c = r#"{"check_id":"intake.queue_capacity","host_role":"intake","status":"OK","code":"OK","bucket":"lt50","sched_ts":"2026-10-01T02:15Z","agent_version":"1.0.0"}"#;
    assert_eq!(one(c), Err(Reject::LocalOnly));
}

#[test]
fn envelope_shape_and_size_are_bounded() {
    for body in [
        "",
        "{}",
        "[]",
        r#"{"events":{}}"#,
        r#"{"events":[],"extra":1}"#,
        r#"{"events":[]} {}"#,
        r#"{"events":["#,
        r#"{"events":[],"events":[]}"#,
    ] {
        assert_eq!(
            decode_batch(body.as_bytes()),
            Err(Reject::Malformed),
            "{body}"
        );
    }
    assert_eq!(decode_batch(br#"{"events":[]}"#), Err(Reject::BatchSize));
    let many = vec![EXAMPLE; MAX_BATCH + 1];
    assert_eq!(decode_batch(&batch(&many)), Err(Reject::BatchSize));
    assert_eq!(decode_batch(&batch(&many[..MAX_BATCH])).unwrap().len(), 500);
    let big = vec![b' '; MAX_BODY + 1];
    assert_eq!(decode_batch(&big), Err(Reject::TooLarge));
    let deep = "[".repeat(100_000);
    assert_eq!(decode_batch(deep.as_bytes()), Err(Reject::Malformed));
}

#[test]
fn one_bad_record_drops_the_whole_batch() {
    let bad = EXAMPLE.replace("WARN", "MAYBE");
    let mut c = Collector::new();
    let id = ident(HostRole::Intake, 1);
    assert_eq!(
        c.accept(id, &batch(&[EXAMPLE, &bad]), NOW),
        Err(Reject::Malformed)
    );
    assert!(c.latest(id.agent, CheckId::DiskFree).is_none());
}

#[test]
fn host_identity_comes_from_the_certificate_not_the_payload() {
    let mut c = Collector::new();
    assert_eq!(
        c.accept(ident(HostRole::Core, 1), &batch(&[EXAMPLE]), NOW),
        Err(Reject::WrongHost)
    );
}

#[test]
fn accepted_records_are_kept_latest_only_and_expire_after_30_days() {
    let mut c = Collector::new();
    let id = ident(HostRole::Intake, 1);
    let ok = EXAMPLE
        .replace("WARN", "OK")
        .replace("BAND_10_20", "BAND_GE_50")
        .replace("10-20", "50-100");
    c.accept(id, &batch(&[EXAMPLE]), NOW).unwrap();
    c.accept(id, &batch(&[&ok]), NOW).unwrap();
    assert_eq!(
        c.latest(id.agent, CheckId::DiskFree)
            .unwrap()
            .outcome()
            .status(),
        Status::Ok
    );
    c.prune(UtcMillis(NOW.0 + 30 * MS_PER_DAY));
    assert!(c.latest(id.agent, CheckId::DiskFree).is_some());
    c.prune(UtcMillis(NOW.0 + 31 * MS_PER_DAY));
    assert!(c.latest(id.agent, CheckId::DiskFree).is_none());
}

#[test]
fn requests_are_limited_to_60_per_minute_per_agent() {
    let mut c = Collector::new();
    let id = ident(HostRole::Intake, 1);
    for _ in 0..60 {
        c.accept(id, &batch(&[EXAMPLE]), NOW).unwrap();
    }
    assert_eq!(
        c.accept(id, &batch(&[EXAMPLE]), NOW),
        Err(Reject::RateLimited)
    );
    // Another agent is unaffected; the next minute opens again.
    c.accept(ident(HostRole::Intake, 2), &batch(&[EXAMPLE]), NOW)
        .unwrap();
    c.accept(id, &batch(&[EXAMPLE]), UtcMillis(NOW.0 + 60_000))
        .unwrap();
}

#[test]
fn the_number_of_agents_is_bounded() {
    let mut c = Collector::new();
    for n in 0..MAX_AGENTS {
        let n = u8::try_from(n).unwrap();
        c.accept(ident(HostRole::Intake, n), &batch(&[EXAMPLE]), NOW)
            .unwrap();
    }
    assert_eq!(
        c.accept(ident(HostRole::Intake, 200), &batch(&[EXAMPLE]), NOW),
        Err(Reject::Capacity)
    );
    // Slots of agents silent for more than 30 days are freed.
    let later = UtcMillis(NOW.0 + 31 * MS_PER_DAY);
    c.prune(later);
    c.accept(ident(HostRole::Intake, 200), &batch(&[EXAMPLE]), later)
        .unwrap();
}

#[test]
fn alerts_are_content_free_and_routed_per_32_section_6() {
    let mut c = Collector::new();
    let id = ident(HostRole::Intake, 1);
    let egress = r#"{"check_id":"net.egress","host_role":"intake","status":"FAIL","code":"EGRESS_VIOLATION","sched_ts":"2026-10-01T02:15Z","agent_version":"1.0.0"}"#;
    let alerts = c.accept(id, &batch(&[EXAMPLE, egress]), NOW).unwrap();
    assert_eq!(alerts.len(), 2);
    assert_eq!(alerts[0].route, Route::DailyDigest);
    assert_eq!(alerts[1].route, Route::SecurityAndSysAdminNow);
    assert_eq!(alerts[1].check, CheckId::NetEgress);
    assert_eq!(alerts[1].code, Code::EgressViolation);
    assert_eq!(Outcome::UNAVAILABLE.status(), Status::Fail);
}

#[test]
fn a_check_that_could_not_run_reaches_the_administrator() {
    for check in [
        CheckId::EpochRunway,
        CheckId::HolderLoss,
        CheckId::Custody,
        CheckId::OperatorStatement,
    ] {
        let a = alert(check, HostRole::Core, Outcome::UNAVAILABLE).unwrap();
        assert_eq!(a.route, Route::SysAdmin, "{check:?}");
    }
    let a = alert(CheckId::NetEgress, HostRole::Core, Outcome::UNAVAILABLE).unwrap();
    assert_eq!(a.route, Route::SecurityAndSysAdminNow);
}

#[test]
fn a_repeated_finding_in_one_batch_raises_one_alert() {
    let mut c = Collector::new();
    let id = ident(HostRole::Intake, 1);
    let fail = EXAMPLE
        .replace("WARN", "FAIL")
        .replace("BAND_10_20", "BAND_LT_10")
        .replace("10-20", "0-10");
    let mut records = vec![EXAMPLE; MAX_BATCH - 2];
    records.push(&fail);
    records.push(&fail);
    let alerts = c.accept(id, &batch(&records), NOW).unwrap();
    // One per distinct finding: the WARN and the FAIL.
    let codes: Vec<Code> = alerts.iter().map(|a| a.code).collect();
    assert_eq!(codes, [Code::BandUnder20, Code::BandUnder10]);
    // The next request reports it again.
    assert_eq!(c.accept(id, &batch(&[&fail]), NOW).unwrap().len(), 1);
}
