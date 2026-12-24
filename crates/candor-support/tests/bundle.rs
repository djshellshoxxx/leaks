// SPDX-License-Identifier: AGPL-3.0-or-later
//! OPS-008 / LOG-019 behaviour: allow-list, hour truncation, seeded config,
//! canary abort, preview, confirmation, encryption, RVW-C-13.

#![allow(
    clippy::unwrap_used,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]

mod common;

use std::collections::BTreeSet;

use candor_log::AuditEvent;
use candor_log::codes::{
    CapacityResource, Component, ConfigClass, HealthCheck, HealthStatus, HostRole, Service,
};
use candor_log::field::{PercentBucket, Version};
use candor_log::ids::UtcMillis;
use candor_support::{
    BundleBuilder, BundleKey, Canaries, CheckDetail, CheckId, CheckStatus, ConfigKey, Error,
    HitKind, Inclusion, Options, Origin, PlatformResult, RecipientKind, RuleId, SelfTestRecord,
    open_bundle,
};
use common::{Audit, HOUR_MS, NOW, Operator, canaries, keypair, recipient};
use serde_json::Value;

fn builder(options: Options) -> BundleBuilder {
    BundleBuilder::new(NOW, options).unwrap()
}

fn server() -> BundleBuilder {
    builder(Options::default())
}

fn json(text: &str) -> Value {
    serde_json::from_str(text).unwrap()
}

fn record(check: CheckId, at: UtcMillis) -> SelfTestRecord {
    SelfTestRecord {
        check,
        host: HostRole::Intake,
        status: CheckStatus::Warn,
        detail: Some(CheckDetail::Disk10To20),
        scheduled_at: at,
    }
}

fn health(service: Service, check_code: HealthCheck) -> AuditEvent {
    AuditEvent::SysHealth {
        service,
        status: HealthStatus::Degraded,
        check_code,
    }
}

fn minutes_ago(m: u64) -> UtcMillis {
    UtcMillis(NOW.0 - m * 60_000)
}

/// Every closed input at once renders and passes the scan (no false positive).
#[test]
fn maximal_bundle_passes_scan() {
    let mut b = builder(Options {
        origin: Origin::Server,
        include_intake_logs: true,
    });
    for &k in ConfigKey::ALL {
        for t in k.clear_values() {
            b.config(k, ConfigClass::Safe, t).unwrap();
        }
        b.config(k, ConfigClass::Dangerous, "some free value")
            .unwrap();
        b.check_result(RuleId::Setting(k), ConfigClass::Advanced)
            .unwrap();
    }
    for r in [
        RuleId::IntakeDedicated,
        RuleId::MonNoUplink,
        RuleId::AttestInfrastructure,
    ] {
        b.check_result(r, ConfigClass::Dangerous).unwrap();
    }
    for &c in CheckId::ALL {
        for &d in CheckDetail::ALL {
            let mut r = record(c, NOW);
            r.detail = Some(d);
            b.self_test(r).unwrap();
        }
    }
    for host in [HostRole::Intake, HostRole::Core, HostRole::Monitor] {
        for e in AuditEvent::samples() {
            b.event(host, NOW, &e).unwrap();
        }
        for &s in Service::ALL {
            for &h in HealthStatus::ALL {
                b.service_state(host, s, h).unwrap();
            }
        }
        for &r in CapacityResource::ALL {
            b.resource_band(host, r, PercentBucket::from_percent(100))
                .unwrap();
        }
    }
    b.version(Component::Candor, Version::new(255, 255, 255).unwrap())
        .unwrap();
    b.platform_result(HostRole::Core, PlatformResult::Hash)
        .unwrap();
    b.sbom_hash([0xab; 32]);
    let prepared = b.finish(&canaries()).unwrap();
    assert!(json(prepared.preview())["system_events"].is_array());
}

#[test]
fn only_allow_listed_system_events_enter() {
    let mut b = server();
    let mut included = BTreeSet::new();
    for e in AuditEvent::samples() {
        if b.event(HostRole::Core, NOW, &e).unwrap() == Inclusion::Included {
            included.insert(e.type_name());
        }
    }
    // Exact set: a new catalogue entry must be a deliberate change here.
    // (`sys.service_*` samples use whatever service the sample picks.)
    let expected: BTreeSet<&str> = [
        "sys.service_started",
        "sys.service_stopped",
        "sys.service_crashed",
        "sys.health",
        "sys.capacity",
        "sys.tor_status",
        "sys.job",
        "sys.clock",
        "sys.sandbox_image",
    ]
    .into();
    assert_eq!(included, expected);
    let text = b.finish(&canaries()).unwrap().preview().to_owned();
    for banned in ["sys.relay", "case.i", "auth.", "tombstone", "stage_lost"] {
        assert!(!text.contains(banned), "{banned}");
    }
}

#[test]
fn source_linked_records_never_enter() {
    let mut b = server();
    let excluded = [
        health(Service::Web, HealthCheck::AbuseFlood),
        health(Service::Web, HealthCheck::PowPressure),
        health(Service::Core, HealthCheck::QueueBacklog),
        health(Service::Core, HealthCheck::RelaySchedule),
        health(Service::Relay, HealthCheck::Liveness),
        AuditEvent::SysServiceCrashed {
            service: Service::Relay,
            version: Version::new(1, 0, 0).unwrap(),
            exit_code: None,
        },
        AuditEvent::SysCapacity {
            resource: CapacityResource::Queue,
            percent_bucket: PercentBucket::from_percent(90),
        },
    ];
    for e in &excluded {
        assert_eq!(
            b.event(HostRole::Core, NOW, e).unwrap(),
            Inclusion::Excluded,
            "{}",
            e.type_name()
        );
    }
    for c in [
        CheckId::RelayLag,
        CheckId::QueueCapacity,
        CheckId::IntakeDeletionList,
    ] {
        assert_eq!(b.self_test(record(c, NOW)).unwrap(), Inclusion::Excluded);
    }
    assert_eq!(
        b.resource_band(
            HostRole::Intake,
            CapacityResource::Queue,
            PercentBucket::from_percent(10)
        )
        .unwrap(),
        Inclusion::Excluded
    );
}

/// BE-073, 24 §9.2 class H: intake staging and disk fill follow source load,
/// so no band of either is in a bundle, with or without intake logs.
#[test]
fn intake_load_never_enters() {
    let mut b = builder(Options {
        origin: Origin::Server,
        include_intake_logs: true,
    });
    // The hourly upload curve: one reading per hour, at four hours.
    for (h, detail) in [
        (3, CheckDetail::DiskAtLeast50),
        (2, CheckDetail::Disk30To50),
        (1, CheckDetail::Disk20To30),
        (0, CheckDetail::DiskAtLeast50),
    ] {
        let at = UtcMillis(NOW.0 - h * HOUR_MS);
        let mut r = record(CheckId::DiskFree, at);
        r.detail = Some(detail);
        assert_eq!(b.self_test(r).unwrap(), Inclusion::Excluded);
        for &resource in CapacityResource::ALL {
            let e = AuditEvent::SysCapacity {
                resource,
                percent_bucket: PercentBucket::from_percent(60),
            };
            assert_eq!(
                b.event(HostRole::Intake, at, &e).unwrap(),
                Inclusion::Excluded
            );
        }
        assert_eq!(
            b.event(
                HostRole::Intake,
                at,
                &health(Service::Core, HealthCheck::Disk)
            )
            .unwrap(),
            Inclusion::Excluded
        );
    }
    for &resource in CapacityResource::ALL {
        assert_eq!(
            b.resource_band(HostRole::Intake, resource, PercentBucket::from_percent(40))
                .unwrap(),
            Inclusion::Excluded
        );
    }
    // A disk band attached to another intake check is dropped from the entry.
    for &d in CheckDetail::ALL {
        let mut r = record(CheckId::StorageHealth, NOW);
        r.detail = Some(d);
        assert_eq!(b.self_test(r).unwrap(), Inclusion::Included);
    }
    let text = b.finish(&canaries()).unwrap().preview().to_owned();
    for banned in ["DISK", "sys.capacity", "storage.disk_free", "\"MEM\""] {
        assert!(!text.contains(banned), "{banned}: {text}");
    }
    assert_eq!(json(&text)["resources"].as_array().unwrap().len(), 0);
    assert_eq!(json(&text)["system_events"].as_array().unwrap().len(), 0);
}

/// The intake rule does not remove the same facts for other hosts.
#[test]
fn core_disk_and_memory_still_enter() {
    let mut b = server();
    let mut r = record(CheckId::DiskFree, NOW);
    r.host = HostRole::Core;
    assert_eq!(b.self_test(r).unwrap(), Inclusion::Included);
    for resource in [CapacityResource::Disk, CapacityResource::Mem] {
        let band = PercentBucket::from_percent(60);
        assert_eq!(
            b.resource_band(HostRole::Core, resource, band).unwrap(),
            Inclusion::Included
        );
        let e = AuditEvent::SysCapacity {
            resource,
            percent_bucket: band,
        };
        assert_eq!(
            b.event(HostRole::Core, NOW, &e).unwrap(),
            Inclusion::Included
        );
    }
    assert_eq!(
        b.event(
            HostRole::Core,
            NOW,
            &health(Service::Core, HealthCheck::Disk)
        )
        .unwrap(),
        Inclusion::Included
    );
    let text = b.finish(&canaries()).unwrap().preview().to_owned();
    assert!(text.contains("DISK_10_20"));
}

#[test]
fn times_are_hours_without_order_or_multiplicity() {
    let a = health(Service::Core, HealthCheck::Database);
    let z = health(Service::Auth, HealthCheck::Liveness);
    let render = |events: &[(&AuditEvent, UtcMillis)]| {
        let mut b = server();
        for (e, t) in events {
            b.event(HostRole::Core, *t, e).unwrap();
        }
        b.self_test(record(CheckId::TorDaemon, minutes_ago(1)))
            .unwrap();
        b.finish(&canaries()).unwrap().preview().to_owned()
    };
    let one = render(&[(&a, minutes_ago(30)), (&z, minutes_ago(2))]);
    let two = render(&[
        (&z, minutes_ago(33)),
        (&a, minutes_ago(1)),
        (&a, minutes_ago(7)),
    ]);
    assert_eq!(one, two);
    let doc = json(&one);
    assert_eq!(doc["created"], "2026-10-01T12:00Z");
    assert_eq!(doc["system_events"].as_array().unwrap().len(), 2);
    assert_eq!(doc["system_events"][0]["hour"], "2026-10-01T12:00Z");
    assert_eq!(doc["self_tests"][0]["hour"], "2026-10-01T12:00Z");
}

#[test]
fn seven_day_window() {
    let mut b = server();
    let e = health(Service::Core, HealthCheck::Database);
    let week = 7 * 24 * HOUR_MS;
    let at = |t| UtcMillis(t);
    let core = HostRole::Core;
    assert_eq!(
        b.event(core, at(NOW.0 - week), &e).unwrap(),
        Inclusion::Included
    );
    assert_eq!(
        b.event(core, at(NOW.0 - week - 1), &e).unwrap(),
        Inclusion::Excluded
    );
    assert_eq!(
        b.event(core, at(NOW.0 + 1), &e).unwrap(),
        Inclusion::Excluded
    );
    assert_eq!(
        b.self_test(record(CheckId::TorDaemon, at(0))).unwrap(),
        Inclusion::Excluded
    );
}

#[test]
fn log_hosts_follow_origin_and_opt_in() {
    let e = health(Service::Web, HealthCheck::Liveness);
    let accepts =
        |options, host| builder(options).event(host, NOW, &e).unwrap() == Inclusion::Included;
    let default = Options::default();
    assert!(accepts(default, HostRole::Core));
    assert!(accepts(default, HostRole::Monitor));
    assert!(!accepts(default, HostRole::Intake));
    assert!(!accepts(default, HostRole::Desk));
    assert!(accepts(
        Options {
            include_intake_logs: true,
            ..default
        },
        HostRole::Intake
    ));
    let desk = Options {
        origin: Origin::Desk {
            independent_channel_member: false,
        },
        include_intake_logs: true,
    };
    assert!(accepts(desk, HostRole::Desk));
    assert!(!accepts(desk, HostRole::Intake));
    assert!(!accepts(desk, HostRole::Core));
}

#[test]
fn seeded_config_strings_never_appear() {
    let seeds = [
        "Anonymous Ethics Hotline",
        "Chief Financial Officer",
        "coi:j.doe->finance",
        "Europe/Vienna",
        "de-AT holidays 2026",
        "helpdesk-01.corp.example",
        "ON ",
    ];
    let render = || {
        let mut b = server();
        for (i, s) in seeds.iter().enumerate() {
            b.config(ConfigKey::ALL[i], ConfigClass::Advanced, s)
                .unwrap();
        }
        b.finish(&canaries()).unwrap().preview().to_owned()
    };
    let (one, two) = (render(), render());
    for s in &seeds[..6] {
        assert!(!one.to_lowercase().contains(&s.to_lowercase()), "{s}");
    }
    let hashes = |t: &str| -> BTreeSet<String> {
        json(t)["config"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["value"]["value_hash"].as_str().unwrap().to_owned())
            .collect()
    };
    // Per-bundle key: nothing links two bundles.
    assert!(hashes(&one).is_disjoint(&hashes(&two)));
}

#[test]
fn addresses_become_pseudonyms_the_operator_can_map() {
    let onion = "expyuzz4wqqyqhjnabcdefgh234567abcdefgh234567abcdefgh2345.onion";
    let mut b = server();
    b.config(ConfigKey::UpdateWindow, ConfigClass::Safe, "10.20.30.40")
        .unwrap();
    b.config(
        ConfigKey::SelftestSchedule,
        ConfigClass::Safe,
        "10.20.30.40:8443",
    )
    .unwrap();
    b.config(ConfigKey::ImportSlots, ConfigClass::Safe, onion)
        .unwrap();
    let prepared = b.finish(&canaries()).unwrap();
    let text = prepared.preview().to_owned();
    assert!(!text.contains("10.20.30") && !text.contains("expyuzz4"));
    let pair = keypair();
    let sealed = prepared
        .seal(
            &recipient(RecipientKind::Vendor, &pair),
            &mut Operator::yes(),
            &mut Audit::default(),
        )
        .unwrap();
    let ip = sealed
        .key
        .address_pseudonym("10.20.30.40")
        .unwrap()
        .unwrap()
        .text();
    assert!(ip.starts_with("ip-") && ip.len() == 3 + 16);
    assert_eq!(text.matches(&ip).count(), 2);
    let on = sealed.key.address_pseudonym(onion).unwrap().unwrap().text();
    assert!(on.starts_with("onion-") && text.contains(&on));
    assert!(sealed.key.address_pseudonym("hello").unwrap().is_none());
    // The key is never in the bundle.
    let hex: String = sealed
        .key
        .expose()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert!(!text.contains(&hex));
}

#[test]
fn bundle_key_expires_after_thirty_days() {
    let day = NOW.day();
    let key = BundleKey::generate(day).unwrap();
    let later = |d| candor_log::ids::DayStamp::from_days(day.days() + d).unwrap();
    assert!(!key.is_expired(later(29)));
    assert!(key.is_expired(later(30)));
    assert_eq!(format!("{key:?}"), "BundleKey(<redacted>)");
}

#[test]
fn canary_hit_aborts() {
    // Smuggled through the only free-width field, as raw bytes.
    let mut hash = [0u8; 32];
    hash[..24].copy_from_slice(b"canary-source-ua-91c2xyz");
    let mut b = server();
    b.sbom_hash(hash);
    assert_eq!(
        b.finish(&canaries()).unwrap_err(),
        Error::ScanHit(HitKind::Canary)
    );
    // A canary equal to rendered text.
    let mut b = server();
    b.service_state(HostRole::Core, Service::KeyDirectory, HealthStatus::Ok)
        .unwrap();
    let c = Canaries::new(["\"service\": \"keydir\""]).unwrap();
    assert_eq!(b.finish(&c).unwrap_err(), Error::ScanHit(HitKind::Canary));
}

#[test]
fn canaries_are_mandatory() {
    assert_eq!(
        Canaries::new(Vec::<&str>::new()).unwrap_err(),
        Error::Canaries
    );
    assert_eq!(Canaries::new(["short"]).unwrap_err(), Error::Canaries);
}

#[test]
fn confirm_then_encrypt_exactly_the_preview() {
    let mut b = server();
    b.version(Component::Tor, Version::new(0, 4, 8).unwrap())
        .unwrap();
    let prepared = b.finish(&canaries()).unwrap();
    let preview = prepared.preview().to_owned();
    let pair = keypair();
    let to = recipient(RecipientKind::Vendor, &pair);
    let mut op = Operator::yes();
    let mut audit = Audit::default();
    let sealed = prepared.seal(&to, &mut op, &mut audit).unwrap();
    assert_eq!(op.seen.len(), 1);
    assert_eq!(op.seen[0].0, preview);
    assert_eq!(op.seen[0].1, to.fingerprint());
    assert!(matches!(
        audit.events.as_slice(),
        [AuditEvent::SupportBundleCreated {}]
    ));
    assert_eq!(*open_bundle(&sealed.file, &pair.private).unwrap(), preview);
    assert!(
        !sealed
            .file
            .windows(9)
            .any(|w| w == b"candor-su" || w == b"\"versions")
    );
    assert!(open_bundle(&sealed.file, &keypair().private).is_err());
    let len = sealed.file.len();
    // Header, stanza, object header, MAC, payload and tail.
    for at in [0, 8, 12, 20, 100, 600, 1300, 1450, 1500, len / 2, len - 1] {
        let mut bad = sealed.file.clone();
        bad[at] ^= 1;
        assert!(open_bundle(&bad, &pair.private).is_err(), "byte {at}");
    }
    for cut in [0, 7, 8, 11, 12, 100, len - 1] {
        assert!(open_bundle(&sealed.file[..cut], &pair.private).is_err());
    }
}

#[test]
fn challenge_binds_recipient_and_content() {
    let pair = [keypair(), keypair()];
    let challenge = |k: usize, sbom: u8| {
        let mut b = server();
        b.sbom_hash([sbom; 32]);
        let mut op = Operator::no();
        let out = b.finish(&canaries()).unwrap().seal(
            &recipient(RecipientKind::Vendor, &pair[k]),
            &mut op,
            &mut Audit::default(),
        );
        assert_eq!(out.unwrap_err(), Error::Declined);
        op.seen[0].2
    };
    assert_eq!(challenge(0, 1), challenge(0, 1));
    assert_ne!(challenge(0, 1), challenge(1, 1));
    assert_ne!(challenge(0, 1), challenge(0, 2));
}

/// A touch approves the shown recipient label and origin, not only the key.
#[test]
fn challenge_binds_recipient_kind_and_origin() {
    let pair = keypair();
    let challenge = |origin, kind| {
        let b = builder(Options {
            origin,
            include_intake_logs: false,
        });
        let mut op = Operator::no();
        let out = b.finish(&canaries()).unwrap().seal(
            &recipient(kind, &pair),
            &mut op,
            &mut Audit::default(),
        );
        assert_eq!(out.unwrap_err(), Error::Declined);
        (op.seen[0].0.clone(), op.seen[0].2)
    };
    let desk = |independent_channel_member| Origin::Desk {
        independent_channel_member,
    };
    let kinds = [
        RecipientKind::Vendor,
        RecipientKind::InternalSupport,
        RecipientKind::Oversight,
    ];
    let mut seen = BTreeSet::new();
    for kind in kinds {
        assert!(seen.insert(challenge(Origin::Server, kind).1.hex()));
    }
    // Membership is not in the preview, so only the challenge can carry it.
    let member = challenge(desk(true), RecipientKind::Vendor);
    let other = challenge(desk(false), RecipientKind::Vendor);
    assert_eq!(member.0, other.0);
    assert_ne!(member.1, other.1);
}

#[test]
fn declined_or_unaudited_means_no_bundle() {
    let pair = keypair();
    let to = recipient(RecipientKind::Vendor, &pair);
    let mut audit = Audit::default();
    let out = server()
        .finish(&canaries())
        .unwrap()
        .seal(&to, &mut Operator::no(), &mut audit);
    assert_eq!(out.unwrap_err(), Error::Declined);
    assert!(audit.events.is_empty());
    audit.refuse = true;
    let out = server()
        .finish(&canaries())
        .unwrap()
        .seal(&to, &mut Operator::yes(), &mut audit);
    assert_eq!(out.unwrap_err(), Error::AuditFailed);
}

#[test]
fn independent_channel_desk_never_to_helpdesk() {
    let pair = keypair();
    for (member, kind, allowed) in [
        (true, RecipientKind::InternalSupport, false),
        (true, RecipientKind::Vendor, true),
        (true, RecipientKind::Oversight, true),
        (false, RecipientKind::InternalSupport, true),
    ] {
        let b = builder(Options {
            origin: Origin::Desk {
                independent_channel_member: member,
            },
            include_intake_logs: false,
        });
        let mut op = Operator::yes();
        let out = b.finish(&canaries()).unwrap().seal(
            &recipient(kind, &pair),
            &mut op,
            &mut Audit::default(),
        );
        if allowed {
            assert!(out.is_ok());
        } else {
            assert_eq!(out.unwrap_err(), Error::RecipientNotAllowed);
            assert!(op.seen.is_empty());
        }
    }
}

#[test]
fn oversized_value_is_refused() {
    let big = "a".repeat(4097);
    assert_eq!(
        server()
            .config(ConfigKey::Retention, ConfigClass::Safe, &big)
            .unwrap_err(),
        Error::TooLarge
    );
}

#[test]
fn bad_recipient_key_is_refused() {
    assert!(candor_support::Recipient::new(RecipientKind::Vendor, &[0u8; 1216]).is_err());
    assert!(candor_support::Recipient::new(RecipientKind::Vendor, b"short").is_err());
}
