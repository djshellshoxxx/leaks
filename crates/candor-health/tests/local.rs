// SPDX-License-Identifier: AGPL-3.0-or-later
//! Local checks against real temporary files and sockets.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]
#![allow(clippy::disallowed_methods)] // safefs-lint: allow(test fixtures in own tempdir)

use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, TcpListener, UdpSocket};
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::Path;

use candor_health::local::{
    CryptoSelftest, DiskFree, Listener, Listeners, Proto, SecretFile, SecretPerms, TorrcHash,
};
use candor_health::{Check, CheckId, Code, Outcome, Status, allowed};
use candor_log::ids::UtcMillis;

const T: UtcMillis = UtcMillis(0);

fn dir() -> tempfile::TempDir {
    tempfile::tempdir().unwrap()
}

fn my_uid(p: &Path) -> u32 {
    fs::metadata(p).unwrap().uid()
}

fn write(p: &Path, content: &[u8], mode: u32) {
    fs::write(p, content).unwrap();
    fs::set_permissions(p, fs::Permissions::from_mode(mode)).unwrap();
}

fn run(c: &mut dyn Check) -> Outcome {
    let o = c.run(T);
    assert!(allowed(c.id(), o), "{o:?}");
    o
}

#[test]
fn disk_free_reports_a_band_and_fails_closed_on_a_missing_path() {
    let d = dir();
    let o = run(&mut DiskFree::new(d.path()));
    assert!(o.bucket().is_some());
    assert_eq!(
        run(&mut DiskFree::new(&d.path().join("gone"))),
        Outcome::UNAVAILABLE
    );
}

fn torrc_check(path: &Path, expected: &[u8]) -> TorrcHash {
    TorrcHash::new(
        path.to_str().unwrap().to_owned(),
        candor_core::hash::sha256(&[expected]),
        vec![my_uid(path.parent().unwrap())],
    )
}

#[test]
fn torrc_must_equal_the_expected_template() {
    let d = dir();
    let p = d.path().join("torrc");
    let good = b"ControlPort 0\nSocksPort 0\n";
    write(&p, good, 0o644);
    assert_eq!(run(&mut torrc_check(&p, good)), Outcome::OK);
    write(&p, b"ControlPort 9051\nSocksPort 0\n", 0o644);
    assert_eq!(run(&mut torrc_check(&p, good)).code(), Code::HashMismatch);
}

#[test]
fn torrc_tampering_signs_are_failures_not_gaps() {
    let d = dir();
    let p = d.path().join("torrc");
    let good = b"SocksPort 0\n";
    // Writable by group or others.
    write(&p, good, 0o666);
    assert_eq!(run(&mut torrc_check(&p, good)).code(), Code::CheckFailed);
    // A symlink to a correct file.
    write(&p, good, 0o644);
    let link = d.path().join("link");
    symlink(&p, &link).unwrap();
    assert_eq!(run(&mut torrc_check(&link, good)).code(), Code::CheckFailed);
    // An include pulls in configuration the hash does not cover.
    for inc in ["%include /etc/tor/x", "  %Include x", "A 1\r\n\t%include x"] {
        write(&p, inc.as_bytes(), 0o644);
        assert_eq!(
            run(&mut torrc_check(&p, inc.as_bytes())).code(),
            Code::CheckFailed,
            "{inc}"
        );
    }
    // Missing: cannot check, which is still a FAIL.
    let gone = d.path().join("gone");
    assert_eq!(run(&mut torrc_check(&gone, good)), Outcome::UNAVAILABLE);
}

const TCP_HEAD: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n";

fn tcp_line(addr: &str, state: &str) -> String {
    format!(
        "   0: {addr} 00000000:0000 {state} 00000000:00000000 00:00000000 00000000     0        0 1 1\n"
    )
}

fn hex4(ip: Ipv4Addr) -> String {
    format!("{:08X}", u32::from_ne_bytes(ip.octets()))
}

fn net_fixture(tcp: &str, udp: &str) -> tempfile::TempDir {
    let d = dir();
    write(&d.path().join("tcp"), tcp.as_bytes(), 0o644);
    write(&d.path().join("udp"), udp.as_bytes(), 0o644);
    write(&d.path().join("raw"), TCP_HEAD.as_bytes(), 0o644);
    d
}

fn listeners(d: &tempfile::TempDir, inv: Vec<Listener>) -> Outcome {
    let p = d.path().to_str().unwrap().to_owned();
    run(&mut Listeners::new(p, vec![my_uid(d.path())], inv))
}

#[test]
fn only_inventoried_listeners_pass() {
    let ip = Ipv4Addr::new(10, 1, 0, 9);
    let tcp = format!(
        "{TCP_HEAD}{}{}",
        tcp_line(&format!("{}:1CFB", hex4(ip)), "0A"),
        // An established connection is not a listener.
        tcp_line(&format!("{}:C001", hex4(Ipv4Addr::LOCALHOST)), "01")
    );
    let d = net_fixture(&tcp, TCP_HEAD);
    let allowed_one = Listener {
        proto: Proto::Tcp,
        addr: IpAddr::V4(ip),
        port: 7419,
    };
    assert_eq!(listeners(&d, vec![allowed_one]), Outcome::OK);
    assert_eq!(listeners(&d, Vec::new()).code(), Code::UnexpectedListener);
    let wildcard = Listener {
        addr: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        ..allowed_one
    };
    assert_eq!(
        listeners(&d, vec![wildcard]).code(),
        Code::UnexpectedListener
    );
    let udp = format!("{TCP_HEAD}{}", tcp_line("00000000:0035", "07"));
    let d = net_fixture(&tcp, &udp);
    assert_eq!(
        listeners(&d, vec![allowed_one]).code(),
        Code::UnexpectedListener
    );
}

#[test]
fn unreadable_or_unparsable_socket_tables_are_not_a_pass() {
    for bad in [
        String::new(),
        "garbage\n".to_owned(),
        format!("{TCP_HEAD}   0: zz:0016 x 0A\n"),
        format!("{TCP_HEAD}   0: 0100007F 00000000:0000 0A\n"),
        format!("{TCP_HEAD}   0: 0100007F:FFFFF 00000000:0000 0A\n"),
        format!("{TCP_HEAD}short\n"),
    ] {
        let d = net_fixture(&bad, TCP_HEAD);
        assert_eq!(listeners(&d, Vec::new()), Outcome::UNAVAILABLE, "{bad}");
    }
    for required in ["tcp", "udp", "raw"] {
        let d = net_fixture(TCP_HEAD, TCP_HEAD);
        assert_eq!(listeners(&d, Vec::new()), Outcome::OK);
        fs::remove_file(d.path().join(required)).unwrap();
        assert_eq!(
            listeners(&d, Vec::new()),
            Outcome::UNAVAILABLE,
            "{required}"
        );
    }
}

#[test]
fn every_socket_table_is_read() {
    let v4 = "00000000";
    let v6 = "00000000000000000000000000000000";
    for (name, addr, state, proto) in [
        ("tcp", v4, "0A", Proto::Tcp),
        ("tcp6", v6, "0A", Proto::Tcp),
        ("udp", v4, "07", Proto::Udp),
        ("udp6", v6, "07", Proto::Udp),
        ("udplite", v4, "07", Proto::UdpLite),
        ("udplite6", v6, "07", Proto::UdpLite),
        ("raw", v4, "07", Proto::Raw),
        ("raw6", v6, "07", Proto::Raw),
    ] {
        let d = net_fixture(TCP_HEAD, TCP_HEAD);
        let table = format!("{TCP_HEAD}{}", tcp_line(&format!("{addr}:0088"), state));
        write(&d.path().join(name), table.as_bytes(), 0o644);
        assert_eq!(
            listeners(&d, Vec::new()).code(),
            Code::UnexpectedListener,
            "{name}"
        );
        let entry = Listener {
            proto,
            addr: if addr.len() == 8 {
                IpAddr::V4(Ipv4Addr::UNSPECIFIED)
            } else {
                IpAddr::V6(Ipv6Addr::UNSPECIFIED)
            },
            port: 136,
        };
        assert_eq!(listeners(&d, vec![entry]), Outcome::OK, "{name}");
    }
}

#[test]
fn a_real_listener_is_seen_in_proc() {
    let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let me = fs::metadata("/proc/self").unwrap().uid();
    let base = format!("/proc/{}/net", std::process::id());
    let seen = Listeners::new(base, vec![0, me], Vec::new())
        .observe()
        .unwrap();
    let lo = IpAddr::V4(Ipv4Addr::LOCALHOST);
    for (proto, port) in [
        (Proto::Tcp, tcp.local_addr().unwrap().port()),
        (Proto::Udp, udp.local_addr().unwrap().port()),
    ] {
        assert!(seen.contains(&Listener {
            proto,
            addr: lo,
            port
        }));
    }
    if Path::new("/proc/self/net/tcp6").exists() {
        let six = TcpListener::bind("[::1]:0").unwrap();
        let base = format!("/proc/{}/net", std::process::id());
        let seen = Listeners::new(base, vec![0, me], Vec::new())
            .observe()
            .unwrap();
        assert!(seen.contains(&Listener {
            proto: Proto::Tcp,
            addr: IpAddr::V6(Ipv6Addr::LOCALHOST),
            port: six.local_addr().unwrap().port()
        }));
    }
}

#[test]
fn secret_owner_and_mode_must_match_the_manifest() {
    let d = dir();
    let p = d.path().join("key");
    write(&p, b"k", 0o600);
    let md = fs::metadata(&p).unwrap();
    let entry = |path: &Path, max_mode| SecretFile {
        path: path.to_str().unwrap().to_owned(),
        uid: md.uid(),
        gid: md.gid(),
        max_mode,
    };
    let check = |e: Vec<SecretFile>| run(&mut SecretPerms::new(e));
    assert_eq!(check(vec![entry(&p, 0o600)]), Outcome::OK);
    assert_eq!(
        check(vec![entry(&p, 0o400)]).code(),
        Code::PermissionMismatch
    );
    let mut other = entry(&p, 0o600);
    other.uid = md.uid().wrapping_add(1);
    assert_eq!(check(vec![other]).code(), Code::PermissionMismatch);
    let mut group = entry(&p, 0o600);
    group.gid = md.gid().wrapping_add(1);
    assert_eq!(check(vec![group]).code(), Code::PermissionMismatch);
    fs::set_permissions(&p, fs::Permissions::from_mode(0o4600)).unwrap();
    assert_eq!(
        check(vec![entry(&p, 0o600)]).code(),
        Code::PermissionMismatch
    );
    fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
    let link = d.path().join("link");
    symlink(&p, &link).unwrap();
    assert_eq!(
        check(vec![entry(&link, 0o777)]).code(),
        Code::PermissionMismatch
    );
    assert_eq!(
        check(vec![entry(&d.path().join("gone"), 0o600)]),
        Outcome::UNAVAILABLE
    );
    // One missing entry does not hide a mismatch, and no manifest is no pass.
    let gone = entry(&d.path().join("gone"), 0o600);
    assert_eq!(
        check(vec![gone, entry(&p, 0o400)]).code(),
        Code::PermissionMismatch
    );
    assert_eq!(check(Vec::new()), Outcome::UNAVAILABLE);
}

#[test]
fn crypto_selftest_runs_the_core_kats() {
    let mut c = CryptoSelftest;
    assert_eq!(c.id(), CheckId::CryptoSelftest);
    assert_eq!(run(&mut c).status(), Status::Ok);
}
