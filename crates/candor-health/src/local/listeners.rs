// SPDX-License-Identifier: AGPL-3.0-or-later
//! `net.listeners`: IP listeners from `/proc/<pid>/net` against the inventory
//! (ARCH-033). It sees the agent's network namespace only: TCP, UDP, UDP-Lite
//! and raw IP sockets. Not SCTP, packet, ping or Unix sockets, and not the
//! owning process.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use candor_log::ids::UtcMillis;
use candor_safe_read::{Policy, Status as Read, read_checked};

use crate::agent::Check;
use crate::catalogue::CheckId;
use crate::outcome::{Code, Outcome};

const MAX_TABLE: u64 = 4 * 1024 * 1024;

/// Transport protocol.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
#[allow(missing_docs)]
pub enum Proto {
    Tcp,
    Udp,
    UdpLite,
    Raw,
}

/// A bound socket that accepts traffic. It never leaves the host.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct Listener {
    /// Protocol.
    pub proto: Proto,
    /// Local address.
    pub addr: IpAddr,
    /// Local port; for a raw socket, its IP protocol number.
    pub port: u16,
}

/// The check.
#[derive(Debug)]
pub struct Listeners {
    dir: String,
    policy: Policy,
    inventory: Vec<Listener>,
}

impl Listeners {
    /// `dir` is `/proc/<own pid>/net` (`/proc/net` is a symlink and is refused),
    /// `owners` the uids its files may belong to.
    #[must_use]
    pub fn new(dir: String, owners: Vec<u32>, inventory: Vec<Listener>) -> Self {
        Self {
            dir,
            policy: Policy {
                max_bytes: MAX_TABLE,
                owners,
                deny_mode: 0o022,
            },
            inventory,
        }
    }

    /// Every listener in the tables, or `None` when any of them cannot be read
    /// and understood completely.
    #[must_use]
    pub fn observe(&self) -> Option<Vec<Listener>> {
        let mut out = Vec::new();
        // The v6 tables are absent when the kernel has no IPv6, the UDP-Lite
        // ones when it has no UDP-Lite.
        for (name, proto, optional) in [
            ("tcp", Proto::Tcp, false),
            ("udp", Proto::Udp, false),
            ("raw", Proto::Raw, false),
            ("tcp6", Proto::Tcp, true),
            ("udp6", Proto::Udp, true),
            ("raw6", Proto::Raw, true),
            ("udplite", Proto::UdpLite, true),
            ("udplite6", Proto::UdpLite, true),
        ] {
            let path = format!("{}/{name}", self.dir);
            match read_checked(&path, &self.policy) {
                Ok(table) => parse(std::str::from_utf8(&table).ok()?, proto, &mut out)?,
                Err(Read::Missing) if optional => {}
                Err(_) => return None,
            }
        }
        Some(out)
    }
}

/// One `/proc/net` table. TCP listens in state 0A; an unconnected datagram or
/// raw socket is 07.
fn parse(table: &str, proto: Proto, out: &mut Vec<Listener>) -> Option<()> {
    let mut lines = table.lines();
    if !lines.next()?.trim_start().starts_with("sl ") {
        return None;
    }
    let wanted = match proto {
        Proto::Tcp => "0A",
        Proto::Udp | Proto::UdpLite | Proto::Raw => "07",
    };
    for line in lines {
        let mut fields = line.split_ascii_whitespace();
        let (local, state) = (fields.nth(1)?, fields.nth(1)?);
        if state != wanted {
            continue;
        }
        let (addr, port) = local.split_once(':')?;
        out.push(Listener {
            proto,
            addr: address(addr)?,
            port: u16::from_str_radix(port, 16).ok()?,
        });
    }
    Some(())
}

/// The kernel prints each 32-bit word of the address in host byte order.
fn address(hex: &str) -> Option<IpAddr> {
    if !matches!(hex.len(), 8 | 32) || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut bytes = Vec::with_capacity(16);
    for at in (0..hex.len()).step_by(8) {
        let word = u32::from_str_radix(hex.get(at..at.checked_add(8)?)?, 16).ok()?;
        bytes.extend_from_slice(&word.to_ne_bytes());
    }
    match <[u8; 4]>::try_from(bytes.as_slice()) {
        Ok(v4) => Some(IpAddr::V4(Ipv4Addr::from(v4))),
        Err(_) => <[u8; 16]>::try_from(bytes.as_slice())
            .ok()
            .map(|v6| IpAddr::V6(Ipv6Addr::from(v6))),
    }
}

impl Check for Listeners {
    fn id(&self) -> CheckId {
        CheckId::NetListeners
    }

    fn run(&mut self, _: UtcMillis) -> Outcome {
        match self.observe() {
            None => Outcome::UNAVAILABLE,
            Some(seen) if seen.iter().all(|l| self.inventory.contains(l)) => Outcome::OK,
            Some(_) => Outcome::fail(Code::UnexpectedListener),
        }
    }
}
