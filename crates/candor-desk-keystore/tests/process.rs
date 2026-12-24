// SPDX-License-Identifier: AGPL-3.0-or-later
//! Linux process state: K11 leaves the heap on lock (ST-027 in part), and hardening applies.
//! One test, so that nothing else in this process allocates or changes process limits.
#![cfg(target_os = "linux")]
#![allow(
    clippy::disallowed_methods, // test-only: constant /proc paths of this process
    clippy::unwrap_used,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]

mod common;

use candor_core::hash::sha256;
use candor_core::record::{RecordAad, open_record};
use candor_core::secret::AeadKey;
use candor_desk_keystore::*;
use common::*;
use std::io::{Read, Seek, SeekFrom};

/// Count occurrences of `key`, given XOR 0xFF, in writable non-stack memory.
///
/// The stack is left out: Rust moves leave copies there that `zeroize` cannot reach (a
/// documented residual, IMPL-00 §5).
fn count_in_heap(masked: &[u8; 32]) -> usize {
    let maps = std::fs::read_to_string("/proc/self/maps").unwrap(); // safefs-lint: allow(test-only constant /proc path)
    let mut mem = std::fs::File::open("/proc/self/mem").unwrap(); // safefs-lint: allow(test-only constant /proc path)
    let here = std::ptr::from_ref(&masked).addr();
    let mut hits = 0;
    let mut buf = Vec::new();
    for line in maps.lines() {
        let mut f = line.split_whitespace();
        let (range, perms) = (f.next().unwrap(), f.next().unwrap());
        let (a, b) = range.split_once('-').unwrap();
        let a = usize::from_str_radix(a, 16).unwrap();
        let b = usize::from_str_radix(b, 16).unwrap();
        if !perms.starts_with("rw") || line.ends_with("[stack]") || (a..b).contains(&here) {
            continue;
        }
        buf.clear();
        buf.reserve_exact(b - a + 32); // no regrowth: it would leave stray copies
        mem.seek(SeekFrom::Start(a as u64)).unwrap();
        if mem
            .by_ref()
            .take((b - a) as u64)
            .read_to_end(&mut buf)
            .is_err()
        {
            continue;
        }
        hits += buf
            .windows(32)
            .filter(|w| w.iter().zip(masked).all(|(x, m)| *x == !*m))
            .count();
        // The copy must not be found by a later scan.
        buf.fill(0);
    }
    hits
}

/// Recover K11 from slot 0 of the file, as token 1 would, and return it masked.
fn masked_k11(file: &[u8]) -> [u8; 32] {
    let (salt, credential) = (&file[13..45], &file[47..63]);
    let k10 = sha256(&[&[1; 32], salt, credential]);
    let slot_key = sha256(&[b"test slot", &k10, &OWNER.device_id]);
    let aad = RecordAad::DeskKeystoreSlot {
        user_id: OWNER.user_id,
        device_id: OWNER.device_id,
        slot: 0,
    };
    let k11 = open_record(&AeadKey::from_bytes(slot_key), &aad, &file[63..63 + 79]).unwrap();
    core::array::from_fn(|i| !k11[i])
}

#[test]
fn k11_is_wiped_on_lock_and_the_process_is_hardened() {
    let clock = Clock::default();
    let mut ks = hardware_keystore(&clock);
    ks.generate_identity_key().unwrap();
    let masked = masked_k11(&ks.to_bytes().unwrap());
    // Control: the scan does find the live key.
    assert_eq!(count_in_heap(&masked), 1);
    ks.lock_signal().raise(LockReason::OsLock);
    assert!(!ks.poll());
    assert_eq!(count_in_heap(&masked), 0);

    let _ = harden_process(MemoryLockPolicy::IfUnlimited).unwrap();
    let limits = std::fs::read_to_string("/proc/self/limits").unwrap(); // safefs-lint: allow(test-only constant /proc path)
    let core = limits
        .lines()
        .find(|l| l.starts_with("Max core file size"))
        .unwrap();
    let values: Vec<_> = core.split_whitespace().skip(4).take(2).collect();
    assert_eq!(values, ["0", "0"]);
    assert_eq!(
        rustix::process::dumpable_behavior(),
        Ok(rustix::process::DumpableBehavior::NotDumpable)
    );
    // Hardening twice is harmless, and the keystore still works.
    let _ = harden_process(MemoryLockPolicy::IfUnlimited).unwrap();
    let _ = unlock(&mut ks).unwrap();
}
