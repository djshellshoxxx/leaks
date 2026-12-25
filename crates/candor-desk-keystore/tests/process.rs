// SPDX-License-Identifier: AGPL-3.0-or-later
//! Linux process state: K11 and the case ids leave the heap on lock (ST-027 in part), and hardening applies.
//! One test, so that nothing else in this process allocates or changes process limits.
#![cfg(target_os = "linux")]
#![allow(
    clippy::disallowed_methods, // test-only: constant /proc paths of this process
    clippy::unwrap_used,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]

mod common;

use candor_core::secret::CaseKey;
use candor_desk_keystore::*;
use common::*;
use std::io::{Read, Seek, SeekFrom};
use zeroize::Zeroizing;

/// Find every occurrence of `masked`, given XOR 0xFF, in writable non-stack memory, and return
/// the four bytes after each.
///
/// The stack is left out: Rust moves leave copies there that `zeroize` cannot reach (a
/// documented residual, IMPL-00 §5).
fn scan_heap(masked: &[u8]) -> Vec<[u8; 4]> {
    let maps = std::fs::read_to_string("/proc/self/maps").unwrap(); // safefs-lint: allow(test-only constant /proc path)
    let mut mem = std::fs::File::open("/proc/self/mem").unwrap(); // safefs-lint: allow(test-only constant /proc path)
    let here = std::ptr::from_ref(&masked).addr();
    let mut hits = Vec::new();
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
        hits.extend(
            buf.windows(masked.len() + 4)
                .filter(|w| w.iter().zip(masked).all(|(x, m)| *x == !*m))
                .map(|w| <[u8; 4]>::try_from(&w[masked.len()..]).unwrap()),
        );
        // The copy must not be found by a later scan.
        buf.fill(0);
    }
    hits
}

/// Recover K11 from slot 0 of the file, as token 1 would, and return it masked.
fn masked_k11(file: &[u8]) -> [u8; 32] {
    let k11 = Zeroizing::new(slot_k11(file, 0, 0).unwrap());
    core::array::from_fn(|i| !k11[i])
}

const CASES: usize = 100;
/// The sentinel case ids are this, inverted, and a counter.
const MASKED_CASE: [u8; 12] = [
    0x1C, 0xE7, 0x35, 0x92, 0x4B, 0xD8, 0x06, 0xA1, 0x7F, 0x53, 0xCE, 0x20,
];

/// On the stack only, so that the test itself puts no id on the heap.
fn case_ids() -> [[u8; 16]; CASES] {
    core::array::from_fn(|n| {
        let mut id = [0; 16];
        for (x, m) in id.iter_mut().zip(MASKED_CASE) {
            *x = !m;
        }
        id[12..].copy_from_slice(&u32::try_from(n).unwrap().to_be_bytes());
        id
    })
}

fn distinct_cases_in_heap() -> usize {
    let hits = scan_heap(&MASKED_CASE);
    hits.iter().collect::<std::collections::BTreeSet<_>>().len()
}

struct StackLog([[u8; 16]; CASES]);

impl VerifiedErasureLog for StackLog {
    fn erased_cases(&self) -> &[[u8; 16]] {
        &self.0
    }
}

#[test]
fn secrets_are_wiped_on_lock_and_the_process_is_hardened() {
    let clock = Clock::default();
    let mut ks = hardware_keystore(&clock);
    ks.generate_identity_key().unwrap();
    let masked = masked_k11(&ks.to_bytes().unwrap());
    // Control: the scan does find the live key.
    assert_eq!(scan_heap(&masked).len(), 1);
    ks.lock_signal().raise(LockReason::OsLock);
    assert!(!ks.poll());
    assert_eq!(scan_heap(&masked).len(), 0);

    case_ids_are_wiped_on_lock(&mut ks);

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

fn case_ids_are_wiped_on_lock(ks: &mut DeskKeystore) {
    let key = CaseKey::from_bytes([8; 32]);
    let ids = case_ids();
    let _ = unlock(ks).unwrap();
    ks.apply_erasure_log(&ErasureLog(vec![])).unwrap();
    let keys: [_; CASES] = core::array::from_fn(|n| (ids[n], 1, &key));
    ks.cache_case_keys(&keys).unwrap();
    // Control: the scan does find the live index.
    assert_eq!(distinct_cases_in_heap(), CASES);
    ks.lock(LockReason::OsLock);
    let after_cache = distinct_cases_in_heap();
    // The index read at unlock, a purge and the list of erased cases.
    let _ = unlock(ks).unwrap();
    assert_eq!(distinct_cases_in_heap(), CASES);
    assert_eq!(ks.apply_erasure_log(&StackLog(ids)), Ok(CASES));
    assert_eq!(distinct_cases_in_heap(), CASES);
    ks.lock(LockReason::OsLock);
    let after_purge = distinct_cases_in_heap();
    assert_eq!((after_cache, after_purge), (0, 0));
}
