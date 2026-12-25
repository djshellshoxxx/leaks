// SPDX-License-Identifier: AGPL-3.0-or-later
//! `tor.config_hash`: the torrc equals the expected template (NET-034). The
//! expected digest must come from a signed source; verifying that signature is
//! not done here.

use candor_log::ids::UtcMillis;
use candor_safe_read::{Policy, Status as Read, read_checked};

use crate::agent::Check;
use crate::catalogue::CheckId;
use crate::outcome::{Code, Outcome};

const MAX_TORRC: u64 = 64 * 1024;

/// One torrc against one digest.
#[derive(Debug)]
pub struct TorrcHash {
    path: String,
    expected: [u8; 32],
    policy: Policy,
}

impl TorrcHash {
    /// `owners` are the uids the file may belong to; group and others may not
    /// write it.
    #[must_use]
    pub fn new(path: String, expected: [u8; 32], owners: Vec<u32>) -> Self {
        Self {
            path,
            expected,
            policy: Policy {
                max_bytes: MAX_TORRC,
                owners,
                deny_mode: 0o022,
            },
        }
    }
}

/// An include pulls in settings that the digest does not cover.
fn has_include(torrc: &[u8]) -> bool {
    torrc.split(|b| *b == b'\n').any(|line| {
        line.trim_ascii_start()
            .get(..8)
            .is_some_and(|w| w.eq_ignore_ascii_case(b"%include"))
    })
}

impl Check for TorrcHash {
    fn id(&self) -> CheckId {
        CheckId::TorConfigHash
    }

    fn run(&mut self, _: UtcMillis) -> Outcome {
        let content = match read_checked(&self.path, &self.policy) {
            Ok(c) => c,
            Err(Read::Missing | Read::Io | Read::Usage) => return Outcome::UNAVAILABLE,
            // Symlink, special file, owner, mode or size: someone changed it.
            Err(_) => return Outcome::fail(Code::CheckFailed),
        };
        if has_include(&content) {
            return Outcome::fail(Code::CheckFailed);
        }
        if candor_core::hash::sha256(&[&content]) == self.expected {
            Outcome::OK
        } else {
            Outcome::fail(Code::HashMismatch)
        }
    }
}
