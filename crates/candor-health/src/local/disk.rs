// SPDX-License-Identifier: AGPL-3.0-or-later
//! `storage.disk_free`: `statvfs`, reduced to a band.

use std::path::{Path, PathBuf};

use candor_log::ids::UtcMillis;

use crate::agent::Check;
use crate::bands;
use crate::catalogue::CheckId;
use crate::outcome::Outcome;

/// Free space of one volume.
#[derive(Debug)]
pub struct DiskFree(PathBuf);

impl DiskFree {
    /// `volume` is any path on it, from the host configuration.
    #[must_use]
    pub fn new(volume: &Path) -> Self {
        Self(volume.to_path_buf())
    }
}

impl Check for DiskFree {
    fn id(&self) -> CheckId {
        CheckId::DiskFree
    }

    fn run(&mut self, _: UtcMillis) -> Outcome {
        rustix::fs::statvfs(&self.0) // safefs-lint: allow(statvfs of a configured volume, no file access)
            .map_or(Outcome::UNAVAILABLE, |s| {
                bands::disk_free(s.f_bavail, s.f_blocks)
            })
    }
}
