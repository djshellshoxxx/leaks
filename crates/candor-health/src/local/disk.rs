// SPDX-License-Identifier: AGPL-3.0-or-later
//! `storage.disk_free`: `statvfs`, reduced to a band.

use std::path::{Path, PathBuf};

use candor_log::ids::UtcMillis;
use rustix::fs::StatVfs; // safefs-lint: allow(type name only, no file access)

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
            .map_or(Outcome::UNAVAILABLE, |s| band_of(&s))
    }
}

/// `f_bavail`, not `f_bfree`: the services cannot use root's reserve.
fn band_of(s: &StatVfs) -> Outcome {
    bands::disk_free(s.f_bavail, s.f_blocks)
}

#[cfg(test)]
mod tests {
    use rustix::fs::StatVfsMountFlags; // safefs-lint: allow(test builds a statvfs value, no file access)

    use super::*;

    #[test]
    fn blocks_reserved_for_root_do_not_count_as_free() {
        let volume = StatVfs {
            f_bsize: 4096,
            f_frsize: 4096,
            f_blocks: 100,
            f_bfree: 60,
            f_bavail: 5,
            f_files: 0,
            f_ffree: 0,
            f_favail: 0,
            f_fsid: 0,
            f_flag: StatVfsMountFlags::empty(),
            f_namemax: 255,
        };
        assert_eq!(band_of(&volume), bands::disk_free(5, 100));
    }
}
