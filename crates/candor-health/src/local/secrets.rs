// SPDX-License-Identifier: AGPL-3.0-or-later
//! `perm.secrets`: owner and mode of secret files, without opening them. The
//! entries come from the Secret Placement Manifest; parsing it is not done here.

use candor_log::ids::UtcMillis;
use rustix::fs::{AtFlags, CWD, FileType, statat}; // safefs-lint: allow(metadata of configured secret paths; contents are never opened)

use crate::agent::Check;
use crate::catalogue::CheckId;
use crate::outcome::{Code, Outcome};

/// What one secret file must look like.
#[derive(Clone, Debug)]
pub struct SecretFile {
    /// Absolute path from the manifest.
    pub path: String,
    /// Owner.
    pub uid: u32,
    /// Group.
    pub gid: u32,
    /// No permission, setuid, setgid or sticky bit outside this mask.
    pub max_mode: u32,
}

/// The check.
#[derive(Debug)]
pub struct SecretPerms(Vec<SecretFile>);

impl SecretPerms {
    /// An empty list never passes.
    #[must_use]
    pub fn new(files: Vec<SecretFile>) -> Self {
        Self(files)
    }
}

/// `None`: cannot be inspected.
fn matches_manifest(f: &SecretFile) -> Option<bool> {
    let st = statat(CWD, f.path.as_str(), AtFlags::SYMLINK_NOFOLLOW).ok()?; // safefs-lint: allow(lstat of a manifest path)
    Some(
        FileType::from_raw_mode(st.st_mode) == FileType::RegularFile
            && st.st_uid == f.uid
            && st.st_gid == f.gid
            && st.st_mode & 0o7777 & !f.max_mode == 0,
    )
}

impl Check for SecretPerms {
    fn id(&self) -> CheckId {
        CheckId::SecretPermissions
    }

    fn run(&mut self, _: UtcMillis) -> Outcome {
        let results: Vec<Option<bool>> = self.0.iter().map(matches_manifest).collect();
        if results.contains(&Some(false)) {
            Outcome::fail(Code::PermissionMismatch)
        } else if results.is_empty() || results.contains(&None) {
            Outcome::UNAVAILABLE
        } else {
            Outcome::OK
        }
    }
}
