// SPDX-License-Identifier: AGPL-3.0-or-later
//! Reads catalog directories and approval manifests. The only filesystem access of the
//! library.
//!
//! Layout: `CATALOGS/<locale>/*.ftl` and `APPROVALS/<locale>.json`. Symlinks, nested
//! directories and unexpected files are refused (fail closed), and every read is bounded.
//!
//! `candor-safefs` (ADR-027) serves stores of server-created objects named by id; it cannot
//! read a source tree by name. This read-only build tool therefore uses `std` directly, with
//! the reviewed per-line exceptions below.

use std::fmt;
use std::fs::{self, File}; // safefs-lint: allow(read-only lint of repository files)
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::catalog::MAX_FILE_BYTES;
use crate::{LocaleInput, MAX_MANIFEST_BYTES, SourceFile};

const MAX_LOCALES: usize = 128;
const MAX_FILES_PER_LOCALE: usize = 64;

/// The input could not be read as a catalog tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InputError(pub String);

impl fmt::Display for InputError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for InputError {}

/// The source catalog and the translated locales, in name order.
#[derive(Debug, Clone)]
pub struct Catalogs {
    /// English source.
    pub source: LocaleInput,
    /// Translations.
    pub locales: Vec<LocaleInput>,
}

fn fail(path: &Path, what: &str) -> InputError {
    let shown = crate::report::escape(&path.display().to_string());
    InputError(format!("{shown}: {what}"))
}

struct DirEntry {
    path: PathBuf,
    name: String,
    is_dir: bool,
}

#[allow(clippy::disallowed_methods, reason = "read-only build-time input")] // safefs-lint: allow(read-only lint of repository files; no server storage)
fn list(dir: &Path, limit: usize) -> Result<Vec<DirEntry>, InputError> {
    let mut out = Vec::new();
    let read = fs::read_dir(dir).map_err(|_| fail(dir, "cannot list"))?; // safefs-lint: allow(read-only lint of repository files)
    for entry in read {
        let entry = entry.map_err(|_| fail(dir, "cannot list"))?;
        let path = entry.path();
        // Does not follow symlinks.
        let kind = entry.file_type().map_err(|_| fail(&path, "cannot stat"))?;
        if !(kind.is_dir() || kind.is_file()) {
            return Err(fail(&path, "not a regular file or directory"));
        }
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| fail(&path, "name is not UTF-8"))?;
        out.push(DirEntry {
            path,
            name,
            is_dir: kind.is_dir(),
        });
        if out.len() > limit {
            return Err(fail(dir, "too many entries"));
        }
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

#[allow(clippy::disallowed_methods, reason = "read-only build-time input")] // safefs-lint: allow(read-only lint of repository files; no server storage)
fn read_text(path: &Path, max: usize) -> Result<String, InputError> {
    let file = File::open(path).map_err(|_| fail(path, "cannot open"))?; // safefs-lint: allow(read-only lint of repository files)
    let mut bytes = Vec::new();
    file.take((max as u64).saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|_| fail(path, "cannot read"))?;
    if bytes.len() > max {
        return Err(fail(path, "file too large"));
    }
    String::from_utf8(bytes).map_err(|_| fail(path, "not UTF-8"))
}

/// A locale directory name: a BCP 47 shaped ASCII tag.
fn valid_tag(tag: &str) -> bool {
    (2..=35).contains(&tag.len())
        && tag.split('-').all(|part| {
            (1..=8).contains(&part.len()) && part.bytes().all(|b| b.is_ascii_alphanumeric())
        })
}

fn read_locale(dir: &DirEntry) -> Result<LocaleInput, InputError> {
    let mut files = Vec::new();
    for entry in list(&dir.path, MAX_FILES_PER_LOCALE)? {
        if entry.is_dir || !entry.name.ends_with(".ftl") {
            return Err(fail(
                &entry.path,
                "only .ftl files belong in a locale directory",
            ));
        }
        files.push(SourceFile {
            text: read_text(&entry.path, MAX_FILE_BYTES)?,
            name: entry.name,
        });
    }
    Ok(LocaleInput {
        tag: dir.name.clone(),
        files,
        approvals: None,
    })
}

/// Loads `catalogs/<locale>/*.ftl`, the source locale `source_tag` and, if given, the
/// manifests `approvals/<locale>.json`.
pub fn load(
    catalogs: &Path,
    source_tag: &str,
    approvals: Option<&Path>,
) -> Result<Catalogs, InputError> {
    let mut source = None;
    let mut locales = Vec::new();
    for entry in list(catalogs, MAX_LOCALES)? {
        if !entry.is_dir {
            if entry.name.ends_with(".ftl") {
                return Err(fail(&entry.path, "catalog outside a locale directory"));
            }
            continue;
        }
        if !valid_tag(&entry.name) {
            return Err(fail(&entry.path, "not a locale tag"));
        }
        let locale = read_locale(&entry)?;
        if locale.tag == source_tag {
            source = Some(locale);
        } else {
            locales.push(locale);
        }
    }
    let source = source.ok_or_else(|| fail(catalogs, "no source locale directory"))?;
    if let Some(dir) = approvals {
        for entry in list(dir, MAX_LOCALES)? {
            let tag = entry.name.strip_suffix(".json").filter(|_| !entry.is_dir);
            let locale = tag
                .and_then(|t| locales.iter_mut().find(|l| l.tag == t))
                .ok_or_else(|| fail(&entry.path, "not <locale>.json of a translated locale"))?;
            locale.approvals = Some(read_text(&entry.path, MAX_MANIFEST_BYTES)?);
        }
    }
    Ok(Catalogs { source, locales })
}
