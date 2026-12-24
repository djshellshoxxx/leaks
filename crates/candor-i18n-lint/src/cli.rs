// SPDX-License-Identifier: AGPL-3.0-or-later
//! Command line options and the run they describe; `main` only writes the report.

use std::fmt::Write as _;
use std::path::PathBuf;

use crate::{input, lint, skeleton};

/// Exit status: nothing failed.
pub const PASSED: u8 = 0;
/// Exit status: findings fail the run.
pub const FAILED: u8 = 1;
/// Exit status: usage, unreadable input or unwritten report.
pub const CANNOT_CHECK: u8 = 2;

/// Parsed command line.
#[derive(Debug, Default)]
pub struct Options {
    /// `--catalogs`
    pub catalogs: Option<PathBuf>,
    /// `--approvals`
    pub approvals: Option<PathBuf>,
    /// `--report`
    pub report: Option<PathBuf>,
    /// `--source`
    pub source: Option<String>,
    /// `--surface`
    pub surface: Option<String>,
    /// `--skeleton`
    pub skeleton: Option<String>,
    /// `--strict`
    pub strict: bool,
    /// `--require-enabled`
    pub require_enabled: bool,
}

/// `None` on an unknown flag, a missing value, or `--skeleton` without `--report` (it
/// would be silently lost).
pub fn parse(args: &[String]) -> Option<Options> {
    let mut o = Options::default();
    let mut rest = args.iter();
    while let Some(flag) = rest.next() {
        match flag.as_str() {
            "--strict" => o.strict = true,
            "--require-enabled" => o.require_enabled = true,
            name => {
                let value = rest.next()?;
                match name {
                    "--catalogs" => o.catalogs = Some(value.into()),
                    "--approvals" => o.approvals = Some(value.into()),
                    "--report" => o.report = Some(value.into()),
                    "--source" => o.source = Some(value.clone()),
                    "--surface" => o.surface = Some(value.clone()),
                    "--skeleton" => o.skeleton = Some(value.clone()),
                    _ => return None,
                }
            }
        }
    }
    (o.skeleton.is_none() || o.report.is_some()).then_some(o)
}

/// Runs the command: the exit status and the text of the report.
pub fn execute(o: &Options) -> (u8, String) {
    let Some(dir) = &o.catalogs else {
        return (CANNOT_CHECK, "--catalogs is required\n".to_owned());
    };
    let source_tag = o.source.as_deref().unwrap_or("en");
    let surface = o.surface.as_deref().unwrap_or("source-ui");
    let catalogs = match input::load(dir, source_tag, o.approvals.as_deref()) {
        Ok(c) => c,
        Err(e) => return (CANNOT_CHECK, format!("cannot check: {e}\n")),
    };
    if let Some(wanted) = &o.skeleton {
        return match catalogs.locales.iter().find(|l| &l.tag == wanted) {
            Some(l) => match skeleton(surface, &catalogs.source, l) {
                Some(text) => (PASSED, text),
                None => (CANNOT_CHECK, "could not process the catalogs\n".to_owned()),
            },
            None => (CANNOT_CHECK, "no such translated locale\n".to_owned()),
        };
    }
    let report = lint(surface, &catalogs.source, &catalogs.locales);
    let failed = report.failed(o.strict, o.require_enabled);
    let mut text = report.to_string();
    let verdict = if failed { "FAILED" } else { "passed" };
    // Writing to a String cannot fail.
    let _ = writeln!(
        text,
        "{verdict}: {} translated locale(s), {} finding(s)",
        report.locales.len(),
        report.findings.len()
    );
    (if failed { FAILED } else { PASSED }, text)
}
