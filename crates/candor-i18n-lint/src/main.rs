// SPDX-License-Identifier: AGPL-3.0-or-later
//! `candor-i18n-lint` command line.
//!
//! ```text
//! candor-i18n-lint --catalogs DIR [--approvals DIR] [--source en] [--surface source-ui]
//!                  [--strict] [--require-enabled] [--report NEW-FILE]
//! candor-i18n-lint --catalogs DIR --skeleton LOCALE --report NEW-FILE
//! ```
//! Exit status: 0 passed, 1 findings fail the run, 2 could not check (usage, unreadable input,
//! report not written). Nothing is printed (LOG-001); the findings go to the `--report` file,
//! which must not exist yet.

use std::io::Write as _;
use std::path::Path;
use std::process::ExitCode;

use candor_i18n_lint::cli::{CANNOT_CHECK, execute, parse};

/// Creates `path`; an existing file or symlink is left alone and reported as a failure.
#[allow(clippy::disallowed_methods, reason = "operator-named report file")] // safefs-lint: allow(create-new report file named on the command line)
fn write_new(path: &Path, text: &str) -> std::io::Result<()> {
    std::fs::File::create_new(path)?.write_all(text.as_bytes()) // safefs-lint: allow(create-new report file named on the command line)
}

fn main() -> ExitCode {
    // Non-UTF-8 arguments are a usage error.
    let args: Option<Vec<String>> = std::env::args_os()
        .skip(1)
        .map(|a| a.into_string().ok())
        .collect();
    let Some(options) = args.as_deref().and_then(parse) else {
        return ExitCode::from(CANNOT_CHECK);
    };
    let (status, text) = execute(&options);
    match &options.report {
        Some(path) if write_new(path, &text).is_err() => ExitCode::from(CANNOT_CHECK),
        _ => ExitCode::from(status),
    }
}
