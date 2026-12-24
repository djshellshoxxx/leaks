// SPDX-License-Identifier: AGPL-3.0-or-later
//! Typed Candor limits and timing constants (ST-167, ADR-047(11)).
//!
//! `generated` is produced from `tools/constants.json` (read-only input) by
//! `scripts/gen_constants.py`; do not edit it by hand. `types` holds the
//! hand-written registry types. `tests/registry_drift.rs` fails on any drift.

mod generated;
mod types;

pub use generated::*;
pub use types::{Entry, Value};
