// SPDX-License-Identifier: AGPL-3.0-or-later
//! Attack, crash and restore tests against an in-memory object store with compliance
//! lock semantics.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

mod attacks;
mod compromise;
mod format;
mod insider;
mod lab;
mod restores;
mod structural;
