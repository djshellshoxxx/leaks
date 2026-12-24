// SPDX-License-Identifier: AGPL-3.0-or-later
//! Registry types shared by the generated table (hand-written).

/// A registry value: a plain decimal integer, or the exact registry text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Value {
    /// Plain decimal integer (canonical form, no leading zeros).
    Int(u64),
    /// Any other registry value, kept verbatim (ratios, ranges, text units).
    Text(&'static str),
}

/// One canonical constant from `tools/constants.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry {
    /// Registry name (snake case).
    pub name: &'static str,
    /// Canonical value.
    pub value: Value,
    /// Unit as written in the registry.
    pub unit: &'static str,
    /// Owning specification document.
    pub owner_doc: &'static str,
    /// Governing ADR reference.
    pub adr: &'static str,
}
