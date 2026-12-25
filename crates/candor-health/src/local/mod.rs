// SPDX-License-Identifier: AGPL-3.0-or-later
//! Checks that need nothing but this host: each reads effective state and
//! returns a closed [`crate::Outcome`]. No path, address or content is returned.

mod crypto;
mod disk;
mod listeners;
mod secrets;
mod torrc;

pub use crypto::CryptoSelftest;
pub use disk::DiskFree;
pub use listeners::{Listener, Listeners, Proto};
pub use secrets::{SecretFile, SecretPerms};
pub use torrc::TorrcHash;
