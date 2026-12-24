// SPDX-License-Identifier: AGPL-3.0-or-later
//! Keystore container and index layout (SPEC-NOTES decision 1). Trust Path parser.
//!
//! ```text
//! prefix    = "CDKS" ‖ 0x01 ‖ u16 suite ‖ u32 k11_version ‖ u8 slots ‖ slot* ‖ u32 entries
//! slot      = u8 kind ‖ salt (32) ‖ u16 len ‖ credential ‖ record(K11) (79)
//! container = prefix ‖ record(32-byte secret)* (79 each) ‖ u32 len ‖ record(index)
//! index     = 0x01 ‖ u64 generation ‖ u32 k11_version ‖ SHA-256(prefix) ‖ u32 entries
//!             ‖ (id (37) ‖ SHA-256(record))*          ids strictly ascending
//! ```
//!
//! Records are 04 §13.8 records. Nothing about their purpose, and no case id, is readable
//! without K11: a stolen file shows the slots and the number of records.

use crate::authenticator::{AuthenticatorKind, MAX_CREDENTIAL_LEN};
use crate::error::{KeystoreError, Result};
use candor_core::Suite;
use candor_core::hash::sha256;
use candor_core::record::{RECORD_HEADER_LEN, record_header};
use candor_core::suite::AEAD_TAG_LEN;
use zeroize::{Zeroize, Zeroizing};

const MAGIC: &[u8; 4] = b"CDKS";
const VERSION: u8 = 1;
const INDEX_VERSION: u8 = 1;
/// A record holding one 32-byte secret.
pub(crate) const RECORD_LEN: usize = RECORD_HEADER_LEN + 32 + AEAD_TAG_LEN;
pub(crate) const MAX_SLOTS: usize = 8;
/// Most records in one keystore.
pub const MAX_RECORDS: usize = 8192;
const INDEX_FIXED: usize = 1 + 8 + 4 + 32 + 4;
const ID_LEN: usize = 1 + 36;
const INDEX_ENTRY: usize = ID_LEN + 32;
const MAX_INDEX_RECORD: usize =
    RECORD_HEADER_LEN + INDEX_FIXED + MAX_RECORDS * INDEX_ENTRY + AEAD_TAG_LEN;
/// Largest keystore file. Refuse to read more than this from disk.
pub const MAX_KEYSTORE_LEN: usize = 16
    + MAX_SLOTS * (1 + 32 + 2 + MAX_CREDENTIAL_LEN + RECORD_LEN)
    + MAX_RECORDS * RECORD_LEN
    + 4
    + MAX_INDEX_RECORD;

pub(crate) type SealedKey = [u8; RECORD_LEN];

/// What a private key is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum KeyRole {
    /// User Identity Key K08 (Ed25519).
    Identity = 1,
    /// User Encryption Key K09 (X-Wing).
    Encryption = 2,
    /// Member Epoch Key K04 (X-Wing).
    MemberEpoch = 3,
    /// Channel Identity Key K03 (Ed25519).
    ChannelIdentity = 4,
}

const CASE_KEY_TAG: u8 = 0x10;

/// Identity of a record. `Debug` is redacted: case ids say what the member works on.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum RecordId {
    Key { role: KeyRole, key_id: [u8; 32] },
    CaseKey { case_id: [u8; 16], version: u32 },
}

impl core::fmt::Debug for RecordId {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("RecordId(<redacted>)")
    }
}

impl Zeroize for RecordId {
    fn zeroize(&mut self) {
        match self {
            Self::Key { key_id, .. } => key_id.zeroize(),
            Self::CaseKey { case_id, version } => {
                case_id.zeroize();
                version.zeroize();
            }
        }
    }
}

impl RecordId {
    fn write(&self, out: &mut Vec<u8>) {
        match self {
            Self::Key { role, key_id } => {
                out.push(*role as u8);
                out.extend_from_slice(key_id);
                out.extend_from_slice(&[0; 4]);
            }
            Self::CaseKey { case_id, version } => {
                out.push(CASE_KEY_TAG);
                out.extend_from_slice(case_id);
                out.extend_from_slice(&version.to_be_bytes());
                out.extend_from_slice(&[0; 16]);
            }
        }
    }

    fn read(r: &mut Reader<'_>) -> Result<Self> {
        let role = match r.u8()? {
            1 => KeyRole::Identity,
            2 => KeyRole::Encryption,
            3 => KeyRole::MemberEpoch,
            4 => KeyRole::ChannelIdentity,
            CASE_KEY_TAG => {
                let case_id = r.array()?;
                let version = r.u32()?;
                if r.array::<16>()? != [0; 16] {
                    return Err(KeystoreError::Malformed("index padding"));
                }
                return Ok(Self::CaseKey { case_id, version });
            }
            _ => return Err(KeystoreError::Malformed("record type")),
        };
        let key_id = r.array()?;
        if r.u32()? != 0 {
            return Err(KeystoreError::Malformed("index padding"));
        }
        Ok(Self::Key { role, key_id })
    }
}

/// Bounds-checked reader.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let (a, b) = self
            .0
            .split_at_checked(n)
            .ok_or(KeystoreError::Malformed("truncated"))?;
        self.0 = b;
        Ok(a)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        self.take(N)?
            .try_into()
            .map_err(|_| KeystoreError::Malformed("truncated"))
    }

    fn u8(&mut self) -> Result<u8> {
        self.array::<1>().map(|[b]| b)
    }

    fn u16(&mut self) -> Result<u16> {
        self.array().map(u16::from_be_bytes)
    }

    fn u32(&mut self) -> Result<u32> {
        self.array().map(u32::from_be_bytes)
    }

    /// A u32 count or length no larger than `max`.
    fn bounded(&mut self, max: usize) -> Result<usize> {
        usize::try_from(self.u32()?)
            .ok()
            .filter(|n| *n <= max)
            .ok_or(KeystoreError::TooLarge)
    }

    fn end(&self) -> Result<()> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(KeystoreError::Malformed("trailing data"))
        }
    }
}

fn u32_len(n: usize) -> Result<[u8; 4]> {
    u32::try_from(n)
        .map(u32::to_be_bytes)
        .map_err(|_| KeystoreError::TooLarge)
}

/// One authenticator slot as stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Slot {
    pub kind: AuthenticatorKind,
    pub salt: [u8; 32],
    pub credential: Vec<u8>,
    pub sealed_k11: SealedKey,
}

/// A parsed keystore file. Holds ciphertext and public values only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Container {
    pub k11_version: u32,
    pub slots: Vec<Slot>,
    pub entries: Vec<SealedKey>,
    pub index: Vec<u8>,
}

/// `SHA-256(prefix)` input: everything before the records.
pub(crate) fn encode_prefix(k11_version: u32, slots: &[Slot], entries: usize) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    out.extend_from_slice(MAGIC);
    out.push(VERSION);
    out.extend_from_slice(&Suite::CandorStd1.to_be_bytes());
    out.extend_from_slice(&k11_version.to_be_bytes());
    out.push(u8::try_from(slots.len()).map_err(|_| KeystoreError::TooLarge)?);
    for s in slots {
        out.push(s.kind as u8);
        out.extend_from_slice(&s.salt);
        let len = u16::try_from(s.credential.len()).map_err(|_| KeystoreError::TooLarge)?;
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(&s.credential);
        out.extend_from_slice(&s.sealed_k11);
    }
    out.extend_from_slice(&u32_len(entries)?);
    Ok(out)
}

impl Container {
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut out = encode_prefix(self.k11_version, &self.slots, self.entries.len())?;
        for e in &self.entries {
            out.extend_from_slice(e);
        }
        out.extend_from_slice(&u32_len(self.index.len())?);
        out.extend_from_slice(&self.index);
        Ok(out)
    }

    /// Parse an untrusted file. Every length is checked before it is used.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_KEYSTORE_LEN {
            return Err(KeystoreError::TooLarge);
        }
        let mut r = Reader(bytes);
        if r.take(MAGIC.len())? != MAGIC {
            return Err(KeystoreError::Malformed("magic"));
        }
        if r.u8()? != VERSION {
            return Err(KeystoreError::Malformed("version"));
        }
        Suite::from_id_supported(r.u16()?)?;
        let k11_version = r.u32()?;
        let n_slots = usize::from(r.u8()?);
        if !(1..=MAX_SLOTS).contains(&n_slots) {
            return Err(KeystoreError::Malformed("slot count"));
        }
        let mut slots = Vec::with_capacity(n_slots);
        for _ in 0..n_slots {
            let kind = AuthenticatorKind::from_wire(r.u8()?)
                .ok_or(KeystoreError::Malformed("authenticator kind"))?;
            let salt = r.array()?;
            let len = usize::from(r.u16()?);
            if len > MAX_CREDENTIAL_LEN || (len == 0) == kind.is_hardware() {
                return Err(KeystoreError::Malformed("credential length"));
            }
            slots.push(Slot {
                kind,
                salt,
                credential: r.take(len)?.to_vec(),
                sealed_k11: r.array()?,
            });
        }
        let n = r.bounded(MAX_RECORDS)?;
        // Not pre-sized from the claimed count: memory follows bytes actually present.
        let mut entries = Vec::new();
        for _ in 0..n {
            entries.push(r.array()?);
        }
        let index_len = r.bounded(MAX_INDEX_RECORD)?;
        let index = r.take(index_len)?.to_vec();
        r.end()?;
        Ok(Self {
            k11_version,
            slots,
            entries,
            index,
        })
    }

    /// The key version in a record header is not covered by the desk AAD forms, so it is
    /// compared with the container's, which the index authenticates.
    pub fn key_versions_match(&self) -> bool {
        self.slots
            .iter()
            .map(|s| s.sealed_k11.as_slice())
            .chain(self.entries.iter().map(<[u8; RECORD_LEN]>::as_slice))
            .chain([self.index.as_slice()])
            .all(|rec| record_header(rec).is_ok_and(|h| h.key_version == self.k11_version))
    }
}

/// Records in ascending order of id, still sealed.
///
/// The ids include case ids, so the buffer is wiped on drop. It never grows, because a
/// reallocation would leave an unwiped copy. A `BTreeMap` cannot give either guarantee.
#[cfg_attr(test, derive(Debug, Clone, PartialEq))]
pub(crate) struct Records(Vec<(RecordId, SealedKey)>);

impl Drop for Records {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl Records {
    /// Room for `n` records.
    pub fn with_capacity(n: usize) -> Self {
        Self(Vec::with_capacity(n))
    }

    /// Append a record; refused when the reserved room is used up. Call [`Self::sorted`]
    /// afterwards unless ids are appended in order.
    pub fn push(&mut self, id: RecordId, sealed: SealedKey) -> Result<()> {
        if self.0.len() == self.0.capacity() {
            return Err(KeystoreError::Full);
        }
        self.0.push((id, sealed));
        Ok(())
    }

    /// Put the records in order. Fails if an id occurs twice.
    pub fn sorted(mut self) -> Result<Self> {
        // The unstable sort works in place; the stable one would allocate a buffer.
        self.0.sort_unstable_by_key(|(id, _)| *id);
        if self.0.is_sorted_by(|(a, _), (b, _)| a < b) {
            Ok(self)
        } else {
            Err(KeystoreError::AlreadyExists)
        }
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn iter(&self) -> impl Iterator<Item = (&RecordId, &SealedKey)> {
        self.0.iter().map(|(id, sealed)| (id, sealed))
    }

    pub fn ids(&self) -> impl Iterator<Item = &RecordId> {
        self.0.iter().map(|(id, _)| id)
    }

    pub fn get(&self, id: &RecordId) -> Option<&SealedKey> {
        let at = self.0.binary_search_by(|(i, _)| i.cmp(id)).ok()?;
        self.0.get(at).map(|(_, sealed)| sealed)
    }
}

/// Plaintext of the index record. It lists case ids, so it is wiped after use.
pub(crate) fn encode_index(
    generation: u64,
    k11_version: u32,
    prefix: &[u8],
    records: &Records,
) -> Result<Zeroizing<Vec<u8>>> {
    let cap = records
        .len()
        .checked_mul(INDEX_ENTRY)
        .and_then(|n| n.checked_add(INDEX_FIXED))
        .ok_or(KeystoreError::TooLarge)?;
    let mut out = Zeroizing::new(Vec::with_capacity(cap));
    out.push(INDEX_VERSION);
    out.extend_from_slice(&generation.to_be_bytes());
    out.extend_from_slice(&k11_version.to_be_bytes());
    out.extend_from_slice(&sha256(&[prefix]));
    out.extend_from_slice(&u32_len(records.len())?);
    for (id, rec) in records.iter() {
        id.write(&mut out);
        out.extend_from_slice(&sha256(&[rec]));
    }
    Ok(out)
}

/// Check an authenticated index against the container it came from and return the generation
/// and the records by id.
pub(crate) fn verify_index(index: &[u8], c: &Container) -> Result<(u64, Records)> {
    let mut r = Reader(index);
    if r.u8()? != INDEX_VERSION {
        return Err(KeystoreError::Malformed("index version"));
    }
    let generation = u64::from_be_bytes(r.array()?);
    let prefix = encode_prefix(c.k11_version, &c.slots, c.entries.len())?;
    if r.u32()? != c.k11_version
        || r.array::<32>()? != sha256(&[&prefix])
        || r.bounded(MAX_RECORDS)? != c.entries.len()
        || !c.key_versions_match()
    {
        return Err(KeystoreError::Integrity);
    }
    let mut records = Records::with_capacity(c.entries.len());
    for rec in &c.entries {
        let id = RecordId::read(&mut r)?;
        if records.0.last().is_some_and(|(last, _)| *last >= id) {
            return Err(KeystoreError::Malformed("index order"));
        }
        if r.array::<32>()? != sha256(&[rec]) {
            return Err(KeystoreError::Integrity);
        }
        records.push(id, *rec)?;
    }
    r.end()?;
    Ok((generation, records))
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)]
mod tests {
    use super::*;
    use candor_core::record::{RecordAad, seal_record};
    use candor_core::secret::AeadKey;

    fn rec(version: u32) -> SealedKey {
        let aad = RecordAad::DeskKeystore {
            user_id: [1; 16],
            device_id: [2; 16],
            key_id: [3; 32],
        };
        seal_record(&AeadKey::from_bytes([7; 32]), version, &aad, &[9; 32])
            .unwrap()
            .try_into()
            .unwrap()
    }

    fn container() -> (Container, Records) {
        let records = Records(vec![
            (
                RecordId::Key {
                    role: KeyRole::Identity,
                    key_id: [4; 32],
                },
                rec(1),
            ),
            (
                RecordId::CaseKey {
                    case_id: [5; 16],
                    version: 2,
                },
                rec(1),
            ),
        ]);
        let slot = |kind, credential| Slot {
            kind,
            salt: [8; 32],
            credential,
            sealed_k11: rec(1),
        };
        let c = Container {
            k11_version: 1,
            slots: vec![
                slot(AuthenticatorKind::Fido2Prf, vec![1, 2, 3]),
                slot(AuthenticatorKind::SoftwarePassphrase, vec![]),
            ],
            entries: records.iter().map(|(_, r)| *r).collect(),
            index: rec(1).to_vec(),
        };
        (c, records)
    }

    fn index(c: &Container, records: &Records) -> Zeroizing<Vec<u8>> {
        let p = encode_prefix(c.k11_version, &c.slots, c.entries.len()).unwrap();
        encode_index(6, c.k11_version, &p, records).unwrap()
    }

    #[test]
    fn container_roundtrip_truncation_and_trailing_data() {
        let (c, _) = container();
        let b = c.encode().unwrap();
        assert_eq!(Container::decode(&b).unwrap(), c);
        for n in 0..b.len() {
            assert!(Container::decode(&b[..n]).is_err(), "prefix {n}");
        }
        let mut long = b;
        long.push(0);
        assert_eq!(
            Container::decode(&long),
            Err(KeystoreError::Malformed("trailing data"))
        );
        assert_eq!(
            Container::decode(&vec![0; MAX_KEYSTORE_LEN + 1]),
            Err(KeystoreError::TooLarge)
        );
    }

    #[test]
    fn hostile_header_fields_are_refused() {
        let b = container().0.encode().unwrap();
        // (offset, value): magic, version, suite (FIPS, unknown), slot counts, slot kind.
        for (at, v) in [(0, b'X'), (4, 2), (6, 2), (6, 9), (11, 0), (11, 9), (12, 4)] {
            let mut m = b.clone();
            m[at] = v;
            assert!(Container::decode(&m).is_err(), "offset {at}");
        }
        // Credential length: too long, and zero for a hardware slot.
        for len in [0xFFFFu16, 0] {
            let mut m = b.clone();
            m[45..47].copy_from_slice(&len.to_be_bytes());
            assert_eq!(
                Container::decode(&m),
                Err(KeystoreError::Malformed("credential length"))
            );
        }
        // Entry count: beyond the cap, and within it but not backed by bytes.
        let at = encode_prefix(1, &container().0.slots, 2).unwrap().len() - 4;
        for (n, e) in [
            (u32::MAX, KeystoreError::TooLarge),
            (8192, KeystoreError::Malformed("truncated")),
        ] {
            let mut m = b.clone();
            m[at..at + 4].copy_from_slice(&n.to_be_bytes());
            assert_eq!(Container::decode(&m), Err(e));
        }
    }

    #[test]
    fn index_roundtrip_and_every_byte_is_checked() {
        let (c, records) = container();
        let i = index(&c, &records);
        assert_eq!(verify_index(&i, &c).unwrap(), (6, records.clone()));
        for n in 0..i.len() {
            assert!(verify_index(&i[..n], &c).is_err(), "prefix {n}");
        }
        let mut long = i.to_vec();
        long.push(0);
        assert!(verify_index(&long, &c).is_err());
        // Nonzero padding, unknown type, wrong counts and hashes.
        let key_pad = INDEX_FIXED + 1 + 32;
        let case_pad = INDEX_FIXED + INDEX_ENTRY + 1 + 20;
        for at in [0, 9, 13, INDEX_FIXED - 1, key_pad, case_pad, i.len() - 1] {
            let mut m = i.to_vec();
            m[at] ^= 1;
            assert!(verify_index(&m, &c).is_err(), "offset {at}");
        }
        let mut m = i.to_vec();
        m[INDEX_FIXED] = 0x7F;
        assert_eq!(
            verify_index(&m, &c),
            Err(KeystoreError::Malformed("record type"))
        );
    }

    #[test]
    fn unordered_or_repeated_ids_are_refused() {
        let (mut c, records) = container();
        c.entries = vec![rec(1), rec(1)];
        let p = encode_prefix(1, &c.slots, 2).unwrap();
        let ids: Vec<_> = records.ids().copied().collect();
        for order in [[ids[1], ids[0]], [ids[0], ids[0]]] {
            let mut i = encode_index(6, 1, &p, &Records::with_capacity(0))
                .unwrap()
                .to_vec();
            i[INDEX_FIXED - 1] = 2;
            for (id, e) in order.iter().zip(&c.entries) {
                id.write(&mut i);
                i.extend_from_slice(&sha256(&[e]));
            }
            assert_eq!(
                verify_index(&i, &c),
                Err(KeystoreError::Malformed("index order"))
            );
        }
    }

    /// The desk AAD forms do not cover the header's key version; the container check does.
    #[test]
    fn foreign_key_version_is_refused() {
        let (mut c, mut records) = container();
        c.index = rec(2).to_vec();
        assert_eq!(
            verify_index(&index(&c, &records), &c),
            Err(KeystoreError::Integrity)
        );
        c.index = rec(1).to_vec();
        c.entries[0] = rec(2);
        records.0[0].1 = c.entries[0];
        assert_eq!(
            verify_index(&index(&c, &records), &c),
            Err(KeystoreError::Integrity)
        );
    }

    #[test]
    fn records_sort_find_and_never_grow() {
        let id = |version| RecordId::CaseKey {
            case_id: [5; 16],
            version,
        };
        let mut r = Records::with_capacity(3);
        let room = r.0.capacity();
        for v in [3, 1, 2] {
            r.push(id(v), [v as u8; RECORD_LEN]).unwrap();
        }
        while r.len() < room {
            r.push(id(9), [9; RECORD_LEN]).unwrap();
        }
        assert_eq!(r.push(id(4), [4; RECORD_LEN]), Err(KeystoreError::Full));
        assert_eq!(r.0.capacity(), room);
        r.0.truncate(3);
        let mut r = r.sorted().unwrap();
        assert!(r.ids().copied().eq([1, 2, 3].map(id)));
        assert_eq!(r.get(&id(2)), Some(&[2; RECORD_LEN]));
        assert_eq!(r.get(&id(4)), None);
        r.0[2].0 = id(1);
        assert_eq!(r.sorted(), Err(KeystoreError::AlreadyExists));
        let mut wiped = id(7);
        wiped.zeroize();
        assert!(matches!(wiped, RecordId::CaseKey { case_id, version: 0 } if case_id == [0; 16]));
    }

    #[test]
    fn record_ids_do_not_print() {
        let id = RecordId::CaseKey {
            case_id: [0xAB; 16],
            version: 1,
        };
        assert_eq!(format!("{id:?}"), "RecordId(<redacted>)");
    }

    proptest::proptest! {
        #[test]
        fn arbitrary_input_never_panics(b in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..600)) {
            let _ = Container::decode(&b);
            let (c, _) = container();
            proptest::prop_assert!(verify_index(&b, &c).is_err());
        }

        /// Mutated files either fail or re-encode to exactly the same bytes (one encoding).
        #[test]
        fn accepted_input_is_canonical(at in 0usize..700, v: u8) {
            let mut b = container().0.encode().unwrap();
            let at = at % b.len();
            b[at] = v;
            if let Ok(c) = Container::decode(&b) {
                proptest::prop_assert_eq!(c.encode().unwrap(), b);
            }
        }
    }
}
