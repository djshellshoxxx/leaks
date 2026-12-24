// SPDX-License-Identifier: AGPL-3.0-or-later
//! Test laboratory: store, keys, producers, signed lists and restore targets.

use crate::anchor::*;
use crate::error::*;
use crate::frame::tests::meta;
use crate::frame::{ItemMeta, ItemSink};
use crate::ids::*;
use crate::link::DatedLink;
use crate::logs::*;
use crate::padding::Geometry;
use crate::policy::*;
use crate::producer::*;
use crate::recipient::*;
use crate::restore::*;
use crate::store::*;
use crate::structural::*;
use crate::trust::*;
use candor_core::Suite;
use candor_core::hash::sha256;
use candor_core::kem::{KemKeyPair, KemPrivateKey};
use candor_core::sig::{SigningKey, verify_strict};
use std::collections::{BTreeMap, BTreeSet};

pub const GEO: Geometry = Geometry::test(4096);
pub const DAY: Day = Day(20_000);
type R<T> = core::result::Result<T, SourceError>;

#[derive(Debug, Clone)]
pub struct Version {
    pub body: Vec<u8>,
    pub lock: Option<ObjectLock>,
}

/// In-memory store. The trait methods behave like a compliance-mode store; the fields
/// are open so that tests can play an attacker with physical access.
#[derive(Debug, Clone)]
pub struct MemStore {
    pub tier: StoreTier,
    pub objects: BTreeMap<String, Vec<Version>>,
    pub puts: usize,
    /// Fail the n-th put (from 0) and every later one, like a crash.
    pub fail_from: Option<usize>,
}

impl MemStore {
    pub fn new(tier: StoreTier) -> Self {
        Self {
            tier,
            objects: BTreeMap::new(),
            puts: 0,
            fail_from: None,
        }
    }
    pub fn body(&mut self, n: ObjectName) -> &mut Vec<u8> {
        &mut self.objects.get_mut(&n.to_string()).unwrap()[0].body
    }
    pub fn remove(&mut self, n: ObjectName) {
        self.objects.remove(&n.to_string()).unwrap();
    }
    pub fn remove_set(&mut self, id: SetId) {
        self.objects
            .retain(|k, _| ObjectName::parse(k).unwrap().set_id() != Some(id));
    }
    pub fn plant(&mut self, name: &str, body: Vec<u8>) {
        let lock = Some(ObjectLock {
            retain_until: Day(DAY.0 + 3000),
            compliance: true,
        });
        self.objects
            .entry(name.into())
            .or_default()
            .push(Version { body, lock });
    }
}

impl PutOnlyStore for MemStore {
    fn tier(&self) -> StoreTier {
        self.tier
    }
    fn put_new(
        &mut self,
        n: &ObjectName,
        b: &[u8],
        until: Day,
    ) -> core::result::Result<(), StoreError> {
        let k = self.puts;
        self.puts += 1;
        if self.fail_from.is_some_and(|f| k >= f) {
            return Err(StoreError::Unavailable);
        }
        if self.objects.contains_key(&n.to_string()) {
            return Err(StoreError::AlreadyExists);
        }
        let lock = Some(ObjectLock {
            retain_until: until,
            compliance: true,
        });
        self.objects.insert(
            n.to_string(),
            vec![Version {
                body: b.to_vec(),
                lock,
            }],
        );
        Ok(())
    }
}

impl ReadOnlyStore for MemStore {
    fn list(&self) -> core::result::Result<Vec<ObjectInfo>, StoreError> {
        let info = |(k, v): (&String, &Vec<Version>)| ObjectInfo {
            name: k.clone(),
            len: v[0].body.len() as u64,
            versions: v.len() as u32,
            lock: v[0].lock,
        };
        Ok(self.objects.iter().map(info).collect())
    }
    fn get(&self, n: &ObjectName, max: u64) -> core::result::Result<Vec<u8>, StoreError> {
        let v = self
            .objects
            .get(&n.to_string())
            .ok_or(StoreError::NotFound)?;
        if v[0].body.len() as u64 > max {
            return Err(StoreError::TooLarge);
        }
        Ok(v[0].body.clone())
    }
}

#[derive(Debug, Clone)]
pub struct MemChainState(pub ChainState, pub bool);
impl ChainStateStore for MemChainState {
    fn load(&self) -> R<ChainState> {
        Ok(self.0.clone())
    }
    fn save(&mut self, s: &ChainState) -> R<()> {
        if self.1 {
            return Err(SourceError::Failed);
        }
        self.0 = s.clone();
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct MemAnchorState(pub AnchorState);
impl AnchorStateStore for MemAnchorState {
    fn load(&self) -> R<AnchorState> {
        Ok(self.0.clone())
    }
    fn save(&mut self, s: &AnchorState) -> R<()> {
        self.0 = s.clone();
        Ok(())
    }
}

pub fn chain_id(t: SetType) -> ChainId {
    ChainId::from_bytes([SetType::ALL.iter().position(|x| *x == t).unwrap() as u8 + 1; 16])
}
fn role(t: SetType) -> ProducerRole {
    match t {
        SetType::Intake => ProducerRole::Intake,
        SetType::Config => ProducerRole::Admin,
        _ => ProducerRole::Core,
    }
}
pub fn signing_key(r: ProducerRole) -> SigningKey {
    SigningKey::from_seed(&[r as u8 + 1; 32])
}
pub fn anchor_key() -> SigningKey {
    SigningKey::from_seed(&[99; 32])
}
pub fn backup_key(c: KeyClass) -> (BackupRecipient, OfflineBackupKey) {
    let kp = KemKeyPair::derive(Suite::CandorStd1, &[c as u8 + 40; 32]).unwrap();
    let r = BackupRecipient::from_bytes(c, &kp.public.to_bytes()).unwrap();
    let sk = KemPrivateKey::from_bytes(Suite::CandorStd1, &kp.private.to_bytes()).unwrap();
    (r, OfflineBackupKey::new(c, sk))
}
pub fn producer(t: SetType, key: SigningKey) -> Producer {
    let mut p = Producer::new(
        chain_id(t),
        t,
        role(t),
        key,
        vec![backup_key(t.key_class()).0],
        RetentionPolicy::default(),
    )
    .unwrap();
    p.geometry = GEO;
    p
}
pub fn trust() -> TrustStore {
    let chains = SetType::ALL.map(|t| PinnedChain {
        chain: chain_id(t),
        set_type: t,
        role: role(t),
        keys: vec![(0, signing_key(role(t)).verifying_key_bytes())],
    });
    TrustStore::new(chains.to_vec(), anchor_key().verifying_key_bytes()).unwrap()
}
pub fn facts(day: Day, run: u8) -> SetFacts {
    SetFacts {
        day,
        run: RunId::from_bytes([run; 16]),
        schema_version: 1,
        pg_version: "17.2".into(),
        candor_version: "0.1.0".into(),
    }
}

pub type Items = Vec<(ItemMeta, Vec<u8>)>;

/// A whole site: one store, all producers, the anchoring job.
#[derive(Debug, Clone)]
pub struct Lab {
    pub store: MemStore,
    pub states: BTreeMap<SetType, MemChainState>,
    pub anchors: MemAnchorState,
}

impl Lab {
    pub fn new() -> Self {
        Self::on(StoreTier::OnlineWorm)
    }
    pub fn on(tier: StoreTier) -> Self {
        let state = |t| (t, MemChainState(ChainState::genesis(chain_id(t)), false));
        Self {
            store: MemStore::new(tier),
            states: SetType::ALL.into_iter().map(state).collect(),
            anchors: MemAnchorState(AnchorState::genesis()),
        }
    }
    pub fn try_backup(
        &mut self,
        t: SetType,
        day: Day,
        run: u8,
        items: &Items,
    ) -> Result<CommittedSet> {
        let p = producer(t, signing_key(role(t)));
        let states = self.states.get_mut(&t).unwrap();
        let mut w = p.begin(facts(day, run), &mut self.store, states)?;
        for (m, body) in items {
            w.begin_item(m)?;
            w.write(body)?;
            w.end_item()?;
        }
        w.finish()
    }
    pub fn backup(&mut self, t: SetType, day: Day, run: u8, items: &Items) -> SetId {
        self.try_backup(t, day, run, items).unwrap().link.set_id
    }
    pub fn anchor(&mut self, day: Day) -> AnchorWitness {
        let links: Vec<DatedLink> = self
            .states
            .values()
            .flat_map(|s| s.0.unanchored.clone())
            .collect();
        let s = publish_anchor(
            &anchor_key(),
            day,
            [7; 32],
            &links,
            &mut self.store,
            &mut self.anchors,
        )
        .unwrap();
        for (t, st) in &mut self.states {
            let next = s.next_link.get(&chain_id(*t)).copied().unwrap_or(0);
            forget_anchored(st, next).unwrap();
        }
        AnchorWitness {
            seq: s.next_seq - 1,
            hash: s.head,
        }
    }
    pub fn floor(&self) -> AnchorFloor {
        AnchorFloor::Witnessed(AnchorWitness {
            seq: self.anchors.0.next_seq - 1,
            hash: self.anchors.0.head,
        })
    }
    pub fn rt0(&self, today: Day) -> StructuralReport {
        StructuralCheck {
            trust: &trust(),
            floor: self.floor(),
            retention: RetentionPolicy::default(),
            today,
        }
        .run_with(&self.store, GEO)
        .unwrap()
    }

    /// One nightly run: core, vault, erasure log and intake, then the anchor.
    pub fn night(&mut self, day: Day, run: u8, site: &Site) -> Night {
        let n = self.unanchored_night(day, run, site);
        self.anchor(day);
        n
    }
    pub fn unanchored_night(&mut self, day: Day, run: u8, site: &Site) -> Night {
        Night {
            core: self.backup(SetType::Core, day, run, &site.core_items()),
            vault: self.backup(SetType::Erasure, day, run, &site.vault_items()),
            log: self.backup(
                SetType::EraseLog,
                day,
                run,
                &vec![(
                    meta(
                        ItemKind::ErasureLog,
                        "erasure_log",
                        site.erased.len() as u64,
                    ),
                    sign_list(&site.erased),
                )],
            ),
            intake: self.backup(SetType::Intake, day, run, &site.intake_items()),
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Night {
    pub core: SetId,
    pub vault: SetId,
    pub log: SetId,
    pub intake: SetId,
}

/// Production state that gets backed up.
#[derive(Debug, Clone, Default)]
pub struct Site {
    pub cases: Vec<u8>,
    pub erased: Vec<[u8; 32]>,
    pub accounts: Vec<u8>,
    pub deleted: Vec<[u8; 32]>,
}

pub fn case(n: u8) -> CaseRef {
    CaseRef([n; 32])
}
fn refs(v: &[u8]) -> Vec<u8> {
    v.iter().flat_map(|n| [*n; 32]).collect()
}

impl Site {
    pub fn erase(&mut self, n: u8) {
        self.cases.retain(|c| *c != n);
        self.erased.push([n; 32]);
    }
    pub fn delete_account(&mut self, n: u8) {
        self.accounts.retain(|c| *c != n);
        self.deleted.push([n; 32]);
    }
    pub fn witness(&self) -> LogWitness {
        witness(&self.erased)
    }
    fn core_items(&self) -> Items {
        // Declared rows are covered by a test of their own.
        vec![
            (
                meta(ItemKind::DatabaseDump, "case_db", 1),
                refs(&self.cases),
            ),
            (meta(ItemKind::Blob, "blob1", 1), vec![0xb1; 9000]),
        ]
    }
    fn vault_items(&self) -> Items {
        let n = self.cases.len() as u64;
        vec![(meta(ItemKind::VaultExport, "keys", n), refs(&self.cases))]
    }
    pub fn intake_items(&self) -> Items {
        let (a, d) = (self.accounts.len() as u64, self.deleted.len() as u64);
        vec![
            (
                meta(ItemKind::Table, "source_account", a),
                refs(&self.accounts),
            ),
            (
                meta(ItemKind::Table, "deletion_list", d),
                sign_list(&self.deleted),
            ),
            (meta(ItemKind::Table, "intake_meta", 1), vec![1]),
        ]
    }
}

// ---- signed, hash-chained test list (stands in for the EKV and intake formats) ----

fn list_key() -> SigningKey {
    SigningKey::from_seed(&[77; 32])
}
fn chain_hashes(mut prev: [u8; 32], items: &[[u8; 32]]) -> Vec<[u8; 32]> {
    let next = |i: &[u8; 32]| {
        prev = sha256(&[&prev, i]);
        prev
    };
    items.iter().map(next).collect()
}
/// Bytes before the first 96-byte record.
pub const LIST_HEAD: usize = 4 + 8 + 4 + 32;
pub fn sign_list(items: &[[u8; 32]]) -> Vec<u8> {
    sign_pruned(items, 0, Day(0))
}
/// The list without its first `first` entries, pruned up to `through`.
pub fn sign_pruned(items: &[[u8; 32]], first: usize, through: Day) -> Vec<u8> {
    let hashes = chain_hashes([0; 32], items);
    let mut v = b"LIST".to_vec();
    v.extend((first as u64).to_be_bytes());
    v.extend(through.0.to_be_bytes());
    v.extend(first.checked_sub(1).map_or([0; 32], |i| hashes[i]));
    for (i, h) in items.iter().zip(hashes).skip(first) {
        v.extend(i);
        v.extend(list_key().sign(&h));
    }
    v
}
pub fn witness(items: &[[u8; 32]]) -> LogWitness {
    LogWitness {
        entries: items.len() as u64,
        head: chain_hashes([0; 32], items)
            .last()
            .copied()
            .unwrap_or([0; 32]),
    }
}

#[derive(Debug)]
pub struct ListVerifier;
impl ListVerifier {
    fn log<T>(bytes: &[u8], f: fn([u8; 32]) -> T) -> R<VerifiedLog<T>> {
        let bad = SourceError::Unverifiable;
        let (head, body) = bytes.split_first_chunk::<LIST_HEAD>().ok_or(bad)?;
        let (recs, rest) = body.as_chunks::<96>();
        if !head.starts_with(b"LIST") || !rest.is_empty() {
            return Err(bad);
        }
        let first = u64::from_be_bytes(head[4..12].try_into().unwrap());
        let through = Day(u32::from_be_bytes(head[12..16].try_into().unwrap()));
        let items: Vec<[u8; 32]> = recs.iter().map(|r| r[..32].try_into().unwrap()).collect();
        let hashes = chain_hashes(head[16..].try_into().unwrap(), &items);
        for (r, h) in recs.iter().zip(&hashes) {
            let sig = r[32..].try_into().unwrap();
            verify_strict(&list_key().verifying_key_bytes(), h, &sig).map_err(|_| bad)?;
        }
        let entry = |(i, hash)| LogEntry {
            hash,
            day: DAY,
            item: f(i),
        };
        Ok(VerifiedLog {
            first,
            pruned_through: (first > 0).then_some(through),
            entries: items.into_iter().zip(hashes).map(entry).collect(),
        })
    }
}
impl LogVerifier<CaseRef> for ListVerifier {
    fn verify(&self, b: &[u8]) -> R<VerifiedLog<CaseRef>> {
        Self::log(b, CaseRef)
    }
}
impl LogVerifier<DeletionRef> for ListVerifier {
    fn verify(&self, b: &[u8]) -> R<VerifiedLog<DeletionRef>> {
        Self::log(b, |hash| DeletionRef {
            kind: DeletionKind::Account,
            hash,
        })
    }
}

// ---- restore target ----

/// Core or intake store. `fail_at` stops it at the n-th mutating call, like a crash.
#[derive(Debug, Clone)]
pub struct Target {
    pub marker: Marker,
    pub staged: Vec<(ItemMeta, Vec<u8>)>,
    pub rows: BTreeSet<CaseRef>,
    pub keys: BTreeSet<CaseRef>,
    pub holds: BTreeSet<CaseRef>,
    pub frozen: bool,
    pub imported: bool,
    pub ops: usize,
    pub fail_at: Option<usize>,
    pub log: Vec<&'static str>,
    pub ignore_erasure: bool,
    pub ignore_holds: bool,
    pub counts_ok: bool,
    /// Reported as missing in addition to the real ones.
    pub also_missing: Vec<CaseRef>,
    /// Running erasure log or deletion list.
    pub running: Option<LogWitness>,
    pub ignore_log: bool,
}

impl Target {
    pub fn new() -> Self {
        Self {
            marker: Marker::NeverRestored,
            staged: Vec::new(),
            rows: BTreeSet::new(),
            keys: BTreeSet::new(),
            holds: BTreeSet::new(),
            frozen: false,
            imported: false,
            ops: 0,
            fail_at: None,
            log: Vec::new(),
            ignore_erasure: false,
            ignore_holds: false,
            counts_ok: true,
            also_missing: Vec::new(),
            running: None,
            ignore_log: false,
        }
    }
    fn op(&mut self, name: &'static str) -> R<()> {
        let k = self.ops;
        self.ops += 1;
        if self.fail_at.is_some_and(|f| k >= f) {
            return Err(SourceError::Failed);
        }
        self.log.push(name);
        Ok(())
    }
    fn keep(&mut self, copies: &[&[u8]]) -> R<()> {
        self.op("log")?;
        let mut ends = Vec::new();
        for c in copies {
            let l: VerifiedLog<CaseRef> = ListVerifier.verify(c)?;
            ends.push(LogWitness {
                entries: l.first + l.entries.len() as u64,
                head: l.entries.last().map_or([0; 32], |e| e.hash),
            });
        }
        if !self.ignore_log {
            self.running = ends.into_iter().max_by_key(|w| w.entries);
        }
        Ok(())
    }
    /// A member could open the case: its row and its Erasure Key exist.
    pub fn readable(&self, n: u8) -> bool {
        self.rows.contains(&case(n)) && self.keys.contains(&case(n))
    }
}

impl ItemSink for Target {
    fn begin_item(&mut self, m: &ItemMeta) -> R<()> {
        self.op("item")?;
        self.staged.push((m.clone(), Vec::new()));
        Ok(())
    }
    fn write(&mut self, b: &[u8]) -> R<()> {
        self.op("write")?;
        self.staged.last_mut().unwrap().1.extend_from_slice(b);
        Ok(())
    }
    fn end_item(&mut self) -> R<()> {
        self.op("end")
    }
}
impl RestoreTarget for Target {
    fn marker(&self) -> R<Marker> {
        Ok(self.marker)
    }
    fn set_marker(&mut self, m: Marker) -> R<()> {
        self.op(if m == Marker::Released {
            "released"
        } else {
            "quarantined"
        })?;
        self.marker = m;
        Ok(())
    }
    fn is_empty(&self) -> R<bool> {
        Ok(self.staged.is_empty() && self.rows.is_empty())
    }
    fn discard_staged(&mut self) -> R<()> {
        self.op("discard")?;
        self.staged.clear();
        self.rows.clear();
        self.keys.clear();
        self.imported = false;
        Ok(())
    }
    fn finish_import(&mut self) -> R<()> {
        self.op("import")?;
        for (m, b) in &self.staged {
            let set = b.as_chunks::<32>().0.iter().map(|c| CaseRef(*c));
            match (m.kind, m.name.as_str()) {
                (ItemKind::DatabaseDump | ItemKind::WalSegment, _)
                | (ItemKind::Table, "source_account") => self.rows.extend(set),
                (ItemKind::VaultExport, _) => self.keys.extend(set),
                _ => {}
            }
        }
        self.imported = true;
        Ok(())
    }
}
impl CoreTarget for Target {
    fn row_counts_match(&self, _: &BTreeMap<String, u64>) -> R<bool> {
        Ok(self.counts_ok)
    }
    fn erase_cases(&mut self, c: &[CaseRef]) -> R<()> {
        self.op("erase")?;
        if !self.ignore_erasure {
            for c in c {
                self.rows.remove(c);
                self.keys.remove(c);
            }
        }
        Ok(())
    }
    fn is_erased(&self, c: &CaseRef) -> R<bool> {
        Ok(!self.rows.contains(c) && !self.keys.contains(c))
    }
    fn keep_erasure_log(&mut self, copies: &[&[u8]]) -> R<()> {
        self.keep(copies)
    }
    fn erasure_log_ends_at(&self, head: &LogWitness) -> R<bool> {
        Ok(self.running == Some(*head))
    }
    fn apply_holds(&mut self, c: &[CaseRef]) -> R<()> {
        self.op("holds")?;
        if !self.ignore_holds {
            self.holds.extend(c);
        }
        Ok(())
    }
    fn is_held(&self, c: &CaseRef) -> R<bool> {
        Ok(self.holds.contains(c))
    }
    fn freeze_disposition(&mut self) -> R<()> {
        self.op("freeze")?;
        self.frozen = true;
        Ok(())
    }
    fn cases_without_key(&self) -> R<Vec<CaseRef>> {
        let missing = self.rows.difference(&self.keys);
        Ok(missing.chain(&self.also_missing).copied().collect())
    }
}
impl IntakeTarget for Target {
    fn apply_deletions(&mut self, e: &[DeletionRef]) -> R<()> {
        self.op("delete")?;
        if !self.ignore_erasure {
            for d in e {
                self.rows.remove(&CaseRef(d.hash));
            }
        }
        Ok(())
    }
    fn is_deleted(&self, d: &DeletionRef) -> R<bool> {
        Ok(!self.rows.contains(&CaseRef(d.hash)))
    }
    fn keep_deletion_list(&mut self, copies: &[&[u8]]) -> R<()> {
        self.keep(copies)
    }
    fn deletion_list_ends_at(&self, head: &LogWitness) -> R<bool> {
        Ok(self.running == Some(*head))
    }
}

#[derive(Debug, Default)]
pub struct Audit {
    pub events: Vec<RestoreEvent>,
    pub broken: bool,
}
impl RestoreAudit for Audit {
    fn restore_performed(&mut self, e: &RestoreEvent) -> R<()> {
        if self.broken {
            return Err(SourceError::Unavailable);
        }
        self.events.push(e.clone());
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct Holds(pub Option<HoldSnapshot>);
impl HoldSource for Holds {
    fn current(&self) -> R<HoldSnapshot> {
        self.0.clone().ok_or(SourceError::Unavailable)
    }
}
pub fn holds(day: Day, cases: &[u8]) -> Holds {
    Holds(Some(HoldSnapshot {
        as_of: day,
        held: cases.iter().map(|c| case(*c)).collect(),
    }))
}

pub fn approve(what: Override) -> DualApproval {
    DualApproval::new(what, ApproverId([1; 16]), ApproverId([2; 16])).unwrap()
}

/// Parameters of one restore attempt with working defaults.
#[derive(Debug, Clone)]
pub struct Attempt {
    pub trust: TrustStore,
    pub floor: AnchorFloor,
    pub today: Day,
    pub t0: Option<Day>,
    pub approvals: Vec<Override>,
    pub witness: Option<LogWitness>,
    pub witness_after: Option<u64>,
    pub other_logs: Vec<Vec<u8>>,
    pub holds: Holds,
    pub plan: CorePlan,
    pub replica: Option<Vec<u8>>,
    pub deletion_witness: Option<LogWitness>,
}

impl Attempt {
    pub fn new(lab: &Lab, site: &Site, today: Day) -> Self {
        Self {
            trust: trust(),
            floor: lab.floor(),
            today,
            t0: None,
            approvals: Vec::new(),
            witness: Some(site.witness()),
            witness_after: lab.anchors.0.next_seq.checked_sub(1),
            other_logs: Vec::new(),
            holds: holds(today, &[]),
            plan: CorePlan {
                core: Select::Latest,
                vault: VaultPlan::Paired,
                wal: WalPlan::None,
            },
            replica: Some(sign_list(&site.deleted)),
            deletion_witness: Some(witness(&site.deleted)),
        }
    }
    pub fn engine<'a>(&'a self, store: &'a MemStore) -> Result<RestoreEngine<'a>> {
        let env = RestoreEnv {
            trust: &self.trust,
            floor: self.floor,
            today: self.today,
            compromised_since: self.t0,
            approvals: self.approvals.iter().map(|o| approve(*o)).collect(),
        };
        RestoreEngine::open_with(store, env, GEO)
    }
    pub fn core(&self, store: &MemStore, t: &mut Target) -> Result<CoreReport> {
        self.core_audited(store, t, &mut Audit::default())
    }
    pub fn core_audited(
        &self,
        store: &MemStore,
        t: &mut Target,
        audit: &mut Audit,
    ) -> Result<CoreReport> {
        let keys = backup_key(KeyClass::Data).1;
        let inputs = CoreInputs {
            keys: &keys,
            erasure_log: &ListVerifier,
            other_erasure_logs: &self.other_logs,
            erasure_witness: self.witness,
            erasure_witness_after_anchor: self.witness_after,
            holds: &self.holds,
        };
        let e = self.engine(store)?;
        e.restore_core(self.plan, &inputs, t, audit).map(|(_, r)| r)
    }
    pub fn intake(&self, store: &MemStore, t: &mut Target) -> Result<IntakeReport> {
        self.intake_set(store, t, Select::Latest)
    }
    pub fn intake_set(&self, store: &MemStore, t: &mut Target, s: Select) -> Result<IntakeReport> {
        let keys = backup_key(KeyClass::Data).1;
        let inputs = IntakeInputs {
            keys: &keys,
            deletion_list: &ListVerifier,
            core_replica: self.replica.as_deref(),
            deletion_witness: self.deletion_witness,
        };
        let e = self.engine(store)?;
        e.restore_intake(s, &inputs, t, &mut Audit::default())
            .map(|(_, r)| r)
    }
}

pub fn site() -> Site {
    Site {
        cases: vec![1, 2, 3],
        accounts: vec![11, 12],
        ..Site::default()
    }
}
