// SPDX-License-Identifier: AGPL-3.0-or-later
//! RT-0: daily structural verification with read-only access and no key (19 §7,
//! BAK-015). It reports everything it finds instead of stopping at the first problem.

use crate::anchor::AnchorFloor;
use crate::catalog::{Catalog, Coverage};
use crate::error::{Error, Refusal, Result};
use crate::ids::{ChainId, Day, ObjectName, SetId};
use crate::link::SetLink;
use crate::open::{read_header, verify_public};
use crate::padding::{Geometry, size_class};
use crate::policy::{RetentionPolicy, SetType};
use crate::store::ReadOnlyStore;
use crate::trust::{PinnedChain, TrustStore};
use std::collections::BTreeMap;

/// One problem.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Finding {
    /// The anchor sequence did not verify; nothing in the store can be trusted.
    AnchorsRefused(Refusal),
    /// The newest anchor is older than the allowed age, or there is none.
    StaleAnchor,
    /// An object under an anchor name is not signed by the anchor key.
    ForgedAnchor,
    /// The oldest anchor is not number 0 although the one before it must still be
    /// retained: anchors were removed, and with them the knowledge of the sets they list.
    /// Assumes daily anchors: if anchors paused, it can also show for as many days as the
    /// pause lasted, seven years later.
    MissingAnchors {
        /// Number of the oldest anchor in the store.
        oldest: u64,
    },
    /// An anchored set that should still be retained is not in the store.
    MissingSet {
        /// Chain.
        chain: ChainId,
        /// Position.
        seq: u64,
    },
    /// No new set of a daily type was anchored recently.
    NoRecentSet(SetType),
    /// A set failed verification.
    BadSet(SetId, Error),
    /// Objects without a commit record: an interrupted or a planted set.
    UncommittedSet(SetId),
    /// The sets after the newest anchor do not form one chain.
    BrokenTail(SetType, Refusal),
    /// The name is not part of the format.
    UnexpectedObject(String),
    /// An object of a known set that its header does not list.
    ExtraObject(ObjectName),
    /// Somebody wrote a second version over an object.
    Overwritten(ObjectName),
    /// No lock, a lock that is not in compliance mode, or one that ends too early.
    RetentionTooShort(ObjectName),
    /// The lock lasts longer than policy allows.
    RetentionTooLong(ObjectName),
    /// The object is still there after its retention ended.
    Overdue(ObjectName),
    /// A BS-SECRETS set is in an online store (BAK-004).
    SecretsOnline(SetId),
    /// The size class changed by two or more between neighbouring sets (BAK-025).
    SizeJump(SetId),
}

/// Result of RT-0.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StructuralReport {
    /// Problems found; empty means the store is intact.
    pub findings: Vec<Finding>,
    /// Sets that verified completely.
    pub sets_ok: u64,
    /// Number and day of the newest verified anchor.
    pub newest_anchor: Option<(u64, Day)>,
}

/// RT-0 parameters.
#[derive(Debug, Clone, Copy)]
pub struct StructuralCheck<'a> {
    /// Pinned keys.
    pub trust: &'a TrustStore,
    /// Witnessed anchor head.
    pub floor: AnchorFloor,
    /// Retention in force.
    pub retention: RetentionPolicy,
    /// Today.
    pub today: Day,
}

/// Days without a new anchor or a new daily set before RT-0 reports it.
const MAX_AGE_DAYS: u32 = 1;
/// Days the store's lifecycle rule may take to delete an expired object.
const LIFECYCLE_SLACK_DAYS: u32 = 1;

const fn is_daily(t: SetType) -> bool {
    !matches!(t, SetType::Secrets | SetType::Config)
}

impl StructuralCheck<'_> {
    /// Run the check on an online store.
    pub fn run(&self, store: &dyn ReadOnlyStore) -> Result<StructuralReport> {
        self.run_with(store, Geometry::V1)
    }

    pub(crate) fn run_with(
        &self,
        store: &dyn ReadOnlyStore,
        geometry: Geometry,
    ) -> Result<StructuralReport> {
        let mut report = StructuralReport::default();
        let catalog = match Catalog::load(store, self.trust, self.floor) {
            Ok(c) => c,
            Err(Error::Refused(r)) => {
                report.findings.push(Finding::AnchorsRefused(r));
                return Ok(report);
            }
            Err(e) => return Err(e),
        };
        report.newest_anchor = catalog.anchors.newest;
        let out = &mut report.findings;
        if catalog
            .anchors
            .newest
            .is_none_or(|(_, d)| self.is_older(d, MAX_AGE_DAYS))
        {
            out.push(Finding::StaleAnchor);
        }
        // The predecessor of the oldest anchor is at least a day older than it, see
        // `AnchorLog::load`.
        if let Some((oldest, day)) = catalog.anchors.oldest
            && oldest > 0
            && self.today.0 < day.0.saturating_add(self.retention.anchor_days())
        {
            out.push(Finding::MissingAnchors { oldest });
        }
        out.extend(catalog.anchors.forged.iter().map(|_| Finding::ForgedAnchor));
        out.extend(
            catalog
                .foreign
                .iter()
                .cloned()
                .map(Finding::UnexpectedObject),
        );
        out.extend(
            catalog
                .bad_records
                .iter()
                .map(|(s, e)| Finding::BadSet(*s, *e)),
        );
        for id in catalog.set_ids() {
            if !catalog.objects.contains_key(&ObjectName::Signature(id)) {
                out.push(Finding::UncommittedSet(id));
            }
        }
        for (name, o) in &catalog.objects {
            if o.versions > 1 {
                out.push(Finding::Overwritten(*name));
            }
        }
        for chain in self.trust.chains() {
            self.chain(store, geometry, &catalog, chain, &mut report)?;
        }
        self.anchor_locks(&catalog, &mut report.findings);
        Ok(report)
    }

    fn is_older(&self, day: Day, days: u32) -> bool {
        day.0.saturating_add(days) < self.today.0
    }

    fn chain(
        &self,
        store: &dyn ReadOnlyStore,
        geometry: Geometry,
        catalog: &Catalog,
        pinned: &PinnedChain,
        report: &mut StructuralReport,
    ) -> Result<()> {
        let days = self.retention.days(pinned.set_type);
        let anchored = catalog.anchors.chains.get(&pinned.chain);
        let mut sets: BTreeMap<u64, (SetLink, Day, Day)> = BTreeMap::new();
        for (seq, a) in anchored.into_iter().flatten() {
            match catalog.anchored(pinned.chain, *seq, &a.hash) {
                Ok(l) => {
                    sets.insert(*seq, (l, a.not_before, a.not_after));
                }
                // The set may have been created on `not_before`, so it counts as missing
                // only while even such a set must still be retained.
                Err(Error::Refused(Refusal::MissingSet)) => {
                    if self.today.0 <= a.not_before.0.saturating_add(days) {
                        report.findings.push(Finding::MissingSet {
                            chain: pinned.chain,
                            seq: *seq,
                        });
                    }
                }
                Err(e) => {
                    for l in catalog
                        .links()
                        .filter(|l| l.chain == pinned.chain && l.seq == *seq)
                    {
                        report.findings.push(Finding::BadSet(l.set_id, e));
                    }
                }
            }
        }
        let newest_day = catalog.anchors.newest.map_or(Day(0), |(_, d)| d);
        let last_anchored = anchored.and_then(BTreeMap::last_key_value);
        let mut fresh =
            last_anchored.is_some_and(|(_, a)| !self.is_older(a.not_after, MAX_AGE_DAYS));
        match catalog.newest_first(pinned.chain) {
            Ok(newest) => {
                for (seq, r) in newest {
                    if let Ok((l, Coverage::Tail)) = r {
                        fresh = true;
                        sets.insert(seq, (l, newest_day, self.today));
                    }
                }
            }
            Err(Error::Refused(r)) => {
                report
                    .findings
                    .push(Finding::BrokenTail(pinned.set_type, r));
            }
            Err(e) => return Err(e),
        }
        if is_daily(pinned.set_type) && !fresh {
            report.findings.push(Finding::NoRecentSet(pinned.set_type));
        }

        let mut last_class: Option<u32> = None;
        for (link, not_before, not_after) in sets.values() {
            if pinned.set_type == SetType::Secrets {
                report.findings.push(Finding::SecretsOnline(link.set_id));
            }
            let earliest = Day(not_before.0.saturating_add(days));
            let latest = Day(not_after.0.saturating_add(days));
            match verify_public(store, geometry, catalog, link, pinned) {
                Ok(n) => {
                    report.sets_ok = report.sets_ok.saturating_add(1);
                    let class = size_class(n, pinned.set_type.min_segments());
                    if let (Some(a), Some(b)) = (last_class, class)
                        && a.abs_diff(b) >= 2
                    {
                        report.findings.push(Finding::SizeJump(link.set_id));
                    }
                    last_class = class;
                }
                Err(e @ Error::Store(_)) => return Err(e),
                Err(e) => report.findings.push(Finding::BadSet(link.set_id, e)),
            }
            let listed = read_header(store, link, pinned).map_or(0, |h| h.segments.len());
            for name in catalog.objects.keys() {
                if name.set_id() != Some(link.set_id) {
                    continue;
                }
                if let ObjectName::Segment(_, i) = name
                    && usize::try_from(*i).is_ok_and(|i| i >= listed)
                {
                    report.findings.push(Finding::ExtraObject(*name));
                }
                self.lock(catalog, name, earliest, latest, &mut report.findings);
            }
        }
        Ok(())
    }

    fn lock(
        &self,
        catalog: &Catalog,
        name: &ObjectName,
        earliest: Day,
        latest: Day,
        out: &mut Vec<Finding>,
    ) {
        let Some(o) = catalog.objects.get(name) else {
            return;
        };
        match o.lock {
            Some(l) if l.compliance && l.retain_until >= earliest => {
                if l.retain_until > latest {
                    out.push(Finding::RetentionTooLong(*name));
                }
                if self.is_older(l.retain_until, LIFECYCLE_SLACK_DAYS) {
                    out.push(Finding::Overdue(*name));
                }
            }
            _ => out.push(Finding::RetentionTooShort(*name)),
        }
    }

    fn anchor_locks(&self, catalog: &Catalog, out: &mut Vec<Finding>) {
        for (id, day) in &catalog.anchors.days {
            let until = Day(day.0.saturating_add(self.retention.anchor_days()));
            self.lock(catalog, &ObjectName::Anchor(*id), until, until, out);
        }
    }
}
