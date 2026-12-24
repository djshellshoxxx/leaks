// SPDX-License-Identifier: AGPL-3.0-or-later
//! The gate in front of a restorable store.

use super::{
    DualApproval, Marker, Override, RestoreAudit, RestoreEvent, RestoreScope, RestoreTarget,
};
use crate::error::{Refusal, Result};

/// Permission to serve requests from a store. Only this module creates one.
#[derive(Debug)]
pub struct ServingPermit(());

/// Start-up gate: every service that serves from a restorable store calls this first.
///
/// A store that was never opened is refused, because it may be the rebuilt host of a site
/// whose erasures and deletions were not applied yet (BAK-033, BAK-036).
pub fn serving_permit(target: &dyn RestoreTarget) -> Result<ServingPermit> {
    match target.marker()? {
        Marker::Released => Ok(ServingPermit(())),
        Marker::InProgress => Err(Refusal::RestoreIncomplete.into()),
        Marker::NeverRestored => Err(Refusal::NeverOpened.into()),
    }
}

/// Open the empty store of a new site without a restore. Needs the dual approval of
/// [`Override::FirstInstall`] and an audit event, once.
pub fn first_install(
    scope: RestoreScope,
    target: &mut dyn RestoreTarget,
    approval: &DualApproval,
    audit: &mut dyn RestoreAudit,
) -> Result<ServingPermit> {
    let what = Override::FirstInstall(scope);
    if approval.what != what {
        return Err(Refusal::NeverOpened.into());
    }
    if target.marker()? != Marker::NeverRestored || !target.is_empty()? {
        return Err(Refusal::TargetNotEmpty.into());
    }
    audit.restore_performed(&RestoreEvent {
        scope,
        set: None,
        erasure_log_applied: false,
        intake_deletion_list_applied: false,
        overrides: vec![what],
    })?;
    target.set_marker(Marker::Released)?;
    serving_permit(target)
}
