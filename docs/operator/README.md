<!-- SPDX-License-Identifier: CC-BY-SA-4.0 -->
# Operator runbooks

Candor cannot be run as a reporting service from this tree. The intake services have no
binaries, there is no staff application, and there is no release. Do not publish an onion
address or accept real reports (`specs/38`, RM-001: not before RM-6 exit). Candor has not been
audited yet.

## What you can do today

| Runbook | What it covers |
|---|---|
| [intake-config-install.md](intake-config-install.md) | Placing the intake host configuration from `deploy/` on a test host |
| [intake-config-check.md](intake-config-check.md) | Checking that configuration (`config-check.sh`, `check-placement.sh`) |
| [c37-site.md](c37-site.md) | Preparing the information site (C-37) from the template in `c37/` |

## Not built

`specs/impl/IMPL-RM6-RELEASE-CANDIDATE.md` (S3) asks for install, operate, backup, incident
response, upgrade and release verification guides. There is no procedure for the items below,
so do not improvise one from the specifications.

| Topic | State in this tree |
|---|---|
| Installer, setup tool, packages | Not built |
| Intake web, sealer and store services | Library crates and unit files; no binaries |
| Core host (desk API, relay, database deployment) | Not deployable; no `deploy/core` |
| Candor Desk, admin console, `candorctl` | Not built |
| Key generation for service credentials, key ceremonies | Not built |
| Day-to-day operation: health agent, monitoring, alerts | Not built |
| Backup | `crates/candor-backup` is a library; no program, schedule or store setup |
| Restore and disaster recovery | No restore script or program; the restore code is library only |
| Upgrade, rollback, updates | Not built |
| Release verification (`specs/33` section 18) | No releases exist |
| Incident response runbooks | Not written; `specs/31` is the specification |
| Support bundles | `crates/candor-support` is a library; no program |
| Signing the onion address statement | Not built |
