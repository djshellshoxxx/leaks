<!-- SPDX-License-Identifier: CC-BY-SA-4.0 -->
# candor-support

Support bundle builder (`specs/32-OPERATIONS.md` §8, OPS-008, LOG-019, IMP-RM5-017; roadmap RM5-21).

## Use

```rust,ignore
let mut b = BundleBuilder::new(now, Options::default())?;   // fresh per-bundle HMAC key
b.config(ConfigKey::TorPow, ConfigClass::Safe, "on")?;
b.event(HostRole::Core, at, &audit_event)?;                 // Included or Excluded
let prepared = b.finish(&canaries)?;                        // render + scan; a hit aborts
let sealed = prepared.seal(&recipient, &mut operator, &mut audit)?;
// write sealed.file for the operator to send; store sealed.key as bundle.key (30 days)
```

The caller provides `OperatorConfirm` (show the preview and the recipient fingerprint,
take a FIDO2 touch over `challenge`) and `BundleAudit` (record `support.bundle_created`).

## What a bundle can hold

Versions, SBOM hash, Platform Manifest results, configuration (clear only for the listed
enumerated/boolean tokens; otherwise a keyed hash, or `ip-`/`onion-` pseudonym), checker
rule ids and classes, self-test results, allow-listed SYSTEM events, service states and
resource bands. `src/schema.rs` is the whole list. It has no field for free text.

Times are truncated to the hour; order and repeats within an hour are dropped. Left out, so no
hour is attached to them: date-only, import-related and relay records, source-load detectors, queue
fill on every host, and every intake disk or memory reading (capacity bands and events, the
`storage.disk_free` self-test, disk health events). Intake logs are off unless
`include_intake_logs` (ADVANCED). The caller passes the host that emitted a record.

The caller also passes the recipient kind, which decides RVW-C-13. Take it from the trusted key
configuration, never from the key itself.

## Limits

* This reduces what reaches support; it does not make a bundle safe to publish. An
  hour-level service event can still hint at when an instance was busy, and core disk
  bands grow with imports.
* The scan is pattern-based and misses unknown secret formats (32 §11 item 6). A
  passphrase with no label is found only if it was planted as a canary.
* Key hashes hide values only while `bundle.key` stays with the operator.
* HPKE base mode does not authenticate who made a bundle.
* No file I/O and no network: writing `bundle.key`, deleting it after 30 days, reading logs
  and config, and FIDO2 verification belong to `candorctl` / Desk.

## Deviations (for spec owners)

1. File format is `CNDRSB01 ‖ stanza ‖ EXPORT_PACKAGE Sealed Object` (CRYPTO-051), not the
   `bundle.tar.age` of 32 §8.
2. 04 registers no HPKE wrap context or key kind for a support recipient. The crate uses the
   connector context with the fixed id `candor-support\0\0`; the fingerprint is
   SHA-256 of the public key.
3. `candor-core` exports no HMAC, so value hashes use the `hmac`/`sha2` crates it already
   pins (no new primitive). Move behind a `candor-core` function when one exists.
4. 32 §8 does not say how `value_hash` is computed. Here it is HMAC under the per-bundle key,
   so low-entropy values cannot be guessed from the bundle. `HMAC8` is read as 8 bytes.
5. Self-tests `relay.lag`, `intake.queue_capacity` and `intake.deletion_list` are excluded
   although §8 lists self-test results without exceptions (RVW-B-06, 24 §9.4).
6. No staff names, hostnames or case ids can be offered at all, so the §8 replacement rules
   for them have nothing to act on.
7. Spec conflict: §8 allows "self-test results" and "resource bands" in general, while BE-073
   and 24 §9.2 (class H) allow no source-derived state finer than a global daily health band.
   Intake disk and memory readings follow source load, so the stricter rule is applied.
