<!-- SPDX-License-Identifier: CC-BY-SA-4.0 -->
# Review checklist for T0 and T1 changes (27 §11; IMPL-00 §3)

Use with `security/classification.toml`. A checked box is a reviewer's statement,
not proof. AI-assisted review does not replace any approval listed here and is
never an independent audit.

## 0. Before reading the diff

- [ ] Tier of every changed path looked up in `classification.toml`.
- [ ] PR has `Threat-Model: <path>` or `Threat-Model: N/A (<reason>)`; the reason is true.
- [ ] The linked model is approved (all files under `threat-model/features/` in this repository are drafts today).
- [ ] `AI-Assisted: yes/no` recorded (27 §11.5). T0 and AI-assisted: Crypto Reviewer re-derives the argument.
- [ ] Approvals: T0 author plus 2 (one Crypto Reviewer); T1 author plus 2 (one CODEOWNER), plus Anonymity Reviewer if section 3 applies; T2 author plus 1.

## 1. Code (27 §11.2, §12)

- [ ] Every outside length, count, index and name is bounded before use or allocation.
- [ ] No path built from outside data except through `candor-safefs`.
- [ ] No new route or IPC operation without an authorization declaration and a peer check.
- [ ] No new log, metric or trace field without a schema entry and anonymity classification.
- [ ] No exact timestamp on a source-linked record (ADR-010).
- [ ] Errors do not echo input. Unknown and unauthorized objects answer the same way.
- [ ] Secrets are zeroizing types with no `Debug`, `Display` or `Serialize`; check reallocation and stack copies.
- [ ] Crypto only through `candor-core`.
- [ ] No `unwrap`, `expect`, `panic`, unchecked arithmetic or indexing outside tests.
- [ ] No new `unsafe`; no lint configuration weakened.
- [ ] Positive, negative and hostile-input tests added.

## 2. Crypto (27 §11.3; T0 and all crypto-relevant changes)

- [ ] Matches the suite definitions in specs/04.
- [ ] Domain separation: unique HKDF and HPKE `info`, context binding.
- [ ] Key commitment where multi-recipient or rotation is involved.
- [ ] Nonce uniqueness argument written in the PR.
- [ ] No secret-dependent branch or index.
- [ ] Zeroization on every exit path.
- [ ] KAT, Wycheproof or property tests updated (ST-020 to ST-025).
- [ ] Formal model updated if the message flow changed (ST-030; partial v1 models in `protocol/`, not in CI: run `protocol/run.sh`).
- [ ] No downgrade path.
- [ ] No unreviewed patch to a vendored crypto crate.
- [ ] `proof-tcb.toml` updated for any crypto dependency change.

## 3. Anonymity (27 §11.4)

Applies to changes in logging, metrics, tracing, timestamps, ID generation,
padding, notification text or scheduling, import or publication schedules,
telemetry, fleet fields, SIEM export, source UI resources, HTTP headers and
cookies, error pages, backup manifests, support bundles, aggregates, and COI or
roster handling.

- [ ] Every new time, count or membership value checked for: timing correlation (including staff reaction), intersection over visits, differencing across windows or regime switches, and COI exclusion inference.
- [ ] Each "yes" names a spec 30 test.
- [ ] New canary markers or sinks added to AT-001.

## 4. Dependencies (28)

- [ ] No new third-party dependency without a vet record; versions pinned `=x.y.z`.
- [ ] Features reviewed; no new C build or `-sys` crate (update `memory-unsafe-inventory.md` if unavoidable).
