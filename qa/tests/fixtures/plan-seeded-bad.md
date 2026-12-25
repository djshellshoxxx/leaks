<!-- SPDX-License-Identifier: CC-BY-SA-4.0 -->
# QA test plan: Candor 1.0.0

Seeded failing fixture: every defect below must be reported.

<!-- qa:signoff -->
- Release manager: TODO
- Date: 2026-13-01
- RC commit: abc123
<!-- qa:end -->

<!-- qa:features -->
| Feature | PRs | Status | Tester | Date | Evidence |
| --- | --- | --- | --- | --- | --- |
| feature/intake | #1 | pass | - | 2026-12-24 | run-1 |
<!-- qa:end -->

<!-- qa:matrix -->
| Profile | Desk OS | Locale | Status | Tester | Date | Evidence | Reason |
| --- | --- | --- | --- | --- | --- | --- | --- |
| CE-SINGLE | Linux | en | TODO | - | - | - | - |
| CE-SINGLE | macOS | en | fail | t1 | 2026-12-24 | run-2 | - |
| CE-SINGLE | Windows | en | not-applicable | - | - | - | skipped |
| CE-HARDENED | Linux | en | pass | t1 | yesterday | - | - |
| CE-HARDENED | macOS | en | pass | t1 | 2026-12-24 | run-3 | - |
| CE-HARDENED | macOS | en | pass | t1 | 2026-12-24 | run-3 | - |
<!-- qa:end -->
