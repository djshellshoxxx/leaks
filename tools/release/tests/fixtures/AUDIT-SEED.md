<!-- SPDX-License-Identifier: CC-BY-SA-4.0 -->
# Seeded audit report (test fixture, not a real audit)

## Findings

### AUD-RM9-ZZZ-01 — named by a test
- Severity: High
- Status: Open

### AUD-RM9-ZZZ-02 — closed with nothing (the seeded failure)
- Severity: Medium
- Status: Open

### AUD-RM9-ZZZ-03 — closed, test cited by name
- Severity: Low
- Status: Open

### AUD-RM9-ZZZ-04 — only a check script names it
- Severity: Low

**AUD-RM9-ZZZ-05 — no status at all (Info).** Text.

### AUD-RM9-ZZZ-06 — stays open
- Severity: Low
- Status: Open

## Re-test

| ID | Sev | Status | Evidence |
|---|---|---|---|
| ZZZ-01 | High | **Fixed** | |
| ZZZ-02 | Medium | **Fixed** (`serve_connection`) | |
| ZZZ-03 (L) | Low | Fixed (tests `refused_write_is_dropped`, `gone_test_name`) | |
| ZZZ-04 | Low | Fixed | |
| ZZZ-06 | Low | **Partially fixed** | |

| ID | Sev | Title | Status |
|---|---|---|---|
| ZZZ-07 | Info | defined only by this row | Accepted |

## Lead dispositions

- **AUD-RM9-ZZZ-06 — ACCEPTED (lead):** residual.
