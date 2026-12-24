<!-- SPDX-License-Identifier: CC-BY-SA-4.0 -->
# Threat model: <feature-id> (DRAFT, NOT APPROVED)

Status: DRAFT - NOT APPROVED
Feature-Id: <feature-id>
Approvals: none (Security Lead: pending; Anonymity Reviewer: pending)
Scope-Paths: <crates/... directories or files>

<!--
Copy this file to <feature-id>.md. Template source: 27 §10.2. Triggers: 27 §10.1.
Rules checked by security/lints/tm_lint.py:
 - all section headings below stay, in this order;
 - a path in backticks must exist; `path#text` also requires `text` in that file;
 - THR, ST and AT identifiers must exist in specs 02, 29 and 30;
 - every drill AT-020..AT-032 has a row; "Nothing", "None" or "No" needs "because ...";
 - 5a answers (i) to (iv).
Only a human Security Lead (and Anonymity Reviewer where 27 §11.4 applies) may set
"Status: APPROVED"; then list "Security Lead: <handle> <YYYY-MM-DD>" under Approvals,
and "Anonymity Reviewer: <handle> <YYYY-MM-DD>" or
"Anonymity Reviewer: not required (<why no 27 §11.4 trigger applies>)".
AI review is not an approval and not an independent audit.
-->

## 0. Scope and state
What is built, what is only designed, with file references.

## 1. Data flow
```mermaid
flowchart LR
  subgraph Z-EXAMPLE
    a[Element]
  end
```

## 2. STRIDE per element
| Element | S | T | R | I | D | E |
|---|---|---|---|---|---|---|

## 3. LINDDUN per data flow
| Flow | Linkability | Identifiability | Non-repudiation | Detectability | Disclosure | Unawareness | Non-compliance |
|---|---|---|---|---|---|---|---|

## 4. Threat mapping
| Threat | Control in code | Gap |
|---|---|---|

## 5. Compromise-drill increment
| Drill | What an adversary newly learns from this feature |
|---|---|
| AT-020 | |
| AT-021 | |
| AT-022 | |
| AT-023 | |
| AT-024 | |
| AT-025 | |
| AT-026 | |
| AT-027 | |
| AT-028 | |
| AT-029 | |
| AT-030 | |
| AT-031 | |
| AT-032 | |

## 5a. Inferential analysis
| Value (time, count or membership) | (i) timing correlation | (ii) intersection over visits | (iii) differencing | (iv) COI exclusion inference | Test |
|---|---|---|---|---|---|

## 6. Canary markers and sinks
## 7. Abuse cases
Include a malicious insider (THR-018, THR-019, THR-020) and a malicious server (ADR-027).

## 8. Tests
Existing (file and function) and missing (IDs).

## 9. Residual risks
