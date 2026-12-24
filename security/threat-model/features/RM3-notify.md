<!-- SPDX-License-Identifier: CC-BY-SA-4.0 -->
# Threat model: RM3-notify (DRAFT, NOT APPROVED)

Status: DRAFT - NOT APPROVED
Feature-Id: RM3-notify
Approvals: none (Security Lead: pending; Anonymity Reviewer: pending)
Scope-Paths: crates/candor-notify/ crates/candor-case-db/src/repo/notify.rs

## 0. Scope and state
Content-free staff notifications on a constant daily schedule (ADR-038). Built:
a queue and template model and database rows. Not built: scheduler, SMTP or
other sender, address storage encryption path, preference UI.

- Library: `crates/candor-notify/src/lib.rs#for_slot`
- Database: `crates/candor-case-db/src/repo/notify.rs#queue_daily`

## 1. Data flow
```mermaid
flowchart LR
  subgraph Z-CORE
    sched[daily scheduler, not built] --> q[notification rows]
    q --> send[C-23 sender, not built]
  end
  subgraph EXT
    mail[organization mail system]
  end
  send -.-> mail -.-> staff[recipient]
```

## 2. STRIDE per element
| Element | S | T | R | I | D | E |
|---|---|---|---|---|---|---|
| Template | a spoofed mail can imitate it | instance label is bounded but control characters are accepted | none | fixed body plus label | n/a | n/a |
| Queue | caller trusted | dedup by key | none | destination references | library queue is unbounded | n/a |
| Sender | sender authentication not built | mail path untrusted | mail logs keep delivery | mail operator sees time and recipient | provider outage | n/a |

## 3. LINDDUN per data flow
| Flow | Linkability | Identifiability | Non-repudiation | Detectability | Disclosure | Unawareness | Non-compliance |
|---|---|---|---|---|---|---|---|
| scheduler to queue | none, one row per user per day | staff only | none | none with constant schedule | no case data | staff choose off or daily | retention 7 days for finished rows |
| sender to mail | a mail admin learns who is a recipient | staff address | delivery logs | constant cadence hides activity | label may name the organization | none | third-party mail terms |

## 4. Threat mapping
| Threat | Control in code | Gap |
|---|---|---|
| THR-028 | fixed content-free body; daily constant independent of pending work | label accepts newlines and control characters, a header injection risk for a future adapter |
| THR-011 | schedule independent of activity | the queue also accepts event-style kinds, which would break ADR-038 if a caller used them |
| THR-129 | constant digest | staff habits after real activity remain |
| THR-041 | destination by reference | wrong address handling not built |
| THR-029 | no integrations | sender adapter unreviewed because it does not exist |
| THR-032 | retry budget | queue length has no cap |
| THR-142 | membership of the notify list is staff data | mail system can join it with HR data |

## 5. Compromise-drill increment
| Drill | What an adversary newly learns from this feature |
|---|---|
| AT-020 | Nothing, because notifications live in the core zone. |
| AT-021 | Queued rows with user ids and due days; same content every day. |
| AT-022 | Send results per day, once a sender exists. |
| AT-023 | Nothing, because notification events are not exported. |
| AT-024 | Nothing, because intake sends no staff mail. |
| AT-025 | Staff addresses and the ability to send crafted mail. |
| AT-026 | The same rows as AT-021 at backup time. |
| AT-027 | Notification configuration and recipient list. |
| AT-028 | Past digest mails in the recipient mailbox. |
| AT-029 | A malicious build can send event-driven or content-bearing mail. |
| AT-030 | Sender health status. |
| AT-031 | Nothing beyond AT-025, because no extra secrets exist yet. |
| AT-032 | Nothing, because no vendor channel exists. |

## 5a. Inferential analysis
| Value (time, count or membership) | (i) timing correlation | (ii) intersection over visits | (iii) differencing | (iv) COI exclusion inference | Test |
|---|---|---|---|---|---|
| send time of daily digest | no, if sent every day regardless | no | yes if the schedule changes | no | AT-043 |
| event-style notification (if ever enqueued) | yes | yes | yes | yes: an excluded member who gets none while others do | AT-043 |
| set of subscribed recipients | no | no | yes across changes | yes if removal follows a COI case | AT-082 |
| mail-system delivery and open logs | yes: opening and login habits react to reports | yes | no | no | AT-080 |

## 6. Canary markers and sinks
Markers: instance label, staff address, case id (must never appear). Sinks: S01,
S15.

## 7. Abuse cases
- Malicious admin (THR-018): sets the instance label to a phishing text or injects headers.
- Accused insider (THR-020): reads mail logs to watch investigators.
- Malicious investigator (THR-019): disables a colleague notification.
- Malicious server (ADR-027): sends links to a fake Desk; the template must carry no link.

## 8. Tests
Existing: `crates/candor-notify/tests/daily_constant.rs#st_rm3_daily_constant_is_independent_of_pending_work`,
`crates/candor-notify/tests/daily_constant.rs#st_rm3_t1_body_is_fixed_and_instance_label_is_bounded`,
`crates/candor-notify/tests/queue.rs#notification_model_contains_only_closed_content_free_fields`.

Missing: AT-043, AT-062, a control-character rejection test for the label.

## 9. Residual risks
- The organization mail system learns who receives the digest.
- Staff reaction behavior can still hint at new reports.
