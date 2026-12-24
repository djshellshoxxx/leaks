<!-- SPDX-License-Identifier: CC-BY-SA-4.0 -->
# Seeded advisory (test fixture, describes no real flaw)

Advisory ID: CANDOR-2099-001
CVE: CVE-2099-00001
CWE: CWE-532
Severity: High

## Summary

A test build wrote a day-level counter to a log that a second role can read.

## Affected versions, editions and profiles

CE and EE, versions below 9.9.1, all profiles.

## Fixed versions

9.9.1.

## CVSS 4.0 vector

CVSS: CVSS:4.0/AV:L/AC:L/AT:N/PR:H/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N

## Anonymity impact statement

AIR: A2
Could identify sources or expose content: unknown, it depends on who held the log.
What could have been learned: the day and count of submissions.
Components: C-08
Time window: from the install of 9.9.0 until the update.

## Root cause

A log call was not covered by the allow-list.

## Detection and operator checks

Compare the installed version. Do not copy log lines into tickets.

## Mitigations and workarounds

Update.

## Credit

Anonymous.

## Timeline

2099-01-01 reported, 2099-01-05 fixed.

## Source-facing notice

A record of how many reports arrived on a day may have been visible to staff.
