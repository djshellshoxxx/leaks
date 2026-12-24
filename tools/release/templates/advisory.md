<!-- SPDX-License-Identifier: CC-BY-SA-4.0 -->
<!-- Candor security advisory template (37 §7). Copy, fill every field, then run
     tools/release/advisory_lint.py on the copy. Comments like this one may stay.
     Never include source data, customer onion addresses or exploit detail that the
     pre-notification rules hold back. -->
# TODO short title

Advisory ID: TODO
CVE: TODO
CWE: TODO
Severity: TODO
<!-- Critical, High, Medium or Low: the higher of the CVSS 4.0 and AIR mappings. -->

## Summary

TODO

## Affected versions, editions and profiles

TODO
<!-- CE and EE get one advisory, at the same moment (ADR-020). -->

## Fixed versions

TODO
<!-- With TUF target hashes and transparency-log entries. -->

## CVSS 4.0 vector

CVSS: TODO

## Anonymity impact statement

AIR: TODO
<!-- A0 none, A1 metadata already disclosed or coarse, A2 narrows the anonymity set,
     A3 could expose identity, address, content or credentials. -->
Could identify sources or expose content: TODO
<!-- yes, no or unknown, then one sentence. -->
What could have been learned: TODO
Components: TODO
Time window: TODO
<!-- Honest wording (DECISIONS §0): say what is not known. -->

## Root cause

TODO

## Detection and operator checks

TODO
<!-- Checks must not create new records linked to a source. -->

## Mitigations and workarounds

TODO

## Credit

TODO
<!-- Only with the reporter's consent; a pseudonym or "anonymous" is fine. -->

## Timeline

TODO
<!-- Dates only: reported, acknowledged, fixed, disclosed. -->

## Source-facing notice

<!-- Required for AIR A2 and A3: plain language for sources, shown by operators on their
     landing page and in the source UI, in all supported languages. Leave empty for A0/A1. -->
