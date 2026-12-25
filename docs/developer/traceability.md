<!-- SPDX-License-Identifier: CC-BY-SA-4.0 -->
# Requirement to implementation traceability, per crate

Source commit: `a320644`.

`specs/39-REQUIREMENTS-TRACEABILITY.md` goes from each requirement to a spec **component** and a planned test. It doesn't say which code implements it. This page goes the other way, from crates to requirements, as far as the tree lets you.

## Read this before quoting anything here

The second table lists requirement IDs that are **named** somewhere in a crate. That's a text match and nothing more. A comment that mentions an ID doesn't show the requirement is met, and code can meet a requirement without naming it. A requirement is met when a reviewer says so against the spec text.

Of the 2,434 requirements the parser finds, most are named nowhere in `crates/`.

## Intended mapping (component, plan, gaps)

"Plan" is the implementation spec under `specs/impl/`. "Gap items" are IDs in `process/ROADMAP-GAP-MAP.md`; its per-milestone tables reuse numbers like R01, so the milestone is part of the name. The gap map was written at `67de812`.

| Crate | Component | Main specs | Plan | Open gap items (selection) |
|---|---|---|---|---|
| candor-core | C-11 | 04 | IMPL-RM1 | RM-1 R01, R11 to R16, R20, R21 |
| candor-safefs | ADR-027 | 10 | IMPL-RM1 | RM-1 R24; RM-4 04 |
| candor-log | C-24 (library) | 20 | IMPL-RM1, IMPL-RM3 | RM-1 R27, R28; RM-3 R18, R19 |
| candor-source-ui | C-06 (views) | 11, 11a, 26 | IMPL-RM2, IMPL-RM6 | RM-1 R29; RM-6 R03, R04, R13 |
| candor-intake-web | C-06 | 07, 08, 11 | IMPL-RM2 | RM2-02, RM2-08, RM2-09, RM2-23 |
| candor-sealer | C-07 | 04, 07, 08 | IMPL-RM2 | RM2-02, RM2-03, RM2-19, RM2-20 |
| candor-intake-store | C-08 | 09 | IMPL-RM2 | RM2-01, RM2-02; RM5-08 |
| candor-memlock | host helper | 07, 17 | IMPL-RM1, IMPL-RM2 | RM-1 R06 |
| candor-safe-read | config checker input | 17, 18 | IMPL-RM2 | RM2-25; RM5-03 |
| candor-case-db | C-12 | 09 | IMPL-RM3 | RM-3 R09, R10, R14 |
| candor-ekv | C-12 (vault) | 07, 09, 35 | IMPL-RM3 | RM-3 R21 |
| candor-authz | C-22 | 15 | IMPL-RM3 | RM-3 R02, R08, R29 |
| candor-auth | C-21 | 15 | IMPL-RM3 | RM-3 R15 |
| candor-case | C-10 | 07, 14 | IMPL-RM3 | RM-3 R07, R11, R12 |
| candor-relay | C-09 | 07, 16 | IMPL-RM3 | RM-3 R16, R17 |
| candor-notify | C-23 | 07 | IMPL-RM3 | RM-3 R25, R26 |
| candor-retention | C-10, C-13 jobs | 35 | IMPL-RM3 | RM-3 R22 |
| candor-worker | jobs | 07, 35 | IMPL-RM3 | RM-3 R23, R24 |

## How many IDs each crate names

What the columns cover, per crate directory:

- **In source:** `src/`, `migrations/`, and the files compiled into the crate from `templates/`, `locales/` and `static/`. For `candor-source-ui` several IDs appear only in templates.
- **In tests or fuzz targets:** `tests/` and `fuzz/`. Unit tests written inside `src/` count as source.
- **Only in crate notes:** the crate's `README.md` and `SPEC-NOTES.md`, for IDs found in neither of the above.

Example programs and build manifests aren't scanned.

| Crate | In source | In tests or fuzz targets | In both | Only in crate notes |
|---|---|---|---|---|
| candor-auth | 0 | 0 | 0 | 0 |
| candor-authz | 2 | 2 | 1 | 0 |
| candor-case | 0 | 0 | 0 | 0 |
| candor-case-db | 5 | 2 | 1 | 0 |
| candor-core | 27 | 5 | 3 | 0 |
| candor-ekv | 0 | 0 | 0 | 0 |
| candor-intake-store | 19 | 18 | 14 | 1 |
| candor-intake-web | 8 | 2 | 2 | 0 |
| candor-log | 25 | 20 | 19 | 4 |
| candor-memlock | 0 | 0 | 0 | 0 |
| candor-notify | 0 | 0 | 0 | 0 |
| candor-relay | 0 | 0 | 0 | 0 |
| candor-retention | 0 | 0 | 0 | 0 |
| candor-safe-read | 1 | 0 | 0 | 0 |
| candor-safefs | 6 | 7 | 6 | 2 |
| candor-sealer | 8 | 13 | 5 | 5 |
| candor-source-ui | 39 | 56 | 21 | 1 |
| candor-worker | 3 | 0 | 0 | 0 |

Crates with no IDs at all (auth, case, ekv, memlock, notify, relay, retention) still have tests. You just can't get from a requirement to them by searching for its number. Adding IDs to those tests is the cheapest way to make this page better.

## The IDs

`BE-020, 050` means `BE-020` and `BE-050`.

### candor-auth

No requirement ID from `specs/` appears in this crate's source, tests or notes. Nothing to trace from text; see the table above for the intended component.

### candor-authz

| Where the ID is named | IDs |
|---|---|
| source | BE-018; IMP-RM3-007 |
| tests or fuzz targets | AUTH-017; BE-018 |
| crate notes only | none |

### candor-case

No requirement ID from `specs/` appears in this crate's source, tests or notes. Nothing to trace from text; see the table above for the intended component.

### candor-case-db

| Where the ID is named | IDs |
|---|---|
| source | BE-020, 050; DB-002; IMP-RM3-001, 019 |
| tests or fuzz targets | IMP-RM3-019; LOG-001 |
| crate notes only | none |

### candor-core

| Where the ID is named | IDs |
|---|---|
| source | CRYPTO-001, 003, 006, 007, 008, 009, 010, 011, 012, 013, 014, 016, 018, 033, 034, 036, 038, 043, 047, 050, 053, 054, 056, 057, 058, 060; INFRA-013 |
| tests or fuzz targets | CRYPTO-007, 012, 039, 054, 072 |
| crate notes only | none |

### candor-ekv

No requirement ID from `specs/` appears in this crate's source, tests or notes. Nothing to trace from text; see the table above for the intended component.

### candor-intake-store

| Where the ID is named | IDs |
|---|---|
| source | API-037, 040, 047, 054, 057; BE-010, 014, 031, 050, 060, 063, 064, 074, 078; DB-002, 007, 008, 033; KEY-077 |
| tests or fuzz targets | API-037, 040, 047, 054; BE-014, 031, 050, 056, 060, 062, 063, 071, 074; DB-002, 007, 008; KEY-077; LOG-001 |
| crate notes only | DB-013 |

### candor-intake-web

| Where the ID is named | IDs |
|---|---|
| source | BE-074; NET-001, 002, 012, 013, 029, 042; SUI-056 |
| tests or fuzz targets | NET-001, 012 |
| crate notes only | none |

### candor-log

| Where the ID is named | IDs |
|---|---|
| source | AUD-001, 002, 003, 004, 005, 010, 011, 012, 015; LOG-001, 002, 004, 011, 012, 013, 014, 018, 020, 021, 022, 025; META-035; TEL-010, 011, 016 |
| tests or fuzz targets | AUD-001, 002, 004, 005, 010, 012; LOG-001, 002, 004, 011, 012, 013, 014, 020, 021, 022, 025; TEL-010, 011, 018 |
| crate notes only | AUD-008, 013; GOV-013; LOG-024 |

### candor-memlock

No requirement ID from `specs/` appears in this crate's source, tests or notes. Nothing to trace from text; see the table above for the intended component.

### candor-notify

No requirement ID from `specs/` appears in this crate's source, tests or notes. Nothing to trace from text; see the table above for the intended component.

### candor-relay

No requirement ID from `specs/` appears in this crate's source, tests or notes. Nothing to trace from text; see the table above for the intended component.

### candor-retention

No requirement ID from `specs/` appears in this crate's source, tests or notes. Nothing to trace from text; see the table above for the intended component.

### candor-safe-read

| Where the ID is named | IDs |
|---|---|
| source | LOG-001 |
| tests or fuzz targets | none |
| crate notes only | none |

### candor-safefs

| Where the ID is named | IDs |
|---|---|
| source | BE-009; DB-028; EVID-008; FILE-005, 019, 020 |
| tests or fuzz targets | BE-009; DB-028; EVID-008; FILE-005, 019, 020; SDL-030 |
| crate notes only | BE-008; FILE-018 |

### candor-sealer

| Where the ID is named | IDs |
|---|---|
| source | API-055; BE-003, 006, 031, 032, 051, 078; CRYPTO-034 |
| tests or fuzz targets | API-036, 039, 055; BE-003, 005, 006, 051, 055, 056, 060, 075, 078; CRYPTO-043 |
| crate notes only | API-050, 056; BE-047, 052, 072 |

### candor-source-ui

| Where the ID is named | IDs |
|---|---|
| source | A11Y-018; ANON-010; API-009; I18N-005; IR-033; SOPS-022; SUI-003, 005, 014, 016, 017, 018, 020, 023, 025, 029, 030, 031, 033, 034, 035, 036, 038, 041, 051, 053, 055, 056, 057, 066, 067, 074, 080, 081, 084; TIP-001, 002, 006, 009 |
| tests or fuzz targets | A11Y-004, 009, 018; API-009; I18N-001, 004, 005, 010; SOPS-022; SUI-001, 002, 003, 005, 006, 015, 016, 018, 021, 022, 023, 025, 029, 030, 036, 037, 039, 041, 042, 043, 050, 051, 052, 054, 055, 061, 063, 064, 065, 066, 069, 075, 077, 078, 079, 080; TIP-001, 002, 003, 004, 005, 006, 007, 008, 010, 011, 013 |
| crate notes only | ANON-022 |

### candor-worker

| Where the ID is named | IDs |
|---|---|
| source | BE-022; RET-007, 009 |
| tests or fuzz targets | none |
| crate notes only | none |

## Redoing this by hand

Nothing in the repository checks this page for drift. To see the raw mentions for one crate at a given commit, then look each ID up in `specs/39-REQUIREMENTS-TRACEABILITY.md`:

*Command: list requirement-like IDs named in one crate*

```bash
git grep -ohE '\b[A-Z][A-Z0-9]{1,6}(-[A-Z][A-Z0-9]{1,5})?-[0-9]{3}[a-z]?\b' a320644 -- crates/candor-log ':!*.md' | sort -u
```

The raw output also holds things that aren't requirements (test IDs such as `ST-030`, threat IDs, audit finding IDs). The tables above keep only IDs that `tools/traceability.py` parses as requirements.
