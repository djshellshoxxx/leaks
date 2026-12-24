<!-- SPDX-License-Identifier: CC-BY-SA-4.0 -->
# Component map

Source commit: `a320644`.

Component IDs and names come from `specs/DECISIONS.md` section 4. Trust tiers come from `specs/27-SECURE-DEVELOPMENT.md` section 4.

## Trust tiers

| Tier | Meaning (short form of spec 27) | Review rule in the spec |
|---|---|---|
| T0 | Crypto and key core, sealer internals, update and release signing checks, `candor-safefs` | 2 approvers, at least 1 crypto reviewer |
| T1 | The rest of the trust path: source-facing code, plaintext handling, authorization, audit, key directory, build scripts | 2 approvers, at least 1 code owner |
| T2 | Not in the trust path: docs, commercial modules, tooling that never ships | 1 code owner |

`security/classification.toml`, which spec 27 (SDL-004) wants as the machine-readable list, doesn't exist yet. The tiers below are read off the spec text and `.github/CODEOWNERS`, so treat them as the intended class and not as something CI enforces. The CODEOWNERS teams are placeholders.

## State words used here

- **library**: code and tests exist, nothing starts it as a process
- **prototype**: in-memory model of the rules, no real storage or transport
- **config**: host configuration files and checks, no Candor code
- **none**: nothing in the tree
- **external**: not something this project builds

## Components

| ID | Component | Zone | Code | Tier | State at `a320644` |
|---|---|---|---|---|---|
| C-01 | Source device and OS | Z-SRC | none | n/a | external |
| C-02 | Tor Browser | Z-SRC | none | n/a | external |
| C-03 | Source App | Z-SRC | none | T1, key parts T0 | none |
| C-04 | Tor network | Z-NET | none | n/a | external |
| C-05 | Intake gateway host (tor, onion service) | Z-INTAKE | `deploy/intake/` | T1 | config |
| C-06 | Source web service | Z-INTAKE | `candor-intake-web`, `candor-source-ui` | T1 | library |
| C-07 | Intake sealer | Z-INTAKE | `candor-sealer` | T0 | library |
| C-08 | Intake store | Z-INTAKE | `candor-intake-store` | T1 | library (PostgreSQL and memory back ends) |
| C-09 | Intake relay | Z-CORE | `candor-relay` | T1 | prototype: request signing and limits, no transport |
| C-10 | Case service | Z-CORE | `candor-case`, `candor-retention`, `candor-worker` | T1 | prototype |
| C-11 | candor-core crypto library | all | `candor-core` | T0 | library |
| C-12 | Case database | Z-CORE | `candor-case-db`, `candor-ekv` (key vault) | T1, vault T0 | case-db: library; ekv: prototype |
| C-13 | Case blob store | Z-CORE | none (tables only in case-db) | T1 | none |
| C-14 | Key directory and transparency log | Z-CORE | verifier inside `candor-sealer` | T1 | verifier only, no service |
| C-15 | Candor Desk | Z-RCP | none | T1, key parts T0 | none |
| C-16 | Recipient OS | Z-RCP | none | n/a | external |
| C-17 | Evidence viewer | Z-VIEW | none (`candor-safefs` archive limits are a building block) | T1 | none |
| C-18 | Air-gapped viewing station | Z-VIEW | none | not listed in spec 27 | none |
| C-19 | Admin console and `candorctl` | Z-ADM | none | T1 | none |
| C-20 | Admin workstation | Z-ADM | none | n/a | external |
| C-21 | Authentication service | Z-CORE | `candor-auth` | T1 | prototype: session object only |
| C-22 | Authorization engine | Z-CORE | `candor-authz` | T1 | library (pure decision function) |
| C-23 | Notification service | Z-CORE | `candor-notify` | T1 | prototype, sends nothing |
| C-24 | Audit log service | Z-CORE | `candor-log` | T1 | library, no service |
| C-25 | Health agent and monitor | Z-SOC | a health user and firewall rule in `deploy/` only | T1 (self-test) | none |
| C-26 | SIEM export gateway | Z-SOC | none | T2 | none |
| C-27 | Backup agent and store | Z-BAK | none (intake store has logical export and restore) | T1 (agent) | none |
| C-28 | Organization recovery quorum | Z-ADM | none | T0 key parts | none |
| C-29 | HSM, PKCS#11, TPM | Z-CORE | none (software signer in `candor-log`) | T0 key parts | none |
| C-30 | Source repository and review | Z-SUPPLY | `.github/`, `CODEOWNERS` | n/a | partly set up |
| C-31 | CI and reproducible builders | Z-SUPPLY | `.github/workflows/`, `scripts/` | T1 (build code) | CI only, no second builder |
| C-32 | Release signing, TUF, transparency log | Z-SUPPLY | none | T1, verification parts T0 | none |
| C-33 | Package and update mirror | Z-SUPPLY | none | T1 | none |
| C-34 to C-36 | Fleet manager, licensing, vendor support | Z-VENDOR | none | T2 | none |
| C-37 | Clearnet information site | Internet | static preview files under `docs/` | T2 | preview only |
| C-38 | Confidential clearnet intake | Z-INTAKE-CLEAR | none | not listed in spec 27 | none |
| C-39 | Hardware | infra | none | n/a | external |
| C-40 | Integration connectors | Z-CORE to external | none | T2 | none |

Two crates don't map to a single component:

| Crate | Role | Tier |
|---|---|---|
| `candor-safefs` | the one place allowed to touch file paths (ADR-027) | T0 |
| `candor-memlock` | takes the systemd socket from the environment; the only crate that allows `unsafe` | T1 |
| `candor-safe-read` | bounded, no-follow file reader for `deploy/tools/config-check.sh` | T1 |

## Crate dependencies

Solid arrows are normal Cargo dependencies between workspace crates. Dotted arrows are feature-gated or dev-only.

*Diagram: internal crate dependency graph*

```mermaid
graph LR
  subgraph intake["Z-INTAKE libraries"]
    web["candor-intake-web"]
    ui["candor-source-ui"]
    sealer["candor-sealer"]
    istore["candor-intake-store"]
  end
  subgraph shared["shared libraries"]
    core["candor-core"]
    safefs["candor-safefs"]
    log["candor-log"]
  end
  subgraph corez["Z-CORE libraries"]
    case["candor-case"]
    authz["candor-authz"]
    auth["candor-auth"]
    relay["candor-relay"]
    casedb["candor-case-db"]
    ekv["candor-ekv"]
    notify["candor-notify"]
    worker["candor-worker"]
    retention["candor-retention"]
  end
  subgraph tools["host helpers"]
    memlock["candor-memlock"]
    saferead["candor-safe-read"]
  end

  web --> ui
  web --> sealer
  web --> istore
  web --> core
  web --> log
  sealer -.->|server feature| core
  sealer -.->|server feature| safefs
  sealer -.->|server feature| log
  sealer -.->|server feature| istore
  istore --> core
  istore --> safefs
  web -.->|tests| safefs
  relay --> core
  case --> authz
  auth --> authz
```

Things the graph shows that are easy to miss:

- The arrow from `candor-intake-web` to `candor-intake-store` is a Cargo dependency. It doesn't mean the two can talk over `istore.sock` yet, see [crates.md](crates.md#candor-intake-web).
- `candor-case-db`, `candor-ekv`, `candor-notify`, `candor-worker` and `candor-retention` have no internal dependencies and no dependants. Nothing calls them.
- `candor-case` doesn't use `candor-case-db`. It keeps cases in a `Vec` and carries its own small `migrations/0001_core.sql`, which conflicts with the real case schema (gap map RM-3/R12).
- `candor-memlock` isn't used by any crate yet, because the daemons that would use it don't exist.
- `candor-ekv` doesn't depend on `candor-core`. See [crates.md](crates.md#candor-ekv).
