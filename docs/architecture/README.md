<!-- SPDX-License-Identifier: CC-BY-SA-4.0 -->
# Candor architecture notes for developers

Source commit: `a320644`. Everything here describes that tree. Crates were being changed while this was written, so check `git log a320644..HEAD -- crates/` before you trust a detail.

This folder is a map of the code. It is not a second spec. When it disagrees with `specs/`, `specs/impl/` or `specs/DECISIONS.md`, the specs win.

| File | What's in it |
|---|---|
| [component-map.md](component-map.md) | Spec components (C-01 to C-40), which crate covers which, trust tier, state, crate dependency graph |
| [crates.md](crates.md) | One section per crate: purpose, public interface, tier, what works and what's missing |
| [zones-and-data-flow.md](zones-and-data-flow.md) | Zone, data flow and submission diagrams, with coded and planned parts marked |

For building and testing, see [../developer/](../developer/README.md).

## The short version

- The workspace has 18 crates. Exactly one of them ships a binary: `candor-safe-read`, a small file reader used by the deploy checks.
- There is no web server, sealer, intake store, relay or case service you can start. The intake side exists as libraries with real Unix-socket servers inside them, but nobody has written the `main` functions. The source web also can't use the intake store's socket client yet.
- Most of the core zone (RM-3 and later: case service, relay, key vault, notifications, jobs, retention) is libraries or in-memory prototypes that aren't connected to each other.
- There is no Candor Desk, evidence viewer, admin tool, backup agent, installer or update client.
- Audits recorded in `process/audits/` are AI-assisted internal reviews. They are not independent audits, and each one only covers the commit it names.

The milestone-by-milestone list of what's missing is `process/ROADMAP-GAP-MAP.md`. Note that the gap map was written against commit `67de812`.
