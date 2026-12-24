<!-- SPDX-License-Identifier: CC-BY-SA-4.0 -->
# Candor developer docs

Source commit: `a320644`.

| File | Use it for |
|---|---|
| [quickstart.md](quickstart.md) | building, testing, lints, live PostgreSQL suites, deploy checks |
| [configuration.md](configuration.md) | environment variables, config structs, fixed limits, host files |
| [traceability.md](traceability.md) | which requirement IDs each crate names, and which spec and gap items it belongs to |
| [../architecture/](../architecture/README.md) | components, crates, zones and data flow |

## Where things stand

Candor is not ready for use. The intake side is a set of tested libraries with no runnable services, most of the core zone is unconnected libraries or in-memory models, and there's no recipient application. Don't point real sources at anything built from this tree.

Reviews recorded so far are AI-assisted and internal. No independent audit has happened.

## Keeping these pages honest

Each page names the commit it was written from. When you change a crate's public interface, configuration or status, update the matching section and bump that page's source commit. If you only had time to check part of a page, say which part.

To see what changed since these pages were written:

*Command: crate and deploy changes since the documented commit*

```bash
git log --oneline a320644..HEAD -- crates/ deploy/
```

Nothing in CI checks these pages against the code. The claims lint does scan them for overclaiming language.

The repository's other files under `docs/` are the public preview site. These two folders are for contributors.
