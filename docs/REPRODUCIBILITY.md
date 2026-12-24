<!-- SPDX-License-Identifier: CC-BY-SA-4.0 -->
# Reproducibility status

No Candor artefact has been built by two independent builders. Only single-host reproducibility exists. There is no release, release tag, provenance or second builder, so nothing here meets the release requirement (33 §5, 28 §8.2, RM7-S4).

## What exists

| Check | What it does | What it does not do |
|---|---|---|
| `scripts/repro-check.sh` (CI job `reproducibility`) | Builds the workspace twice on one machine, from two source paths into two target directories, with fixed time, locale and path remapping, and compares SHA-256 | Same host, toolchain and kernel both times. Time comes from the last commit, not a tag. No container, no vendored sources, no `cargo auditable`, no network isolation |
| `deploy/tests/validate.sh` | Also rebuilds `candor-safe-read` from a copy of the source on the same host | Not run by any workflow in `.github/` |
| `tools/supply/compare_builds.py` | Compares two sets of artefacts or `SHA256SUMS` files against an expected list | Cannot tell whether two independent parties produced them. Not wired into CI |

This page records no run results. See the CI run of the commit you care about.

## Artefacts

| Artefact | Single-host check | Two builders |
|---|---|---|
| `candor-i18n-lint` (developer tool) | Compared by `repro-check.sh` | No |
| `candor-safe-read`, workspace release build | Compared by `repro-check.sh` | No |
| `candor-safe-read`, deployed build (`deploy/tools/build-safe-read.sh`, digest pinned in `config-check.manifest`) | Different flags from the row above, so that comparison does not cover it. Only `validate.sh` | No |
| The other workspace crates (libraries) | **Not compared** as artefacts. Once a binary target exists, `repro-check.sh` hashes binaries only. Of the libraries, only `candor-core` is linked into one | No |
| Server daemon binaries | Not built yet | No |
| `.deb` packages, OCI images, appliance image | Not built yet | No |
| Candor Desk, Source App, web bundle | Not built yet | No |
| Source tarball, TUF metadata tooling | Not built yet | No |
| CycloneDX SBOMs (`scripts/sbom.sh`) | Not compared | No |

## Comparing two builds by hand

Both builds need the same commit, the toolchain in `rust-toolchain.toml` and the same target triple.

On each build host, write the artefact hashes:

```sh
REPRO_SUMS_OUT="$HOME/SHA256SUMS" sh scripts/repro-check.sh
```

On one machine, with both files and an `expected.txt` that names every artefact as it appears in those files, without the leading `./`, one per line:

```sh
python3 tools/supply/compare_builds.py --expect expected.txt builder-a/SHA256SUMS builder-b/SHA256SUMS
```

A pass says the two files agree. It is not two-builder verification unless the builders are independent as in 28 §8.2.

## Still needed

- A Builder B run by another organisation in another jurisdiction, with its own mirror and administrators.
- Builds from a signed tag, verified inside a hermetic, digest-pinned, no-network build with vendored sources.
- Provenance from both builders, verified with a tampered-provenance negative test.
- Packaging for the artefacts above, and reproducibility of each.
- Comparison of library code that no binary links.
- A release gate that blocks signing on any mismatch (27 SG-13).
