<!-- SPDX-License-Identifier: CC-BY-SA-4.0 -->
# Developer quickstart

Source commit: `a320644`. Commands were tried on 2026-12-24 (Linux x86_64, 4 shared cores, run as root, Rust 1.94.1, Python 3.13, PostgreSQL 16). [What was and wasn't run](#what-was-run) is listed at the end.

You can build and test everything. You can't start a Candor service, because none exists yet (see [../architecture/](../architecture/README.md)).

## What you need

- Linux. The sealer needs kernel 6.3 or newer.
- `rustup`. `rust-toolchain.toml` pins 1.94.1 with rustfmt and clippy, so rustup installs it on first use.
- Python 3 for the repository lints.
- PostgreSQL 16 server binaries for the live database suites (default path `/usr/lib/postgresql/16/bin`).

Read `AGENTS.md` (the modular-first rule) and `CONTRIBUTING.md` before your first change. Every commit needs a DCO sign-off (`git commit -s`), and CI checks it.

## Build and test

Testing one crate at a time is much kinder to a laptop than the whole workspace.

*Command: build and test a single crate*

```bash
clear
export CARGO_BUILD_JOBS=2
cargo build -p candor-core --locked &&
cargo test -p candor-core --locked
```

*Command: the whole workspace, the same way CI calls it*

```bash
cargo test --workspace --all-features --locked
```

Some suites are slow. Measured wall time for `cargo test -p` here, including compile time on a shared machine:

| Crate | Tests passed | Time |
|---|---|---|
| candor-sealer | 113 | about 17 min |
| candor-source-ui | 87 | about 10 min |
| candor-intake-store (no database) | 138 | about 3.5 min |
| candor-intake-web | 92 | about 2.5 min |
| candor-log | 104 | under 2 min |
| candor-core | 113 | 90 s |

The other twelve crates each finished in under a minute or weren't timed. Treat all of these as rough.

Good to know:

- Live database tests **return early and still print `ok`** when `CANDOR_TEST_PG` isn't set. A green `cargo test` says nothing about PostgreSQL. Use the scripts below.
- If you aren't root, the sealer hardening test needs a higher `memlock` limit. CI raises it with `sudo prlimit --pid "$$" --memlock=2147483648:2147483648`.
- `CANDOR_SKIP_CT_TIMING=1` skips the constant-time timing test if your machine is too noisy. Don't use it to hide a real failure.

## Live PostgreSQL suites

Each script builds a throwaway cluster under `/tmp` (Unix socket only, peer auth), runs the tests, then deletes it. As root it also creates a temporary OS user and removes it again. Don't run them on a shared production host.

*Command: run both live suites*

```bash
clear
crates/candor-intake-store/scripts/pg-test.sh &&
crates/candor-case-db/scripts/pg-test.sh
```

| Script | Default OS user | Default port | Default command |
|---|---|---|---|
| `candor-intake-store/scripts/pg-test.sh` | `pgtest` | 5432 | `cargo test -p candor-intake-store` |
| `candor-case-db/scripts/pg-test.sh` | `pgcase` | 5433 | `cargo test -p candor-case-db` |

Overrides: `PGBIN`, `PGUSER_OS` (handy if two runs share a machine), `CANDOR_TEST_PG_PORT`, and for the intake script `CANDOR_TEST_PG_PROFILE=intake|stock`.

Result here: intake store passed (40 tests in the PostgreSQL file, plus the rest of the crate), case database passed (10 unit, 9 PostgreSQL). CI doesn't run either suite yet.

## Format, clippy and repository lints

*Command: the checks to run before a commit*

```bash
clear
cargo fmt --all -- --check &&
cargo clippy -p candor-core --all-targets --all-features --locked -- -D warnings &&
python3 tools/license_boundary_lint.py &&
python3 tools/claims_lint.py &&
bash crates/candor-safefs/scripts/lint-safefs.sh &&
bash crates/candor-log/scripts/lint-logging.sh
```

Swap `candor-core` for the crate you touched.

| Lint | What it catches |
|---|---|
| `license_boundary_lint.py` | wrong licence or missing SPDX header, trust crates depending the wrong way |
| `claims_lint.py` | overclaiming words in docs and UI strings. It only reads known file types under `docs/`, and any other type there (a `.py` or `.sh`, say) makes it exit 2 |
| `lint-safefs.sh` | raw filesystem access outside `candor-safefs` |
| `lint-logging.sh` | logging or printing outside the typed logging crate |
| `traceability.py` | duplicate or incomplete requirement rows; **rewrites** `specs/39-REQUIREMENTS-TRACEABILITY.md` |
| `constants_lint.py` | specs disagreeing with `tools/constants.json` |

`tools/spdx_headers.py` is a helper module. Running it directly does nothing and exits 0, so don't count it as a check. The licence lint does the header check.

Workspace rules worth knowing up front: `unsafe` is forbidden (only `candor-memlock` opts out), and `unwrap`, `expect` and `panic` are denied by clippy in non-test code.

## Make targets

| Target | Does | Result here |
|---|---|---|
| `make help` | lists targets | ok |
| `make fmt-check` | format check | passed |
| `make clippy` | workspace clippy | not run as written; each of the 18 crates passed `clippy -p` with the same flags |
| `make test` | workspace tests | not run as written; each of the 18 crates passed `cargo test -p` |
| `make docs-lint` | traceability and constants lints | passed |
| `make workflow-lint` | gate self-tests, action pinning, CODEOWNERS | passed |
| `make secret-scan` | secret scan | passed |
| `make deny` | cargo-deny | not run (tool not installed). `process/STATUS.md` section 9 reports open RustSec advisories, so expect failures |
| `make vet` | cargo-vet | fails: `scripts/check-vet-policy.py` reports 12 import approvals the Security Lead hasn't filled in |
| `make check` | all of the above | fails, because `vet` does |
| `make repro`, `make sbom` | double build, CycloneDX SBOM | not run |

`make tools` installs the pinned `cargo-deny`, `cargo-vet` and `cargo-cyclonedx`.

## Looking at the source pages

There's no web server, but you can render every source screen to static HTML.

*Command: render all source screens*

```bash
cargo run -p candor-source-ui --example render_all
```

It wrote 572 pages into `target/source-ui-preview/`.

## Deploy checks

`deploy/tools/config-check.sh` checks the intake host files. It first verifies a compiled file reader against a pinned digest, so build that first.

*Command: build the reader, then check the tree*

```bash
clear
deploy/tools/build-safe-read.sh &&
deploy/tools/config-check.sh --dir deploy/intake --profile ce-single
```

**On the machine used here this failed** with exit 30 before running any check. The build worked, but the reader's SHA-256 (`88975b6f…`) didn't match the one pinned in `config-check.manifest` (`58b2bb3a…`). The cause is unknown and wasn't investigated, so don't assume it's harmless, and don't change the pin just to get past it. For comparison, `deploy/SPEC-NOTES.md` (DEP-38) records builds that did reproduce `58b2bb3a…`.

`deploy/tests/validate.sh` is the full deploy test. It wants root, `shellcheck`, `tor`, `nft`, `apparmor_parser`, PostgreSQL 16 and the service users. It wasn't run here.

## Fuzzing

Fuzz targets live in `crates/*/fuzz/`. The nightly workflow (`.github/workflows/fuzz-nightly.yml`) uses a pinned nightly (`nightly-2026-09-28`) and `cargo-fuzz` 0.13.1. It covers core, safefs, log and sealer. The intake-web and intake-store targets aren't in it.

*Command: one fuzz target for a minute (not tried for this page)*

```bash
clear
rustup toolchain install nightly-2026-09-28 --profile minimal &&
cargo +stable install cargo-fuzz --locked --version =0.13.1 &&
cd crates/candor-core &&
cargo +nightly-2026-09-28 fuzz run fuzz_header -- -max_total_time=60
```

## What was run

Run and passed at `a320644`: `cargo test -p … --locked` and `cargo clippy -p … --all-targets --all-features --locked -- -D warnings` for all 18 crates; both `pg-test.sh` suites; `cargo fmt --check`; the licence, claims, safefs and logging lints; `make docs-lint`, `workflow-lint`, `secret-scan`; the `render_all` example.

Run and failed: `scripts/check-vet-policy.py`; `config-check.sh` (digest mismatch above).

Not run: workspace-wide `cargo test` and `cargo clippy`, the tests as a non-root user, cargo-deny, cargo-vet, fuzzing, `repro`, `sbom`, `deploy/tests/validate.sh`.
