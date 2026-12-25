<!-- SPDX-License-Identifier: CC-BY-SA-4.0 -->
# tools/arch

Three offline lints (RM0-09, ST-007, ST-008/ST-013). Python 3 standard library; exit code 0 clean, 1 violations, 2 could not check.
None of them is wired into CI or the Makefile yet.

```sh
python3 tools/arch/arch_lint.py                          # dependency direction, trust tiers
python3 tools/arch/rng_lint.py                           # randomness source
CARGO_BUILD_JOBS=2 python3 tools/arch/lint_fixtures.py   # needs cargo and the pinned clippy
CARGO_BUILD_JOBS=2 python3 -m unittest discover -s tools/arch
```

## arch_lint.py

Checks path dependencies between `crates/*` against the layers of 06 §5, the tiers of `security/classification.toml` (27 §4, read only) and the process boundaries of 06 §6-§7.
`arch.toml` assigns each crate a layer and says where the assignment comes from; those marked "judgement" are not placed by the specs and need a maintainer's confirmation.
AR006 and AR007 follow the whole shipped dependency closure of a crate, built with all its features and with features unified along those paths.
Unification caused by building several workspace members in one cargo invocation is not modelled.
A `[[deviation]]` there needs `accepted_by` (the maintainer who decided), is printed on every run and fails once it excuses nothing. None is recorded.
One violation is open, so the lint exits 1 on the current tree: `candor-intake-web` enables the default `server` feature of `candor-intake-store`.
T0 code linking T1 code is printed as a note only, because no spec rule forbids it.

Not covered: external dependencies (for example "only candor-core calls crypto primitives", 04 §23.5), runtime behaviour, and the service rules of 06 §6 that are not about linking.

## rng_lint.py

Enforces 04 §23.4 and CRYPTO-033: `getrandom(2)` is the only source in non-test code. `rng_allow.toml` holds the one exception, the deterministic dummy-slot expansion of 04 §13.2.
27 §12.5 and IMPL-00 §4.7 are stricter (everything through `candor_core`); this lint does not enforce that, and several crates call `getrandom` directly.
It reads text, not a syntax tree: no macro expansion, no transitive dependencies, no detection of hand-written or time-seeded generators.
RNG crates are recognised by a name pattern and a short list, not by what they do.
Spaces and line breaks around `::`, and `use` declarations split over lines, are joined before matching, and an allow entry names the joined line.
Still missed: an API reached through an alias or a re-export (`use libc as c;`), C library generators other than `RAND_bytes` and its variants (`libc::rand`, `arc4random`), and `rand` inside a nested `use` group.
A device path is found in one literal or in the literals of one `concat!`; one built at run time (`join`, `format!`, a byte array, escapes) or through a renamed `concat!` is not.
Files pulled in with `include!`, `#[path]` or a manifest target path are scanned as production code; a target that cannot be resolved, or `include` imported under another name, is exit 2.
A shipped path dependency that is not a `crates/*` crate (outside the directory, or a fuzz crate) is RN007, because its sources are not scanned.
`[patch]`, `[replace]`, cargo-config `paths` and workspace members outside `crates/*` are not looked at here; `tools/license_boundary_lint.py` reports them.
A replaced `getrandom` backend is looked for in manifests, cargo config, make, shell and CI files of the tree, not in the environment of whoever builds.
It is not the vendored Semgrep rule set of ST-008, which is not built.

## lint_fixtures.py

Seeds one violation per entry of `[workspace.lints]` and per `std` ban of `clippy.toml` in a temporary copy of the workspace configuration, and requires clippy to report it.
The "warn" levels and the `clippy.toml` bans are errors only under `-D warnings`, which the Makefile and CI pass.
Bans on other crates' paths are listed as not proven. `#[allow]` can still override a "deny" lint; `security/lints/classification_lint.py` checks that.
The run gets an empty `CARGO_ENCODED_RUSTFLAGS`, its own `CARGO_HOME` and no other `CARGO_*`, `RUSTC*` or `CLIPPY_*` variable; a `.cargo/config` above the temporary directory is exit 2.
It proves what is configured, not that the configuration meets IMPL-00 §4.2 (it does not yet; see `security/README.md`).
