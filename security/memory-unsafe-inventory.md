<!-- SPDX-License-Identifier: CC-BY-SA-4.0 -->
# Memory-unsafe component inventory (27 §9; SDL-043)

Status: engineering draft. Owners are roles; none of them is staffed yet.
Last reviewed: 2026-12-24. Next review due: 2027-06-24 (every 6 months).

## 1. Components written in C or C++ (27 §9 table)

| Component | Where | Isolation | Exit plan | Owner (role) | State in this repository |
|---|---|---|---|---|---|
| C-tor daemon | C-05 | own user, systemd sandbox, no access to intake data | Arti onion services once ready (ADR-001) | Trust-Path Maintainer | configured in `deploy/intake/torrc` and `deploy/intake/systemd/` |
| PostgreSQL | C-08, C-12 | separate roles; ciphertext and minimal records only | none (accepted) | Trust-Path Maintainer | schemas in `crates/candor-intake-store/migrations/` and `crates/candor-case-db/migrations/` |
| Linux kernel, glibc, systemd | all hosts | hardened Debian baseline | none (accepted) | Release owner | `deploy/intake/` |
| AWS-LC (CANDOR-FIPS-1) | C-11 FIPS build | used only through candor-core | track validated Rust modules | Crypto Reviewer | not present: no FIPS build, nothing in `Cargo.lock` |
| Document parsers | C-17 only | disposable VM without network (ADR-012) | none (containment is the control) | Trust-Path Maintainer | not built |
| WebView engine | C-15 | isolation pattern, no remote content; holds no keys (see `rule-of-2.toml`) | none (accepted) | Trust-Path Maintainer | not built |

## 2. Native code and `-sys` crates in Cargo.lock

The lint `security/lints/classification_lint.py` fails when a lock entry that
builds C code, or whose name ends in `-sys`, is missing from this section.

| Crate | In the Linux x86_64 build graph | Notes | Exit plan |
|---|---|---|---|
| `blake3` 1.8.2 | yes, via candor-core and candor-safefs | `build.rs` uses `cc` to compile C and assembly SIMD (`default-features = false` does not set `pure`). Compression routines only, no parser. Processes attacker-chosen bytes when hashing evidence, including in the sealer, which holds source private keys (`rule-of-2.toml` open issue). | Decide with a Crypto Reviewer whether to enable the `pure` feature. |
| `libz-rs-sys` 0.5.5 | yes, via candor-safefs | Rust (zlib-rs) behind a C-style ABI; no C is compiled. Decompresses hostile archives. | none needed |
| `linux-raw-sys` 0.11.0 | yes, via rustix | generated kernel ABI definitions | none |
| `libsqlite3-sys` 0.37.0 | no (optional dependency of sqlx that is not enabled) | must stay disabled: it would compile or link C | keep feature off |
| `js-sys` 0.3.106 | no (wasm targets only) | not a supported target | none |
| `windows-sys` 0.59.0 and 0.61.2 | no (Windows only) | not a supported server target | none |

The C compiler driver `cc` 1.5.1 is itself a build dependency (used by blake3 only).

## 3. Rust dependencies that contain `unsafe`

Rough figure: number of source lines containing the word `unsafe` in the vendored
crate at the locked version. This is a text count, **not** `cargo geiger`
(which is not part of CI yet), so it over-counts comments and unused targets.

| Crate | Lines | Why it matters |
|---|---|---|
| rustix | 1648 | system calls in safefs, store, web, sealer, memlock, desk keystore |
| linux-raw-sys | 6201 | ABI constants and structs |
| tokio | 835 | async runtime in every service |
| libc | 675 | FFI declarations |
| zerocopy / zerovec / hashbrown | 544 / 248 / 491 | data structure internals |
| zlib-rs | 406 | decompression of hostile input |
| memchr | 340 | used by parsers |
| socket2 / mio | 242 / 175 | sockets |
| bytes / smallvec | 151 / 83 | buffers |
| blake3 | 144 | Rust side of the SIMD dispatch |
| parking_lot_core | 146 | locks |
| chacha20 / poly1305 / sha2 0.11 | 66 / 50 / 53 | crypto SIMD backends |
| curve25519-dalek | 38 | SIMD backends |
| landlock | 38 | sandbox system calls |

An increase for a T0/T1 crate needs Security Lead approval (27 §12.1). That rule
cannot be enforced until a geiger baseline exists.

`httparse` 1.10.1 parses the first bytes of every source request
(`crates/candor-intake-web/src/http.rs`); its vet exemption expires 2027-03-30.

## 4. First-party `unsafe`

Only `candor-memlock` (`security/unsafe-allowlist.toml`): two blocks in
`crates/candor-memlock/src/sys.rs`.
