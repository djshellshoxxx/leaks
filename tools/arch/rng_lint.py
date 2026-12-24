#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""RNG usage lint (ST-008 / ST-013): only the approved randomness source in non-test code.

specs/04 §23.4 and CRYPTO-033: the sole source is getrandom(2) (the getrandom crate, rustix
or libc wrappers, OsRng); "no other RNG crate or constant-seeded generator in trust-path
code". Every crate here is Trust Path. Exceptions are exact lines in rng_allow.toml.

Text-level, not a parser: it does not expand macros, does not see transitive dependencies
and cannot recognise a hand-written generator. Test code (crates/*/tests, crates/*/fuzz,
#[cfg(test)] items and modules) and dev-dependencies are exempt.

  RN001  dependency on an RNG crate other than getrandom
  RN002  RNG API of another generator in non-test code
  RN003  /dev/random or /dev/urandom read in non-test code
  RN004  getrandom backend replaced
  RN005  uuid feature that generates identifiers internally
  RN006  stale or malformed allow entry

Usage: python3 tools/arch/rng_lint.py [--root DIR]
"""
import re
import sys

from archlib import CannotCheck, HERE, cargo_tree, edges, load_cargo, read, run, rustscan

APPROVED_CRATES = frozenset({"getrandom"})
# Known generator crates whose names the pattern below would miss, and the pattern itself.
RNG_CRATES = frozenset({"fastrand", "nanorand", "oorandom", "wyhash", "turborand", "nanoid"})
RNG_NAME = re.compile(r"(^|[-_])(rand|rng|random)($|[-_])|rand($|[-_])|rng($|[-_])|^rand")
UUID_FEATURES = frozenset({"v4", "v7", "fast-rng", "rng", "rng-rand"})

GENERATORS = r"fastrand|nanorand|oorandom|tinyrand|wyrand|rand_chacha|rand_pcg|rand_xoshiro|rand_xorshift|rand_distr"
RAND_ITEMS = r"rng|random\w*|thread_rng|rngs|prelude|distr|distributions|seq|Rng|RngCore|CryptoRng|SeedableRng"
PATTERNS = [(re.compile(p), what) for p, what in (
    (rf"(?<![\w])(?:{GENERATORS})\b\s*(?:::|;|as\b)", "another generator crate"),
    # `rand::` alone may be a local module (candor-sealer has one), so name the items.
    (rf"(?<![\w:>])rand::(?:(?:{RAND_ITEMS})\b|\{{)|(?<![\w>])::rand::|\b(?:extern\s+crate|use)\s+rand\s*(?:;|as\b)",
     "the rand crate"),
    (r"\b(?:thread_rng|ThreadRng|StdRng|SmallRng|StepRng|mock_rng)\b", "another generator"),
    (r"\b(?:SeedableRng|seed_from_u64|(?:ChaCha\d+|Xoshiro\w+|Pcg\w+)Rng)\b", "a seeded generator"),
    (r"\bRandomState\b", "std's hasher keys as a randomness source"),
    (r"\b(?:new_v4|new_v7|now_v7)\b", "an identifier crate's internal randomness"),
)]
DEVICE = re.compile(r"/dev/u?random")
BACKEND = re.compile(r"getrandom_backend|__getrandom(?:_v\d+)?_custom|register_custom_getrandom")


def test_line_numbers(code, regions):
    out = set()
    for a, b in regions:
        out.update(range(code.count("\n", 0, a) + 1, code.count("\n", 0, b) + 2))
    return out


def production_lines(stripped, test_files):
    """(path, line number, stripped line) of every line not compiled only for tests."""
    for path, code in stripped.items():
        if path in test_files:
            continue
        tests = test_line_numbers(code, rustscan.test_regions(code)[0])
        for number, line in enumerate(code.split("\n"), 1):
            if number not in tests:
                yield path, number, line.strip()


def device_reads(text, code):
    """Line numbers of non-comment string literals that name a random device."""
    tests = test_line_numbers(code, rustscan.test_regions(code)[0])
    for m in rustscan.RUST_TOKEN_RE.finditer(text):
        if m.lastgroup in ("string", "raw") and DEVICE.search(m.group(0)):
            number = text.count("\n", 0, m.start()) + 1
            # Stripping keeps line breaks, so literal and code line numbers agree.
            if number not in tests:
                yield number


def load_allow(path):
    data = cargo_tree.load_toml(path.parent, path.name)
    if data.get("schema") != 1:
        raise CannotCheck(f"{path.name}: schema must be 1")
    deps, lines, bad = {}, {}, []
    for entry in data.get("allow", []):
        file, reason = entry.get("path"), entry.get("reason")
        dep, text = entry.get("dependency"), entry.get("line")
        table, key = (deps, (file, dep)) if dep else (lines, (file, text))
        if not file or not reason or bool(dep) == bool(text) or key in table:
            bad.append(("RN006", f"allow entry needs path, reason and one of dependency/line, once: {entry}"))
        else:
            table[key] = reason
    return deps, lines, bad


def check_manifests(cargo, allow, used, errors):
    for rel in sorted(cargo.crates):
        where = f"{rel}/Cargo.toml"
        for edge in edges(cargo, rel):
            name = edge.package
            if edge.kind == "dev-dependencies":
                continue
            if edge.target is None and name not in APPROVED_CRATES \
                    and (name in RNG_CRATES or RNG_NAME.search(name)):
                if (where, name) in allow:
                    used.add((where, name))
                else:
                    errors.append(("RN001", f"{where}: {edge.kind} on RNG crate '{name}'"))
            if name == "uuid" and UUID_FEATURES & set(edge.spec.get("features", [])):
                errors.append(("RN005", f"{where}: uuid features "
                                        f"{sorted(UUID_FEATURES & set(edge.spec['features']))} outside dev-dependencies"))


def check(root, allow_path=None):
    allow_deps, allow_lines, errors = load_allow(allow_path or HERE / "rng_allow.toml")
    cargo = load_cargo(root)
    used_deps, used_lines, notes = set(), set(), []
    check_manifests(cargo, allow_deps, used_deps, errors)

    sources = {}
    for f in cargo.tree:
        parts = f.split("/")
        if len(parts) > 2 and parts[0] == "crates" and f.endswith(".rs") and parts[2] not in ("tests", "fuzz"):
            sources[f] = read(root / f)
    if not sources:
        raise CannotCheck("no Rust sources under crates/")

    stripped = {path: rustscan.strip_rust(text) for path, text in sources.items()}
    test_files = rustscan.test_only_files(stripped)
    for path, number, line in production_lines(stripped, test_files):
        what = next((what for pattern, what in PATTERNS if pattern.search(line)), None)
        if BACKEND.search(line):
            errors.append(("RN004", f"{path}:{number}: getrandom backend replaced"))
        if what is None:
            continue
        key = (path, line)
        if key in allow_lines and key not in used_lines:  # one entry excuses one line
            used_lines.add(key)
        else:
            errors.append(("RN002", f"{path}:{number}: {what}: {line[:120]}"))
    for path, text in sources.items():
        if path not in test_files:
            errors += [("RN003", f"{path}:{n}: reads a random device") for n in device_reads(text, stripped[path])]

    for f in cargo.tree:
        build_input = cargo_tree.CONFIG_FILE.fullmatch(f) or f.endswith("Cargo.toml")
        if build_input and BACKEND.search(read(root / f)):
            errors.append(("RN004", f"{f}: getrandom backend replaced"))

    for table, used in ((allow_deps, used_deps), (allow_lines, used_lines)):
        for key, reason in table.items():
            if key in used:
                notes.append(f"ALLOWED {key[0]}: {key[1]} ({reason})")
            else:
                errors.append(("RN006", f"stale allow entry {key}; remove it"))
    return errors, notes, f"{len(cargo.crates)} crates, {len(sources)} source files, {len(used_deps | used_lines)} allowed"


if __name__ == "__main__":
    sys.exit(run("rng_lint", check, sys.argv[1:]))
