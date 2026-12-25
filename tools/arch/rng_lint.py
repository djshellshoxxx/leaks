#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""RNG usage lint (ST-008 / ST-013): only the approved randomness source in non-test code.

specs/04 §23.4 and CRYPTO-033: the sole source is getrandom(2) (the getrandom crate, rustix
or libc wrappers, OsRng); "no other RNG crate or constant-seeded generator in trust-path
code". Every crate here is Trust Path. Exceptions are exact lines in rng_allow.toml.

Text-level, not a parser: it does not expand macros, does not see transitive dependencies
and cannot recognise a hand-written generator. Spaces and line breaks around `::` and `use`
declarations split over lines are joined before matching. Test code (crates/*/tests, crates/*/fuzz,
#[cfg(test)] items and modules) and dev-dependencies are exempt. A file that production code
pulls in with `include!`, `#[path]` or a manifest target path is production code wherever it
lies; a target that cannot be resolved, or `include` imported under another name, is exit 2.

  RN001  dependency on an RNG crate other than getrandom
  RN002  RNG API of another generator in non-test code
  RN003  /dev/random or /dev/urandom read in non-test code
  RN004  getrandom backend replaced
  RN005  uuid feature that generates identifiers internally
  RN006  stale or malformed allow entry
  RN007  shipped path dependency on something other than a scanned crates/* crate

Usage: python3 tools/arch/rng_lint.py [--root DIR]
"""
import posixpath
import re
import sys

from archlib import CannotCheck, HERE, cargo_tree, edges, load_cargo, read, run, rustscan

APPROVED_CRATES = frozenset({"getrandom"})
# Known generator crates whose names the pattern below would miss, and the pattern itself.
RNG_CRATES = frozenset({"fastrand", "nanorand", "oorandom", "wyhash", "turborand", "nanoid", "urandom",
                        "xorshift", "xoshiro", "mt19937", "ring"})
RNG_NAME = re.compile(r"(^|[-_])(rand|rng|random)($|[-_])|rand($|[-_])|rng($|[-_])|^rand")
# Generator names that stay recognisable inside a longer crate name (xorshift-rs, xoshiro256).
GENERATOR_NAME = re.compile(r"(^|[-_])(fastrand|nanorand|oorandom|tinyrand|wyrand|wyhash|turborand|nanoid|urandom"
                            r"|xorshift|xoshiro|mt19937)(\d+\w*)?($|[-_])")
UUID_FEATURES = frozenset({"v4", "v7", "fast-rng", "rng", "rng-rand"})

GENERATORS = r"fastrand|nanorand|oorandom|tinyrand|wyrand|rand_chacha|rand_pcg|rand_xoshiro|rand_xorshift|rand_distr|urandom|xorshift|xoshiro|mt19937"
RAND_ITEMS = r"rng|random\w*|thread_rng|rngs|prelude|distr|distributions|seq|Rng|RngCore|CryptoRng|SeedableRng"
PATTERNS = [(re.compile(p), what) for p, what in (
    (rf"(?<![\w])(?:{GENERATORS})\b\s*(?:::|;|as\b)", "another generator crate"),
    # `rand::` alone may be a local module (candor-sealer has one), so name the items.
    (rf"(?<![\w:>])rand::(?:(?:{RAND_ITEMS})\b|\{{)|(?<![\w>])::rand::|\b(?:extern\s+crate|use)\s+(?:::)?rand\s*(?:;|as\b)"
     r"|\buse\s+(?:::)?\{[^{};]*?(?<![\w:])(?:::)?rand\s*(?:[,}]|as\b)",
     "the rand crate"),
    (r"\b(?:openssl|ring|boring|aws_lc_rs)::(?:rand\b|\{[^}]*\brand\b)|\brand(?:_priv)?_bytes\b|\bRAND_(?:priv_|pseudo_)?bytes(?:_ex)?\b",
     "another library's randomness API"),
    (r"\b(?:thread_rng|ThreadRng|StdRng|SmallRng|StepRng|mock_rng)\b", "another generator"),
    (r"\b(?:SeedableRng|seed_from_u64|(?:ChaCha\d+|Xoshiro\w+|Pcg\w+)Rng)\b", "a seeded generator"),
    (r"\bRandomState\b", "std's hasher keys as a randomness source"),
    (r"\b(?:new_v4|new_v7|now_v7)\b", "an identifier crate's internal randomness"),
)]
# In a crate with no `mod rand` of its own, every `rand::` path is the rand crate.
ANY_RAND = re.compile(r"(?<![\w:>])rand::")
LOCAL_RAND = re.compile(r"\bmod\s+(?:r#)?rand\b")
DEVICE = re.compile(r"/dev/u?random")
BACKEND = re.compile(r"getrandom_backend|__getrandom(?:_v\d+)?_custom|register_custom_getrandom")
CONCAT = re.compile(r"\bconcat\s*!\s*[(\[{]")
INCLUDE_ALIAS = re.compile(r"\buse\b[^;]*\binclude\s+as\b")
# A `use` declaration still waiting for its `;`.
OPEN_USE = re.compile(r"(?:^|[;{}\]]\s*)(?:pub(?:\s*\([^)]*\))?\s+)?use\b(?!\s*<)[^;]*$")
# A `::` goes on with a path only after a name or a generic-closing `>`. After a keyword, a
# lifetime, an arrow, a shift or a comparison it starts one, and the space there is kept:
# the patterns tell a leading `::rand` from `x::rand` by what stands before it.
KEYWORDS = "use|as|in|return|dyn|impl|where|match|if|else|break|yield|for|mut|ref|move|while|let|pub"
PATH_GOES_ON = re.compile(rf"((?<![\w'])(?!(?:{KEYWORDS})\b)\w+|(?<![-=>\s])>)\s+::")
# The same roots written without the space.
UNSPACED_ROOT = re.compile(rf"(\b(?:{KEYWORDS})|=>|->|>>)::")


# A string literal argument of include! or of `path =`.
LITERAL = r'''(?:"([^"\\\n]*)"|r(?P<h>#*)"([^\n]*?)"(?P=h))'''
INCLUDE_ARG = re.compile(r"include\s*!\s*[(\[{]\s*" + LITERAL + r"\s*,?\s*[)\]}]")
PATH_ARG = re.compile(r"\s*" + LITERAL)
MOD_ITEM = re.compile(r"\s*(?:pub(?:\s*\([^)]*\))?\s+)?mod\s+(?:r#)?\w+\s*;")


def mask(text):
    """(`text` with comments and literals blanked, same length and line breaks,
    spans of the string and character literals)."""
    out, strings, pos = [], [], 0
    while m := rustscan.RUST_TOKEN_RE.search(text, pos):
        end = m.end()
        if m.lastgroup == "block":
            depth = 1
            while depth:
                edge = re.compile(r"/\*|\*/").search(text, end)
                if edge is None:
                    end = len(text)
                    break
                depth += 1 if edge.group() == "/*" else -1
                end = edge.end()
        elif m.lastgroup in ("string", "raw", "char"):
            strings.append((m.start(), end))
        out += [text[pos:m.start()], re.sub(r"[^\n]", " ", text[m.start():end])]
        pos = end
    out.append(text[pos:])
    return "".join(out), strings


def without_tests(code):
    """`code` (no comments or literals) with every test-only item blanked."""
    live = list(code)
    for a, b in rustscan.test_regions(code)[0]:
        live[a:b] = re.sub(r"[^\n]", " ", code[a:b])
    return "".join(live)


def logical_lines(code):
    """(first line number, text) of `code`, with a path split around `::` and a `use`
    declaration split over lines joined, and the spaces inside a path around `::` removed."""
    def tidy(text):
        text = PATH_GOES_ON.sub(r"\1::", re.sub(r"::\s*", "::", text))
        return UNSPACED_ROOT.sub(r"\1 ::", text)

    start, text = 0, ""
    for number, line in enumerate(code.split("\n"), 1):
        line = line.strip()
        if not line:
            continue
        if text and (OPEN_USE.search(text) or text.endswith("::")
                     or line.startswith("::") and (text[-1].isalnum() or text[-1] in "_>")):
            text = f"{text} {line}"
            continue
        if text:
            yield start, tidy(text)
        start, text = number, line
    if text:
        yield start, tidy(text)


def production_lines(stripped, test_files):
    """(path, line number, logical line) of the code, test-only items blanked."""
    for path, code in stripped.items():
        if path in test_files:
            continue
        for number, line in logical_lines(without_tests(code)):
            yield path, number, line


def concatenations(text, code, literals):
    """(offset, joined literal arguments) of each concat! in `code`."""
    for m in CONCAT.finditer(code):
        opening = code[m.end() - 1]
        end = rustscan._closing(code, m.end() - 1, opening, {"(": ")", "[": "]", "{": "}"}[opening])
        parts = [re.sub(r"""^[^"']*["']|["']#*$""", "", text[a:b]) for a, b in literals if m.start() <= a < end]
        yield m.start(), "".join(parts)


def device_reads(text):
    """Line numbers of string literals and concat! calls outside tests and comments that
    name a random device."""
    code, literals = mask(text)
    tests = rustscan.test_regions(code)[0]
    named = [(a, text[a:b]) for a, b in literals]
    for at, value in [*named, *concatenations(text, code, literals)]:
        if DEVICE.search(value) and not any(x <= at < y for x, y in tests):
            yield text.count("\n", 0, at) + 1


def path_attributes(path, code, text):
    """(attribute start, end of its `mod name;`, offset of the literal, conditional) of each
    #[path] in `code`."""
    attrs = rustscan.attributes(code)
    for i, (start, end, inner, compact) in enumerate(attrs):
        found = re.search(r"\bpath\s*=", code[start:end])
        if not found or not compact.startswith(("#[path=", "#![path=", "#[cfg_attr(", "#![cfg_attr(")):
            continue
        after = end
        for next_start, next_end, _, _ in attrs[i + 1:]:
            if code[after:next_start].strip():
                break
            after = next_end
        item = MOD_ITEM.match(code, after)
        # Inside a block or on an inline module the base directory differs.
        if inner or code.count("{", 0, start) != code.count("}", 0, start) or not item:
            raise CannotCheck(f"{path}:{text.count(chr(10), 0, start) + 1}: #[path] this lint cannot resolve")
        yield start, item.end(), start + found.end(), compact.startswith("#[cfg_attr(")


def redirects(path, text):
    """Repo-relative files that production code of `path` pulls in with include! or #[path]."""
    code = without_tests(mask(text)[0])

    def resolve(match, at):
        where = f"{path}:{text.count(chr(10), 0, at) + 1}"
        if match is None:
            raise CannotCheck(f"{where}: include!/#[path] target is not a plain string literal")
        literal = match.group(1) if match.group(1) is not None else match.group(3)
        target = cargo_tree._join(posixpath.dirname(path), literal)
        if target.startswith(("..", "/")):
            raise CannotCheck(f"{where}: '{literal}' leaves the repository")
        return target

    if alias := INCLUDE_ALIAS.search(code):
        line = text.count("\n", 0, alias.end()) + 1
        raise CannotCheck(f"{path}:{line}: include! imported under another name cannot be followed")
    for m in re.finditer(r"\binclude\s*!", code):
        yield resolve(INCLUDE_ARG.match(text, m.start()), m.start())
    for start, _, literal, _ in path_attributes(path, code, text):
        yield resolve(PATH_ARG.match(text, literal), start)


def child_modules(root, path, text):
    """Files of the `mod name;` items of a file outside the usual source set."""
    stem = posixpath.splitext(path)[0]
    code = without_tests(mask(text)[0])
    conditional = set()  # a cfg_attr path may leave the default file in use
    for start, end, _, optional in list(path_attributes(path, code, text)):
        if optional:
            conditional.update(rustscan.MOD_DECL_RE.findall(code[start:end]))
        code = code[:start] + " " * (end - start) + code[end:]
    for name in [*rustscan.MOD_DECL_RE.findall(code), *sorted(conditional)]:
        found = [c for base in (posixpath.dirname(path), stem)
                 for c in (posixpath.join(base, f"{name}.rs"), posixpath.join(base, name, "mod.rs"))
                 if (root / c).is_file()]
        if not found and name not in conditional:
            raise CannotCheck(f"{path}: no file found for `mod {name};`")
        yield from found


def target_paths(cargo):
    """Source files that a manifest names for a shipped target or a build script."""
    for rel, crate in cargo.crates.items():
        toml = crate["toml"]
        build = toml.get("package", {}).get("build")
        named = [toml.get("lib", {}).get("path"), *(t.get("path") for t in toml.get("bin", [])),
                 *(build if isinstance(build, list) else [build])]
        yield from (cargo_tree._join(rel, p) for p in named if isinstance(p, str))


def production_sources(root, cargo):
    """({path: text} of every Rust file to read, the set of those that are test-only)."""
    usual = set()
    for f in cargo.tree:
        parts = f.split("/")
        if len(parts) > 2 and parts[0] == "crates" and f.endswith(".rs") and parts[2] not in ("tests", "fuzz"):
            usual.add(f)
    if not usual:
        raise CannotCheck("no Rust sources under crates/")
    sources = {f: read(root / f) for f in sorted(usual)}
    pulled = set(target_paths(cargo))
    while True:
        for f in sorted(pulled - set(sources)):
            sources[f] = read(root / f)
        stripped = {path: rustscan.strip_rust(text) for path, text in sources.items()}
        test_files = rustscan.test_only_files(stripped) - pulled
        more = set()
        for path, text in sources.items():
            if path not in test_files:
                more.update(redirects(path, text))
                # Outside src/ (a build script, a manifest target) a child module can lie
                # where the usual set does not look.
                if path not in usual or path.split("/")[2] != "src":
                    more.update(child_modules(root, path, text))
        if more <= pulled:
            return sources, stripped, test_files
        pulled |= more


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


def is_build_input(path):
    """A file of the tree that can hand flags to rustc: manifests, cargo config, make,
    shell and CI files."""
    parts = path.split("/")
    name = parts[-1]
    if name.endswith(".md"):
        return False
    return (cargo_tree.CONFIG_FILE.fullmatch(path) is not None or name in ("Makefile", "makefile", "GNUmakefile")
            or name.startswith(("Dockerfile", "Containerfile"))
            or name.endswith((".mk", ".sh", ".yml", ".yaml", ".toml", ".env"))
            or parts[0] in (".github", "scripts"))


def check_manifests(cargo, allow, used, errors):
    for rel in sorted(cargo.crates):
        where = f"{rel}/Cargo.toml"
        uuid_keys = set()
        for edge in edges(cargo, rel):
            name = edge.package
            if edge.kind == "dev-dependencies":
                continue
            if edge.target is not None and edge.target not in cargo.crates:
                errors.append(("RN007", f"{where}: {edge.kind} path '{edge.target}' of '{edge.name}' "
                                        "is not a scanned crates/* crate"))
            if edge.target is None and name not in APPROVED_CRATES \
                    and (name in RNG_CRATES or RNG_NAME.search(name) or GENERATOR_NAME.search(name)):
                if (where, name) in allow:
                    used.add((where, name))
                else:
                    errors.append(("RN001", f"{where}: {edge.kind} on RNG crate '{name}'"))
            if name == "uuid":
                uuid_keys.add(edge.name)
            if name == "uuid" and UUID_FEATURES & set(edge.spec.get("features", [])):
                errors.append(("RN005", f"{where}: uuid features "
                                        f"{sorted(UUID_FEATURES & set(edge.spec['features']))} outside dev-dependencies"))
        for feature, values in cargo.crates[rel]["toml"].get("features", {}).items():
            for value in values:
                dep, _, inner = value.partition("/")
                if dep.removesuffix("?") in uuid_keys and inner in UUID_FEATURES:
                    errors.append(("RN005", f"{where}: feature '{feature}' enables {value}"))


def check(root, allow_path=None):
    allow_deps, allow_lines, errors = load_allow(allow_path or HERE / "rng_allow.toml")
    cargo = load_cargo(root)
    used_deps, used_lines, notes = set(), set(), []
    check_manifests(cargo, allow_deps, used_deps, errors)

    sources, stripped, test_files = production_sources(root, cargo)
    local_rand = {"/".join(path.split("/")[:2]) for path, _, line in production_lines(stripped, test_files)
                  if LOCAL_RAND.search(line)}
    for path, number, line in production_lines(stripped, test_files):
        what = next((what for pattern, what in PATTERNS if pattern.search(line)), None)
        if what is None and ANY_RAND.search(line) and "/".join(path.split("/")[:2]) not in local_rand:
            what = "the rand crate"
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
            errors += [("RN003", f"{path}:{n}: reads a random device") for n in device_reads(text)]

    for f in cargo.tree:
        if is_build_input(f) and BACKEND.search(read(root / f)):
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
