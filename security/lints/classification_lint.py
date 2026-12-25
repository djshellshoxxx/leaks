#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Classification completeness and related repository policy (ST-004 family).

Checks, against the files of one repository:
  CL001 file matches no rule in security/classification.toml
  CL002 malformed rule (tier, duplicate, catch-all, missing field)
  CL003 crate under crates/ without its own "crates/<name>/" rule
  CL004 nested rule lowers the tier of the rule around it
  CL005 rule that matches no file
  CL006 T2 crate depends on a T0 candor crate (SDL-004)
  CL007 path classified below its 27 §4 minimum tier
  US001 bad unsafe allow-list entry
  US002 `unsafe` code in a crate that is not allow-listed
  US003 crate that neither inherits nor declares forbid(unsafe_code)
  LW001 crate-local clippy or cargo configuration file, or a root
        .cargo/config.toml with anything but --remap-path-prefix flags
  LW002 crate that does not inherit [workspace.lints]
  LW003 allow-listed crate with lints weaker than the workspace
  LW004 a lint table, or a module-wide (or wider) attribute in non-test code,
        that allows a lint of the deny set
  LW005 [workspace.lints] below the floor in floor.py
  LW006 root clippy.toml missing or without a required ban
  R2001 component with all three Rule-of-2 properties (IMP-STD-024)
  R2002 crate missing from rule-of-2.toml, or bad component entry
  R2003 untrusted-input, high-privilege component linking C or assembly
        without a recorded open_issue
  MU001 lock entry with native code missing from the inventory (27 §9)
  PT001 crypto dependency or version missing from proof-tcb.toml (SL-R-004)

Exit status: 0 clean, 1 findings, 2 the lint could not run.
This is a text-level check: it does not prove that no unsafe code is linked, and
it does not replace review. Its floors are in floor.py.
"""

from __future__ import annotations

import argparse
import posixpath
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import LintError, read_source, read_text, read_toml, repo_files, run_fixtures  # noqa: E402
from floor import (  # noqa: E402
    BAN_ALLOW_SITES,
    CLIPPY_FLOOR,
    DENY_SET,
    OPTIONAL_RULES,
    RENAMED_LINTS,
    WORKSPACE_FLOOR,
    min_tier,
)
from rustscan import REDIRECT_RE, attributes, strip_rust, test_only_files, test_regions  # noqa: E402

TIERS = {"T0": 0, "T1": 1, "T2": 2}
LEVELS = {"allow": 0, "warn": 1, "deny": 2, "forbid": 3}
UNSAFE_RE = re.compile(r"\bunsafe\b\s*(\{|\(|fn\b|impl\b|extern\b|trait\b)")
FORBID_RE = re.compile(r"^#!\[forbid\([^\]]*\bunsafe_code\b[^\]]*\)\]", re.M)
LOCAL_CONFIG_RE = re.compile(r"(^|/)(\.?clippy\.toml|\.cargo/config(\.toml)?)$")
ROOT_CARGO_CONFIG = ".cargo/config.toml"
REMAP_FLAG = "--remap-path-prefix"
NOT_PRODUCTION_DIRS = ("tests/", "benches/", "fuzz/", "examples/")
WIDE_ITEM_RE = re.compile(r"\s*(pub\b(\s*\([^)]*\))?\s*)?(unsafe\b\s*)?(mod|impl|trait|extern)\b")
NATIVE_BUILD_DEPS = {"cc", "cmake", "bindgen", "pkg-config", "vcpkg"}


class Rules:
    def __init__(self, data: dict, findings: list):
        self.rules: dict[str, str] = {}
        for rule in data.get("rule", []):
            path, tier = rule.get("path"), rule.get("tier")
            if not isinstance(path, str) or tier not in TIERS or not rule.get("reason"):
                findings.append(("CL002", f"rule needs path, tier T0/T1/T2 and reason: {path!r}"))
                continue
            if path in ("", "/", "./", "crates/", "crates") or path.startswith(("/", "./")) or "*" in path:
                findings.append(("CL002", f"catch-all or malformed path: {path!r}"))
                continue
            if path in self.rules:
                findings.append(("CL002", f"duplicate rule: {path}"))
                continue
            self.rules[path] = tier

    def match(self, name: str) -> str | None:
        """Longest matching rule path for a file."""
        best = None
        for path in self.rules:
            hit = name.startswith(path) if path.endswith("/") else name == path
            if hit and (best is None or len(path) > len(best)):
                best = path
        return best


def check_classification(files: list[str], rules: Rules, findings: list) -> None:
    used = set()
    for name in files:
        rule = rules.match(name)
        if rule is None:
            findings.append(("CL001", f"unclassified file: {name}"))
        else:
            used.add(rule)
    for path, tier in rules.rules.items():
        matched = any((f.startswith(path) if path.endswith("/") else f == path) for f in files)
        if not matched and path not in OPTIONAL_RULES:
            findings.append(("CL005", f"rule matches no file: {path}"))
        for outer, outer_tier in rules.rules.items():
            if outer != path and outer.endswith("/") and path.startswith(outer) and TIERS[tier] > TIERS[outer_tier]:
                findings.append(("CL004", f"{path} ({tier}) is lower than {outer} ({outer_tier})"))


def check_min_tiers(files: list[str], rules: Rules, findings: list) -> None:
    low: dict[tuple[str, str, str], str] = {}
    for name in files:
        rule, floor = rules.match(name), min_tier(name)
        if rule and floor and TIERS[rules.rules[rule]] > TIERS[floor]:
            low.setdefault((rule, rules.rules[rule], floor), name)
    for (rule, tier, floor), name in low.items():
        findings.append(("CL007", f"{rule} is {tier} but 27 §4 needs at least {floor}, e.g. {name}"))


def level_of(spec) -> str | None:
    return spec.get("level") if isinstance(spec, dict) else spec


def allowed_in_table(lints: dict) -> list[str]:
    """Deny-set lints that a [lints] table sets to allow."""
    hits = []
    for tool, table in lints.items():
        if not isinstance(table, dict):
            continue
        for lint, spec in table.items():
            # rustc reads "-" as "_" in a lint name given on the command line.
            full = lint.replace("-", "_") if tool == "rust" else f"{tool}::{lint.replace('-', '_')}"
            full = RENAMED_LINTS.get(full, full)
            if level_of(spec) == "allow" and full in DENY_SET:
                hits.append(full)
    return hits


def check_workspace_floor(root: Path, files: list[str], workspace: dict, findings: list) -> None:
    for (tool, lint), need in WORKSPACE_FLOOR.items():
        have = level_of(workspace.get(tool, {}).get(lint))
        if LEVELS.get(have, -1) < LEVELS[need]:
            findings.append(("LW005", f"workspace {tool}::{lint} is {have!r}, floor is {need!r}"))
    for lint in allowed_in_table(workspace):
        findings.append(("LW005", f"[workspace.lints] allows {lint}"))

    if "clippy.toml" not in files:
        findings.append(("LW006", "root clippy.toml is missing"))
        return
    config = read_toml(root / "clippy.toml")
    for kind, wanted in CLIPPY_FLOOR.items():
        have = {e.get("path") if isinstance(e, dict) else e for e in config.get(kind, [])}
        if missing := sorted(wanted - have):
            findings.append(("LW006", f"clippy.toml {kind} lacks {len(missing)}: {', '.join(missing[:3])}"))


def cargo_config_ok(config: dict) -> bool:
    """Only --remap-path-prefix flags (IMPL-00 §4.1): anything else in this file
    can switch lints off or change what gets compiled."""
    tables = []
    for key, value in config.items():
        if key == "build":
            tables.append(value)
        elif key == "target" and isinstance(value, dict):
            tables.extend(value.values())
        else:
            return False
    for table in tables:
        if not isinstance(table, dict) or not set(table) <= {"rustflags", "rustdocflags"}:
            return False
        for flags in table.values():
            words = [w for w in flags.split(" ") if w] if isinstance(flags, str) else flags
            if not isinstance(words, list):
                return False
            value_next = False
            for word in words:
                # rustc expands "@file" wherever it stands, also as a flag value.
                # Whitespace and control characters split differently between
                # Cargo, build scripts (CARGO_ENCODED_RUSTFLAGS) and this check.
                if not isinstance(word, str) or word.startswith("@") or not word.isprintable() or " " in word:
                    return False
                if value_next:
                    value_next = False
                    if word.startswith("-") or "=" not in word:
                        return False
                elif word == REMAP_FLAG:
                    value_next = True
                elif not word.startswith(REMAP_FLAG + "="):
                    return False
            if value_next:  # would swallow whatever Cargo passes next
                return False
    return True


def target_paths(manifest: dict) -> list[str]:
    """Custom [lib], [[bin]] and build-script paths, relative to the crate."""
    targets = [manifest.get("lib", {})] + manifest.get("bin", [])
    paths = [t["path"] for t in targets if "path" in t]
    build = manifest.get("package", {}).get("build")
    return paths + ([build] if isinstance(build, str) else [])


def allow_allowed(path: str, lint: str, allow_listed: bool) -> bool:
    if lint == "unsafe_code" and allow_listed:
        return True
    for site, lints in BAN_ALLOW_SITES.items():
        here = path.startswith(site) if site.endswith("/") else path == site
        if here and lint in lints:
            return True
    return False


def is_wide(code: str, attrs: list, index: int) -> bool:
    """Whether an attribute covers a whole crate, module, impl or trait."""
    _start, end, inner, _text = attrs[index]
    if inner:
        return True
    for start, next_end, _, _ in attrs[index + 1 :]:
        if code[end:start].strip():
            break
        end = next_end
    return WIDE_ITEM_RE.match(code, end) is not None


def check_allows(crate: str, sources: dict[str, str], roots: set[str], allow_listed: bool, findings: list) -> None:
    """Module-wide or wider `allow`/`expect` of a deny-set lint in production code.

    An attribute on a single function or statement passes: it is visible in the
    diff it appears in and is left to review."""
    test_files = test_only_files(sources, roots)
    for path, code in sources.items():
        if path in test_files:
            continue
        regions, _ = test_regions(code)
        attrs = attributes(code)
        for index, (start, _end, _inner, attr) in enumerate(attrs):
            if not is_wide(code, attrs, index):
                continue
            if any(a <= start < b for a, b in regions):
                continue
            if re.match(r"#!?\[cfg_attr\((test|all\(test,[^()]*\)),", attr):
                continue
            if not re.search(r"\b(allow|expect)\(", attr):
                continue
            named = {RENAMED_LINTS.get(n, n) for n in re.findall(r"[\w:]+", attr)}
            for lint in DENY_SET:
                if lint in named:
                    if not allow_allowed(path, lint, allow_listed):
                        line = code.count("\n", 0, start) + 1
                        findings.append(("LW004", f"{crate}: {path}:{line} allows {lint}"))


def dependency_names(manifest: dict) -> set[str]:
    names = set()
    tables = [manifest] + list(manifest.get("target", {}).values())
    for table in tables:
        for key in ("dependencies", "build-dependencies"):
            for alias, spec in table.get(key, {}).items():
                names.add(spec.get("package", alias) if isinstance(spec, dict) else alias)
    return names


def redirects(code: str) -> bool:
    """True if stripped source holds #[path] or include! outside test code."""
    live = list(code)
    for a, b in test_regions(code)[0]:
        live[a:b] = " " * (b - a)
    return REDIRECT_RE.search("".join(live)) is not None


def check_crates(root: Path, files: list[str], rules: Rules, findings: list) -> None:
    workspace = read_toml(root / "Cargo.toml").get("workspace", {}).get("lints", {})
    crates = sorted({f.split("/")[1] for f in files if f.startswith("crates/") and f.count("/") >= 2})
    allow = {}
    for entry in read_toml(root / "security/unsafe-allowlist.toml").get("crate", []):
        name = entry.get("name")
        if name not in crates:
            findings.append(("US001", f"allow-listed crate does not exist: {name}"))
        elif not entry.get("reason"):
            findings.append(("US001", f"allow-list entry without reason: {name}"))
        elif rules.rules.get(f"crates/{name}/") != "T0":
            findings.append(("US001", f"allow-listed crate must be T0: {name}"))
        allow[name] = entry

    for name in files:
        # A link (or submodule) lets Cargo read a file this check never saw.
        linked = LOCAL_CONFIG_RE.search(name) and (root / name).is_symlink()
        if linked or posixpath.basename(name) == ".cargo":
            findings.append(("LW001", f"linked lint or cargo configuration: {name}"))
        elif name == ROOT_CARGO_CONFIG:
            if not cargo_config_ok(read_toml(root / name)):
                findings.append(("LW001", f"{name} may only carry {REMAP_FLAG} flags"))
        elif LOCAL_CONFIG_RE.search(name) and name != "clippy.toml":
            findings.append(("LW001", f"local lint or cargo configuration: {name}"))
    check_workspace_floor(root, files, workspace, findings)

    forbid_all = workspace.get("rust", {}).get("unsafe_code") == "forbid"
    t0 = {c for c in crates if rules.rules.get(f"crates/{c}/") == "T0"}
    for crate in crates:
        prefix = f"crates/{crate}/"
        tier = rules.rules.get(prefix)
        if tier is None:
            findings.append(("CL003", f"crate has no explicit rule: {prefix}"))
        if prefix + "Cargo.toml" not in files:
            findings.append(("LW002", f"crate without Cargo.toml: {crate}"))
            continue
        manifest = read_toml(root / prefix / "Cargo.toml")
        if tier == "T2":
            for dep in sorted(dependency_names(manifest) & t0):
                findings.append(("CL006", f"T2 crate {crate} depends on T0 crate {dep}"))
        lints = manifest.get("lints", {})
        inherits = lints.get("workspace") is True
        for lint in allowed_in_table(lints):
            findings.append(("LW004", f"{crate}: Cargo.toml allows {lint}"))
        custom = []
        for target in target_paths(manifest):
            path = posixpath.normpath(prefix + target)
            if path.startswith(prefix) and path in files:
                custom.append(path)
            else:
                findings.append(("LW004", f"{crate}: target path is outside the crate or missing: {target}"))
        roots = [
            f
            for f in files
            if f in (prefix + "src/lib.rs", prefix + "src/main.rs", prefix + "build.rs")
            or (f.startswith(prefix + "src/bin/") and f.endswith(".rs"))
            or f in custom
        ]
        stripped = {
            f: strip_rust(read_source(root / f))
            for f in files
            if f.startswith(prefix) and (f.endswith(".rs") or f in custom)
        }
        # A manifest target in such a directory makes it production: its modules lie there too.
        skipped = tuple(prefix + d for d in NOT_PRODUCTION_DIRS if not any(c.startswith(prefix + d) for c in custom))
        production = {f: code for f, code in stripped.items() if not f.startswith(skipped)}
        # #[path] or include! in production code can pull any of those files in: then skip none.
        if any(redirects(code) for code in production.values()):
            production = stripped
        check_allows(crate, production, set(custom), crate in allow, findings)

        if crate in allow:
            for tool, table in workspace.items():
                for lint, level in table.items():
                    have = lints.get(tool, {}).get(lint)
                    have = have.get("level") if isinstance(have, dict) else have
                    need = "deny" if (tool, lint) == ("rust", "unsafe_code") else level
                    need = need.get("level") if isinstance(need, dict) else need
                    if need != "allow" and LEVELS.get(have, -1) < LEVELS[need] and not inherits:
                        findings.append(("LW003", f"{crate}: {tool}::{lint} is {have!r}, needs {need!r}"))
            continue

        if not inherits:
            findings.append(("LW002", f"{crate} does not set [lints] workspace = true"))
        for f, code in stripped.items():
            m = UNSAFE_RE.search(code)
            if m:
                line = code.count("\n", 0, m.start()) + 1
                findings.append(("US002", f"unsafe code outside the allow-list: {f}:{line}"))
        if not (inherits and forbid_all):
            if not roots or not all(FORBID_RE.search(stripped[f]) for f in roots):
                findings.append(("US003", f"{crate} does not forbid unsafe_code"))


def check_rule_of_2(root: Path, files: list[str], findings: list) -> None:
    crates = {f.split("/")[1] for f in files if f.startswith("crates/") and f.count("/") >= 2}
    covered: set[str] = set()
    seen: set[str] = set()
    for comp in read_toml(root / "security/rule-of-2.toml").get("component", []):
        cid = comp.get("id")
        flags = [comp.get(k) for k in ("untrusted_input", "memory_unsafe", "high_privilege")]
        if not cid or cid in seen or not all(isinstance(v, bool) for v in flags) or not comp.get("evidence"):
            findings.append(("R2002", f"bad or duplicate component entry: {cid!r}"))
            continue
        seen.add(cid)
        if all(flags):
            findings.append(("R2001", f"{cid} combines untrusted input, unsafe language and high privilege"))
        if flags[0] and flags[2] and comp.get("c_or_asm_linked") and not comp.get("open_issue"):
            findings.append(("R2003", f"{cid} links C or assembly with no open_issue recorded"))
        for crate in comp.get("crates", []):
            if crate not in crates:
                findings.append(("R2002", f"{cid} names unknown crate {crate}"))
            covered.add(crate)
    for crate in sorted(crates - covered):
        findings.append(("R2002", f"crate not listed in any component: {crate}"))


def check_native(root: Path, findings: list) -> None:
    inventory = read_text(root / "security/memory-unsafe-inventory.md")
    for pkg in read_toml(root / "Cargo.lock").get("package", []):
        deps = {d.split()[0] for d in pkg.get("dependencies", [])}
        if pkg["name"].endswith("-sys") or deps & NATIVE_BUILD_DEPS:
            if f"`{pkg['name']}`" not in inventory:
                findings.append(("MU001", f"native or -sys crate not in inventory: {pkg['name']}"))


def check_proof_tcb(root: Path, findings: list) -> None:
    locked: dict[str, set[str]] = {}
    for pkg in read_toml(root / "Cargo.lock").get("package", []):
        locked.setdefault(pkg["name"], set()).add(pkg["version"])
    wanted = [
        line.split("#")[0].strip() for line in read_text(root / "supply-chain/crypto-set.txt").splitlines()
    ]
    listed = {}
    fields = ("version", "used_for", "verified", "modelled", "admitted", "arch_fallbacks")
    for dep in read_toml(root / "security/proof-tcb.toml").get("dep", []):
        name = dep.get("name")
        if not all(dep.get(k) for k in fields):
            findings.append(("PT001", f"incomplete proof-tcb entry: {name}"))
            continue
        listed[name] = set(re.findall(r"\d+\.\d+\.\d+", dep["version"]))
        if listed[name] != locked.get(name, set()):
            findings.append(
                ("PT001", f"{name}: proof-tcb lists {sorted(listed[name])}, lock has {sorted(locked.get(name, []))}")
            )
    for name in wanted:
        if name and name not in listed:
            findings.append(("PT001", f"crypto-set crate missing from proof-tcb: {name}"))


def check(root: Path) -> list[tuple[str, str]]:
    findings: list[tuple[str, str]] = []
    files = repo_files(root)
    if not files:
        raise LintError("no files found")
    rules = Rules(read_toml(root / "security/classification.toml"), findings)
    check_classification(files, rules, findings)
    check_min_tiers(files, rules, findings)
    check_crates(root, files, rules, findings)
    check_rule_of_2(root, files, findings)
    check_native(root, findings)
    check_proof_tcb(root, findings)
    return findings


def floor_clippy_toml() -> str:
    return "".join(
        f"{kind} = [{', '.join(repr(p) for p in sorted(paths))}]\n" for kind, paths in CLIPPY_FLOOR.items()
    )


def check_fixture(root: Path, fixture: dict) -> list[tuple[str, str]]:
    """Fixtures get a clippy.toml that meets the floor unless they ship one.
    `symlinks` maps a link path to its target."""
    config = root / "clippy.toml"
    if not fixture.get("no_clippy") and not config.exists():
        config.write_text(floor_clippy_toml(), encoding="utf-8")
    for name, target in fixture.get("symlinks", {}).items():
        link = root / name
        link.parent.mkdir(parents=True, exist_ok=True)
        link.symlink_to(target)
    return check(root)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="security classification and policy lint")
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2])
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args(argv)
    try:
        if args.self_test:
            here = Path(__file__).resolve().parent / "fixtures" / "classification"
            return run_fixtures(here, check_fixture)
        findings = check(args.root.resolve())
    except (LintError, KeyError, TypeError, AttributeError) as exc:
        print(f"classification-lint: cannot run: {exc}", file=sys.stderr)
        return 2
    for code, message in findings:
        print(f"{code} {message}")
    if findings:
        print(f"classification-lint: {len(findings)} finding(s)")
        return 1
    print("classification-lint: OK")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
