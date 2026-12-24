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
  US001 bad unsafe allow-list entry
  US002 `unsafe` code in a crate that is not allow-listed
  US003 crate that neither inherits nor declares forbid(unsafe_code)
  LW001 crate-local clippy or cargo configuration file
  LW002 crate that does not inherit [workspace.lints]
  LW003 allow-listed crate with lints weaker than the workspace
  LW004 crate root that allows a panic-class lint for the whole crate
  R2001 component with all three Rule-of-2 properties (IMP-STD-024)
  R2002 crate missing from rule-of-2.toml, or bad component entry
  MU001 lock entry with native code missing from the inventory (27 §9)
  PT001 crypto dependency or version missing from proof-tcb.toml (SL-R-004)

Exit status: 0 clean, 1 findings, 2 the lint could not run.
This is a text-level check: it does not prove that no unsafe code is linked, and
it does not replace review.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import LintError, read_text, read_toml, repo_files, run_fixtures  # noqa: E402

TIERS = {"T0": 0, "T1": 1, "T2": 2}
LEVELS = {"allow": 0, "warn": 1, "deny": 2, "forbid": 3}
PANIC_LINTS = (
    "clippy::unwrap_used",
    "clippy::expect_used",
    "clippy::panic",
    "clippy::indexing_slicing",
    "clippy::arithmetic_side_effects",
    "clippy::undocumented_unsafe_blocks",
    "clippy::all",
    "clippy::restriction",
    "unsafe_code",
    "warnings",
)
UNSAFE_RE = re.compile(r"\bunsafe\b\s*(\{|\(|fn\b|impl\b|extern\b|trait\b)")
FORBID_RE = re.compile(r"^#!\[forbid\([^\]]*\bunsafe_code\b[^\]]*\)\]", re.M)
LOCAL_CONFIG_RE = re.compile(r"(^|/)(\.?clippy\.toml|\.cargo/config(\.toml)?)$")
NATIVE_BUILD_DEPS = {"cc", "cmake", "bindgen", "pkg-config", "vcpkg"}
RUST_TOKEN_RE = re.compile(
    r"""
    (?P<line>//[^\n]*)
  | (?P<block>/\*)
  | (?P<raw>\b[bc]?r(?P<hashes>\#*)".*?"(?P=hashes))
  | (?P<string>[bc]?"(?:\\.|[^"\\])*")
  | (?P<char>b?'(?:\\[^']*|[^'\\])')
    """,
    re.S | re.X,
)


def strip_rust(source: str) -> str:
    """Remove comments and literal contents, keeping line breaks."""
    out: list[str] = []
    pos = 0
    while True:
        m = RUST_TOKEN_RE.search(source, pos)
        if m is None:
            out.append(source[pos:])
            return "".join(out)
        out.append(source[pos : m.start()])
        end = m.end()
        if m.lastgroup == "block":
            depth = 1
            while depth:
                nxt = re.compile(r"/\*|\*/").search(source, end)
                if nxt is None:
                    end = len(source)
                    break
                depth += 1 if nxt.group() == "/*" else -1
                end = nxt.end()
        removed = source[m.start() : end]
        out.append('""' if m.lastgroup in ("raw", "string", "char") else " ")
        out.append("\n" * removed.count("\n"))
        pos = end


def inner_attributes(code: str):
    """Top-level (column 0) inner attributes of stripped Rust source."""
    for m in re.finditer(r"^#!\[", code, re.M):
        depth = 0
        for i in range(m.start() + 2, len(code)):
            if code[i] == "[":
                depth += 1
            elif code[i] == "]":
                depth -= 1
                if depth == 0:
                    yield " ".join(code[m.start() : i + 1].split())
                    break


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
        if not any((f.startswith(path) if path.endswith("/") else f == path) for f in files):
            findings.append(("CL005", f"rule matches no file: {path}"))
        for outer, outer_tier in rules.rules.items():
            if outer != path and outer.endswith("/") and path.startswith(outer) and TIERS[tier] > TIERS[outer_tier]:
                findings.append(("CL004", f"{path} ({tier}) is lower than {outer} ({outer_tier})"))


def dependency_names(manifest: dict) -> set[str]:
    names = set()
    tables = [manifest] + list(manifest.get("target", {}).values())
    for table in tables:
        for key in ("dependencies", "build-dependencies"):
            for alias, spec in table.get(key, {}).items():
                names.add(spec.get("package", alias) if isinstance(spec, dict) else alias)
    return names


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
        if LOCAL_CONFIG_RE.search(name) and name != "clippy.toml":
            findings.append(("LW001", f"local lint or cargo configuration: {name}"))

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
        roots = [
            f
            for f in files
            if f in (prefix + "src/lib.rs", prefix + "src/main.rs", prefix + "build.rs")
            or (f.startswith(prefix + "src/bin/") and f.endswith(".rs"))
        ]
        stripped = {f: strip_rust(read_text(root / f)) for f in files if f.startswith(prefix) and f.endswith(".rs")}

        for f in roots:
            for attr in inner_attributes(stripped[f]):
                if attr.startswith("#![cfg_attr(test,"):
                    continue
                if re.search(r"\b(allow|expect)\s*\(", attr):
                    for lint in PANIC_LINTS:
                        if re.search(rf"(?<![\w:]){re.escape(lint)}(?![\w:])", attr):
                            findings.append(("LW004", f"{f} allows {lint} crate-wide"))

        if crate in allow:
            for tool, table in workspace.items():
                for lint, level in table.items():
                    have = lints.get(tool, {}).get(lint)
                    have = have.get("level") if isinstance(have, dict) else have
                    need = "deny" if (tool, lint) == ("rust", "unsafe_code") else level
                    need = need.get("level") if isinstance(need, dict) else need
                    if LEVELS.get(have, -1) < LEVELS[need] and not inherits:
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
    check_crates(root, files, rules, findings)
    check_rule_of_2(root, files, findings)
    check_native(root, findings)
    check_proof_tcb(root, findings)
    return findings


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="security classification and policy lint")
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2])
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args(argv)
    try:
        if args.self_test:
            here = Path(__file__).resolve().parent / "fixtures" / "classification"
            return run_fixtures(here, lambda root, _fixture: check(root))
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
