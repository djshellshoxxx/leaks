#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""ST-007: proves with cargo clippy that the workspace lint configuration denies what it lists.

Copies the root Cargo.toml, clippy.toml and rust-toolchain.toml into a temporary directory
outside the tree, adds one scratch crate per seeded violation (lint_fixtures.toml) and a clean
control crate, and runs clippy offline, once plain and once with -D warnings. No registry
dependency is used, so no network. Writes nothing in the checked tree.

  LF001  a seeded violation was not reported as an error (the ban does not fire)
  LF002  a configured lint or std ban has no fixture
  LF003  the clean control crate was not clean

Usage: python3 tools/arch/lint_fixtures.py [--root DIR]   (needs cargo and the pinned clippy)
"""
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile

from archlib import CannotCheck, HERE, cargo_tree, read, run

TIMEOUT = 600
STD_ROOTS = ("std", "core", "alloc")
MANIFEST = """[package]
name = "{name}"
version = "0.0.0"
edition.workspace = true
rust-version.workspace = true
publish.workspace = true

[lints]
workspace = true
"""
CONTROL = "pub fn f(x: Option<u8>) -> u8 {\n    x.unwrap_or(0)\n}\n"
# Ambient settings that could weaken or redirect the run; every CARGO_*, RUSTC* and CLIPPY_*
# variable goes as well.
UNSET = ("RUSTFLAGS", "RUSTUP_TOOLCHAIN", "CARGO")
UNSET_PREFIXES = ("CARGO_", "RUSTC", "CLIPPY_")


def configured(root):
    """({lint name: level} of [workspace.lints], {(kind, path)} of clippy.toml)."""
    tables = cargo_tree.load_toml(root, "Cargo.toml").get("workspace", {}).get("lints", {})
    lints = {}
    for tool, table in tables.items():
        for lint, spec in table.items():
            level = spec.get("level") if isinstance(spec, dict) else spec
            lints[lint if tool == "rust" else f"{tool}::{lint}"] = level
    clippy = cargo_tree.load_toml(root, "clippy.toml")
    bans = {(kind, e.get("path") if isinstance(e, dict) else e)
            for kind in ("macros", "methods", "types") for e in clippy.get(f"disallowed-{kind}", [])}
    if not lints or not bans:
        raise CannotCheck("no [workspace.lints] or no clippy.toml bans to prove")
    return lints, bans


def load_fixtures(path):
    data = cargo_tree.load_toml(path.parent, path.name)
    lints, bans = data.get("lint", []), data.get("ban", [])
    ids = [f.get("id") for f in lints]
    if data.get("schema") != 1 or not lints or not bans or len(set(ids)) != len(ids) \
            or any(f.get("mode") not in ("deny", "ci") for f in lints):
        raise CannotCheck(f"{path.name}: bad schema, empty, duplicate id or unknown mode")
    return lints, bans


def coverage(configured_lints, configured_bans, lints, bans):
    errors, notes = [], []
    proven = {f["name"] for f in lints}
    for name, level in configured_lints.items():
        if level != "allow" and name not in proven:
            errors.append(("LF002", f"[workspace.lints] {name} has no fixture"))
    have = {(f["kind"], f["path"]) for f in bans}
    unproven = sorted(p for k, p in configured_bans - have if p.split("::")[0] not in STD_ROOTS)
    for kind, path in sorted(configured_bans - have):
        if path.split("::")[0] in STD_ROOTS:
            errors.append(("LF002", f"clippy.toml disallowed-{kind} {path} has no fixture"))
    if unproven:
        notes.append(f"NOT PROVEN ({len(unproven)} clippy.toml bans on other crates): {', '.join(unproven)}")
    return errors, notes


def ban_source(bans):
    """One function per banned path; a path is proven when its own function is flagged."""
    lines, spans = [], {}
    for number, fixture in enumerate(bans):
        body = fixture["code"].split("\n")
        start = len(lines) + 1
        lines += [f"pub fn f{number}() {{", *("    " + s for s in body), "}"]
        spans[(fixture["kind"], fixture["path"])] = range(start, len(lines) + 1)
    return "\n".join(lines) + "\n", spans


def build_tree(root, into, lints, bans):
    for name in ("Cargo.toml", "clippy.toml", "rust-toolchain.toml"):
        (into / name).write_text(read(root / name), encoding="utf-8")
    source, spans = ban_source(bans)
    crates = {"fx_control": CONTROL, "fx_bans": source}
    crates.update({f"fx_{f['id']}": f["code"] for f in lints})
    for name, code in crates.items():
        (into / "crates" / name / "src").mkdir(parents=True)
        (into / "crates" / name / "Cargo.toml").write_text(MANIFEST.format(name=name), encoding="utf-8")
        (into / "crates" / name / "src" / "lib.rs").write_text(code, encoding="utf-8")
    return spans


def clean_env(tree, target):
    """The environment of a run: nothing ambient adds flags, wrappers or cargo config."""
    for parent in tree.parents:
        for name in ("config.toml", "config"):
            if (parent / ".cargo" / name).exists():
                raise CannotCheck(f"{parent / '.cargo' / name} would apply to the run; set TMPDIR elsewhere")
    env = {k: v for k, v in os.environ.items() if k not in UNSET and not k.startswith(UNSET_PREFIXES)}
    # An empty CARGO_ENCODED_RUSTFLAGS overrides every other source of rustflags.
    env.update(CARGO_ENCODED_RUSTFLAGS="", RUSTC_WRAPPER="", CARGO_HOME=str(tree / "cargo-home"),
               CARGO_TARGET_DIR=str(tree / target), CARGO_BUILD_JOBS="2")
    return env


def clippy(tree, cargo, deny_warnings):
    """{crate: [diagnostics]} of one offline clippy run, and the crates that compiled."""
    env = clean_env(tree, "target-ci" if deny_warnings else "target")
    command = [cargo, "clippy", "--offline", "--workspace", "--keep-going", "--message-format=json"]
    if deny_warnings:
        command += ["--", "-D", "warnings"]
    try:
        out = subprocess.run(command, cwd=tree, env=env, capture_output=True, text=True, timeout=TIMEOUT)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise CannotCheck(f"cargo clippy did not run: {error}") from error
    diagnostics, built = {}, set()
    for line in out.stdout.splitlines():
        if not line.startswith("{"):
            continue
        message = json.loads(line)
        crate = pathlib.PurePath(message.get("manifest_path", "")).parent.name
        if message.get("reason") == "compiler-message":
            diagnostics.setdefault(crate, []).append(message["message"])
        elif message.get("reason") == "compiler-artifact":
            built.add(crate)
    if not diagnostics and "fx_control" not in built:
        raise CannotCheck(f"cargo clippy failed before checking: {out.stderr.strip()[-600:]}")
    return diagnostics, built


def has_error(diagnostics, code):
    return any(d.get("level") == "error" and (d.get("code") or {}).get("code") == code for d in diagnostics)


def judge(mode, lints, bans, spans, diagnostics, built):
    """Findings of one run; `mode` is "deny" (plain) or "ci" (-D warnings)."""
    errors = []
    bad = [d["message"] for d in diagnostics.get("fx_control", []) if d.get("level") in ("error", "warning")]
    if bad or "fx_control" not in built:
        errors.append(("LF003", f"control crate ({mode} run): {bad[:3] or 'did not compile'}"))
    for f in lints:
        if f["mode"] == mode and not has_error(diagnostics.get(f"fx_{f['id']}", []), f["expect"]):
            errors.append(("LF001", f"{f['id']}: no error {f['expect']} from {f['name']} ({mode} run)"))
    if mode != "ci":
        return errors
    for f in bans:
        code = f"clippy::disallowed_{f['kind']}"
        lines = spans[(f["kind"], f["path"])]
        hit = any(d.get("level") == "error" and (d.get("code") or {}).get("code") == code
                  and f"`{f['path']}`" in d.get("message", "")
                  and any(s.get("is_primary") and s.get("line_start") in lines for s in d.get("spans", []))
                  for d in diagnostics.get("fx_bans", []))
        if not hit:
            errors.append(("LF001", f"ban on {f['path']} did not fire"))
    return errors


def check(root, fixtures_path=None, cargo=None):
    cargo = cargo or shutil.which("cargo")
    if not cargo:
        raise CannotCheck("cargo not found")
    lints, bans = load_fixtures(fixtures_path or HERE / "lint_fixtures.toml")
    errors, notes = coverage(*configured(root), lints, bans)
    with tempfile.TemporaryDirectory(prefix="candor-st007-") as tmp:
        tree = pathlib.Path(tmp).resolve()
        if tree.is_relative_to(root):
            raise CannotCheck("TMPDIR is inside the checked tree")
        spans = build_tree(root, tree, lints, bans)
        for mode in ("deny", "ci"):
            diagnostics, built = clippy(tree, cargo, mode == "ci")
            errors += judge(mode, lints, bans, spans, diagnostics, built)
    ci_only = sorted(f["name"] for f in lints if f["mode"] == "ci")
    notes.append(f"errors only under -D warnings: {', '.join(ci_only)} and every clippy.toml ban")
    return errors, notes, f"{len(lints)} lint fixtures, {len(bans)} ban fixtures"


if __name__ == "__main__":
    sys.exit(run("lint_fixtures", check, sys.argv[1:]))
