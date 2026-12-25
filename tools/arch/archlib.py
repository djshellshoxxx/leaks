#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Shared loading for the tools/arch lints. Reuses the bounded, fail-closed readers of
tools/lint_io.py and tools/cargo_tree.py; reads only, never writes to the checked tree.

Exit codes of every lint here: 0 clean, 1 violations, 2 could not check.
"""
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(1, str(ROOT / "security" / "lints"))

import cargo_tree  # noqa: E402
import rustscan  # noqa: E402
from lint_io import CannotCheck, read, walk  # noqa: E402

__all__ = ["CannotCheck", "HERE", "ROOT", "Edge", "cargo_tree", "edges", "load_cargo", "read", "report",
           "run", "rustscan", "walk"]


class Edge:
    """One first-party or registry dependency declaration of a crate."""

    def __init__(self, kind, name, package, spec, target):
        self.name = name  # the key in the dependency table, which [features] refers to
        self.kind = kind  # dependencies | dev-dependencies | build-dependencies
        self.package = package  # the package name, after any `package =` rename
        self.spec = spec if isinstance(spec, dict) else {}
        self.target = target  # repo-relative path of a path dependency, else None


def load_cargo(root):
    """cargo_tree.Cargo of `root` with the cargo-fuzz crates (test code) left out."""
    cargo = cargo_tree.Cargo(root, cargo_tree.scan(root))
    cargo.crates = {rel: c for rel, c in cargo.crates.items() if not c["fuzz"]}
    if not cargo.crates:
        raise CannotCheck(f"{root}: no crates")
    return cargo


def edges(cargo, rel):
    """Every dependency table entry of one crate, workspace inheritance resolved."""
    toml = cargo.crates[rel]["toml"]
    for kind, name, spec in cargo_tree.dependency_tables(toml):
        base = rel
        if isinstance(spec, dict) and spec.get("workspace") is True:
            base, workspace = cargo.workspace_of(rel)
            inherited = workspace.get("dependencies", {}).get(name)
            if inherited is None:
                raise CannotCheck(f"{rel}/Cargo.toml: '{name}' is not in [workspace.dependencies]")
            merged = dict(inherited) if isinstance(inherited, dict) else {"version": inherited}
            merged["features"] = [*merged.get("features", []), *spec.get("features", [])]
            merged.update({k: spec[k] for k in ("optional", "default-features") if spec.get(k) is True})
            spec = merged
        spec_table = spec if isinstance(spec, dict) else {}
        target = None
        if "path" in spec_table:
            target = cargo_tree._join(base, spec_table["path"])
        yield Edge(kind, name, spec_table.get("package", name), spec, target)


def report(name, errors, notes, summary):
    """Print findings; `errors` are (code, message). Returns the exit code."""
    for note in sorted(notes):
        print(f"{name}: NOTE {note}")
    for code, message in sorted(set(errors)):
        print(f"{name}: ERROR {code} {message}")
    print(f"{name}: {'FAIL' if errors else 'OK'} ({len(set(errors))} errors, {summary})")
    return 1 if errors else 0


def run(name, check, argv):
    """`check(root)` returns (errors, notes, summary). Anything unexpected is exit 2."""
    args = list(argv)
    root = ROOT
    if args[:1] == ["--root"] and len(args) == 2:
        root = pathlib.Path(args[1])
    elif args:
        print(f"{name}: usage: {name}.py [--root DIR]", file=sys.stderr)
        return 2
    try:
        return report(name, *check(root.resolve()))
    except CannotCheck as error:
        print(f"{name}: CANNOT CHECK {error}", file=sys.stderr)
    except Exception as error:  # noqa: BLE001 - fail closed on any malformed input
        print(f"{name}: CANNOT CHECK {type(error).__name__}: {error}", file=sys.stderr)
    return 2
