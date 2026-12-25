# SPDX-License-Identifier: AGPL-3.0-or-later
"""Shared helpers for the security lints. Standard library only."""

from __future__ import annotations

import os
import subprocess
import tempfile
import tomllib
from pathlib import Path

SKIP_DIRS = {".git", "target"}


class LintError(Exception):
    """The lint could not run (bad input or tool failure). Callers fail closed."""


def repo_files(root: Path) -> list[str]:
    """Repository files as sorted POSIX paths relative to root.

    In a git work tree: tracked files plus untracked files that are not ignored.
    Otherwise (self-test trees): every regular file.
    """
    if (root / ".git").exists():
        try:
            out = subprocess.run(
                ["git", "-C", str(root), "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
                check=True,
                capture_output=True,
            ).stdout
        except (OSError, subprocess.CalledProcessError) as exc:
            raise LintError(f"git ls-files failed: {exc}") from exc
        names = {n.decode("utf-8", "surrogateescape") for n in out.split(b"\0") if n}
        # A tracked file deleted in the work tree needs no classification.
        return sorted(n for n in names if os.path.lexists(root / n))
    found = []
    for base, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for name in files:
            found.append((Path(base) / name).relative_to(root).as_posix())
    return sorted(found)


def read_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise LintError(f"cannot read {path}: {exc}") from exc


def read_source(path: Path) -> str:
    """Rust source with its line endings untouched: rustc ends a line at LF only,
    and `read_text` would turn a bare CR into one."""
    try:
        return path.read_bytes().decode("utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise LintError(f"cannot read {path}: {exc}") from exc


def read_toml(path: Path) -> dict:
    try:
        return tomllib.loads(read_text(path))
    except tomllib.TOMLDecodeError as exc:
        raise LintError(f"invalid TOML in {path}: {exc}") from exc


def materialize(files: dict[str, str], into: Path) -> None:
    """Write a fixture's virtual tree; refuses paths that leave `into`."""
    for name, content in files.items():
        rel = Path(name)
        if rel.is_absolute() or ".." in rel.parts:
            raise LintError(f"fixture path escapes its tree: {name}")
        dest = into / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(content, encoding="utf-8")


def load_fixture(path: Path) -> dict:
    """Read a fixture. `extends` names a sibling whose files are the base;
    `files` override them, `remove` drops some and `replace` edits one
    occurrence of `old` in `file` (it must be there exactly once)."""
    fixture = read_toml(path)
    files: dict[str, str] = {}
    if base := fixture.get("extends"):
        files = load_fixture(path.parent / base)["files"]
    files.update(fixture.get("files", {}))
    for name in fixture.get("remove", []):
        del files[name]
    for edit in fixture.get("replace", []):
        name, old = edit["file"], edit["old"]
        if files.get(name, "").count(old) != 1:
            raise LintError(f"{path.name}: {old!r} is not in {name} exactly once")
        files[name] = files[name].replace(old, edit["new"])
    fixture["files"] = files
    return fixture


def run_fixtures(fixture_dir: Path, check) -> int:
    """Self-test: each fixture is a virtual tree plus the exact finding codes,
    and optionally `messages`: text that some finding must contain, so that a
    fixture proves one particular check and not only its code.

    `check(root, fixture)` returns a list of (code, message). A fixture with an
    empty `expect` list must pass. The set of fixtures must include at least one
    passing and one failing case, so a lint that always passes cannot succeed.
    """
    paths = sorted(fixture_dir.glob("*.toml"))
    failures = 0
    seen_pass = seen_fail = False
    for path in paths:
        fixture = load_fixture(path)
        expect = sorted(set(fixture["expect"]))
        seen_pass |= not expect
        seen_fail |= bool(expect)
        with tempfile.TemporaryDirectory() as tmp:
            materialize(fixture["files"], Path(tmp))
            findings = check(Path(tmp), fixture)
        got = sorted({code for code, _ in findings})
        missing = [t for t in fixture.get("messages", []) if not any(t in m for _, m in findings)]
        if got != expect or missing:
            failures += 1
            print(f"self-test FAIL {path.name}: expected {expect}, got {got}, missing {missing}")
            for code, message in findings:
                print(f"  {code} {message}")
    if not (seen_pass and seen_fail):
        print("self-test FAIL: need at least one passing and one failing fixture")
        return 1
    if failures:
        return 1
    print(f"self-test OK ({len(paths)} fixtures)")
    return 0
