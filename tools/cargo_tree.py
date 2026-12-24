#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""What cargo would build from this tree, read without running cargo.

Used by tools/license_boundary_lint.py. Finds every manifest, cargo config and lock file of
the tree and reports whatever could bring in code the licence rules do not cover: a crate
outside crates/* and crates/*/fuzz, a source file outside its crate, a git, registry or path
source, or a substituted dependency. Not covered: what a build script does, and
`cargo --config` or environment settings (Cargo.lock shows their effect).
"""
import posixpath
import re
import tomllib

from lint_io import CannotCheck, read, walk

CRATE_DIR = re.compile(r"crates/([^/]+)(/fuzz)?")
FIXTURES = "tools/tests/fixtures/"  # test data, never part of a build
# Working directories of cargo and cargo-fuzz (.gitignore), only at these places.
WORK_DIRS = re.compile(r"\.git|target|crates/[^/]+/target|crates/[^/]+/fuzz/(?:target|corpus|artifacts|coverage)")
CONFIG_FILE = re.compile(r"(?:.*/)?\.cargo/config(?:\.toml)?")
CONFIG_KEYS = ("include", "patch", "paths", "registries", "registry", "replace", "source")
CRATES_IO = "registry+https://github.com/rust-lang/crates.io-index"

DEPENDENCY_KINDS = ("dependencies", "dev-dependencies", "build-dependencies",
                    "dev_dependencies", "build_dependencies")
DEPENDENCY_KEYS = frozenset("version path workspace features optional default-features "
                            "default_features package".split())
TARGET_KINDS = ("lib", "bin", "test", "bench", "example")
# #[path = "..."] and #[cfg_attr(..., path = "...")], not #[template(path = "...")]
PATH_ATTRIBUTE = re.compile(
    r'#\s*\[\s*(?:cfg_attr\s*\([^\]]{0,300}?,\s*)?path\s*=\s*(?:r#*)?"([^"\n]{0,500})"')
INCLUDE = re.compile(r'\binclude!\s*[(\[{]\s*(?:(?:r#*)?"([^"\n]{0,500})")?')


def load_toml(root, rel):
    try:
        return tomllib.loads(read(root / rel))
    except tomllib.TOMLDecodeError as e:
        raise CannotCheck(f"{rel}: {e}") from e


def scan(root):
    """Sorted repo-relative files of the tree, without version control and build output."""
    files = walk(root, prune=lambda d: WORK_DIRS.fullmatch(d) is not None)
    return [f for f in files if f != ".git"]  # a file in a linked git worktree


class Cargo:
    """The parsed manifests. `crates` maps a crate directory to its facts."""

    def __init__(self, root, tree):
        self.root = root
        self.tree = [f for f in tree if not f.startswith(FIXTURES)]
        names = [f for f in self.tree if posixpath.basename(f) == "Cargo.toml"]
        self.manifests = {posixpath.dirname(f): load_toml(root, f) for f in names}
        if "" not in self.manifests:
            raise CannotCheck(f"{root}: no Cargo.toml")
        self.crates = {}
        for rel, toml in self.manifests.items():
            m = CRATE_DIR.fullmatch(rel)
            if m:
                pkg = toml.get("package", {})
                licence = pkg.get("license")
                if isinstance(licence, dict) and licence.get("workspace") is True:
                    licence = self.workspace_of(rel)[1].get("package", {}).get("license")
                # A fuzz crate takes the licence of the crate it fuzzes.
                self.crates[rel] = {"name": pkg.get("name"), "owner": m.group(1), "fuzz": bool(m.group(2)),
                                    "licence": licence if isinstance(licence, str) else None, "toml": toml}
        if not self.crates:
            raise CannotCheck("no crates found under crates/")

    def workspace_of(self, rel):
        """(directory, [workspace] table) that a crate inherits from."""
        own = self.manifests[rel].get("workspace")
        return (rel, own) if own is not None else ("", self.manifests[""].get("workspace", {}))


def _join(base, path):
    """Normalised repo-relative path; starts with '..' or '/' when it leaves the tree."""
    return posixpath.normpath(posixpath.join(base, str(path)))


def check_inventory(cargo, errors):
    """Every manifest and workspace member is a crate that the licence rules cover."""
    for rel, toml in cargo.manifests.items():
        where = posixpath.join(rel, "Cargo.toml")
        if not rel:
            if "package" in toml or "project" in toml:
                errors.append((where, "a root package is outside the licence inventory"))
        elif rel not in cargo.crates:
            errors.append((where, "manifest outside crates/* and crates/*/fuzz is not in the licence inventory"))
        if "workspace" in toml.get("package", {}):
            errors.append((where, "`package.workspace` selects another workspace root"))
        ws = toml.get("workspace", {})
        for pattern in [*ws.get("members", []), *ws.get("default-members", [])]:
            if _join(rel, pattern).startswith(("..", "/")):
                errors.append((where, f"workspace member '{pattern}' is outside the repository"))
                continue
            found = [p.relative_to(cargo.root).as_posix() for p in (cargo.root / rel).glob(posixpath.normpath(pattern))
                     if (p / "Cargo.toml").is_file()] if posixpath.normpath(pattern) != "." else [rel]
            if not found:
                errors.append((where, f"workspace member '{pattern}' has no Cargo.toml"))
            for member in sorted(found):
                if member not in cargo.crates:
                    errors.append((where, f"workspace member '{member}' is not in the licence inventory"))


def check_sources(cargo, checked, errors):
    """Every compiled file named by a path is a header-checked file of its own crate.

    `checked` holds the files whose SPDX header is checked.
    """
    def inside(rel, target, where, what):
        if target not in checked or not target.startswith(rel + "/"):
            errors.append((where, f"{what}: '{target}' is not a checked source file of this crate"))

    for rel, c in cargo.crates.items():
        where = f"{rel}/Cargo.toml"
        for kind in TARGET_KINDS:
            tables = c["toml"].get(kind, [])
            for t in tables if isinstance(tables, list) else [tables]:
                if "path" in t:
                    inside(rel, _join(rel, t["path"]), where, f"[{kind}] path")
        build = c["toml"].get("package", {}).get("build")
        for path in build if isinstance(build, list) else [build]:
            if isinstance(path, str):
                inside(rel, _join(rel, path), where, "build script")
    for f in sorted(checked):
        parts = f.split("/")
        if not f.endswith(".rs") or parts[0] != "crates":
            continue
        text, crate = read(cargo.root / f), "/".join(parts[:2])
        for m in PATH_ATTRIBUTE.finditer(text):
            inside(crate, _join(posixpath.dirname(f), m.group(1)), f, "#[path]")
        for m in INCLUDE.finditer(text):
            if m.group(1) is None:
                errors.append((f, "include! of a computed path cannot be checked"))
            else:
                inside(crate, _join(posixpath.dirname(f), m.group(1)), f, "include!")


def dependency_tables(toml):
    for t in [toml, *toml.get("target", {}).values()]:
        for kind in DEPENDENCY_KINDS:
            for name, spec in t.get(kind, {}).items():
                yield kind.replace("_", "-"), name, spec


def check_dependencies(cargo, allowed_licences, permissive_licence, errors):
    crates = cargo.crates
    permissive = {c["owner"] for c in crates.values() if c["licence"] == permissive_licence}
    for rel, c in crates.items():
        where = f"{rel}/Cargo.toml"
        for kind, name, spec in dependency_tables(c["toml"]):
            base = rel
            if isinstance(spec, dict) and spec.get("workspace") is True:
                base, ws = cargo.workspace_of(rel)
                spec = ws.get("dependencies", {}).get(name)
                if spec is None:
                    errors.append((where, f"dependency '{name}': not in [workspace.dependencies]"))
                    continue
            if not isinstance(spec, dict):
                continue
            unknown = sorted(set(spec) - DEPENDENCY_KEYS)
            if any(k in spec for k in ("git", "registry", "registry-index")):
                errors.append((where, f"dependency '{name}': git or alternative-registry source"))
            elif unknown:
                errors.append((where, f"dependency '{name}': key '{unknown[0]}' is not covered by this lint"))
            elif "path" in spec:
                target = _join(base, spec["path"])
                dep = crates.get(target)
                if dep is None or dep["licence"] not in allowed_licences:
                    errors.append((where, f"dependency '{name}': path '{target}' is not an allowed first-party crate"))
                elif c["owner"] in permissive and dep["owner"] not in permissive and kind != "dev-dependencies" \
                        and not c["fuzz"]:
                    errors.append((where, f"dependency '{name}': permissive crate depends on a {dep['licence']} crate"))


def check_substitution(cargo, errors):
    """No manifest, cargo config or lock file replaces a reviewed source."""
    for rel, toml in cargo.manifests.items():
        for section in ("patch", "replace"):
            if section in toml:
                errors.append((posixpath.join(rel, "Cargo.toml"), f"[{section}] can substitute an unreviewed source"))
    names = {c["name"] for c in cargo.crates.values()}
    for f in cargo.tree:
        if CONFIG_FILE.fullmatch(f):
            for key in CONFIG_KEYS:
                if key in load_toml(cargo.root, f):
                    errors.append((f, f"cargo config key '{key}' can substitute an unreviewed source"))
        elif posixpath.basename(f) == "Cargo.lock":
            for p in load_toml(cargo.root, f).get("package", []):
                if "source" not in p and p.get("name") not in names:
                    errors.append((f, f"package '{p.get('name')}' is local but not a first-party crate"))
                elif p.get("source", CRATES_IO) != CRATES_IO:
                    errors.append((f, f"package '{p.get('name')}' does not come from crates.io"))
