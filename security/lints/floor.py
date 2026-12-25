# SPDX-License-Identifier: AGPL-3.0-or-later
"""Fixed minimums the lints enforce whatever the checked tree says. Standard library only.

The lints read policy from files that the change under review may itself edit.
These floors are the part such an edit cannot lower: minimum tiers (27 §4),
minimum workspace lint levels and clippy bans (IMPL-RM0 0.4), and the lints that
may not be switched off outside tests (27 §12.2). Raising a floor is normal;
lowering one is a change to this file and needs the same review as the lint.
CI must run the lints from the base branch, not from the pull request.
"""

from __future__ import annotations

_T0_CRATES = ("core", "sealer", "safefs", "memlock", "ekv", "backup", "desk-keystore")
_T1_CRATES = (
    "auth", "authz", "case", "case-db", "intake-store", "intake-web", "log",
    "notify", "relay", "retention", "safe-read", "source-ui", "worker",
    "i18n-lint", "limits", "support",
)
_T1_PATHS = (
    ".cargo/", ".github/", "deploy/", "scripts/", "security/", "supply-chain/",
    "protocol/", "threat-model/", "tools/", "Cargo.lock", "Cargo.toml", "Makefile",
    "clippy.toml", "deny.toml", "rust-toolchain.toml",
)

# 27 §4: path -> lowest permitted tier (a path ending in "/" covers its subtree).
MIN_TIERS: dict[str, str] = (
    {f"crates/candor-{c}/": "T0" for c in _T0_CRATES}
    | {f"crates/candor-{c}/": "T1" for c in _T1_CRATES}
    | {p: "T1" for p in _T1_PATHS}
)

# Rules that may match no file yet.
OPTIONAL_RULES = frozenset({".cargo/"})


def min_tier(name: str) -> str | None:
    """Floor tier of a repository path, or None when 27 §4 fixes none."""
    best = None
    for path in MIN_TIERS:
        hit = name.startswith(path) if path.endswith("/") else name == path
        if hit and (best is None or len(path) > len(best)):
            best = path
    return MIN_TIERS[best] if best else None


# Lowest levels [workspace.lints] may carry. IMPL-00 §4.2 asks for more (see
# security/README.md); this is the current state, which may only go up.
WORKSPACE_FLOOR: dict[tuple[str, str], str] = {
    ("rust", "unsafe_code"): "forbid",
    ("clippy", "unwrap_used"): "deny",
    ("clippy", "expect_used"): "deny",
    ("clippy", "panic"): "deny",
    ("clippy", "indexing_slicing"): "warn",
    ("clippy", "arithmetic_side_effects"): "warn",
}

# Lints that no non-test code and no lint table may set to allow: the 27 §12.2
# deny set, the clippy.toml bans, and the groups that contain any of them.
DENY_SET: tuple[str, ...] = tuple(
    f"clippy::{name}"
    for name in (
        "unwrap_used", "expect_used", "panic", "todo", "unimplemented", "unreachable",
        "indexing_slicing", "string_slice", "arithmetic_side_effects", "integer_arithmetic",
        "cast_possible_truncation", "undocumented_unsafe_blocks", "disallowed_macros",
        "disallowed_methods", "disallowed_types", "all", "pedantic", "restriction", "style",
    )
) + ("unsafe_code", "warnings")

# Old clippy names that rustc still honours for a lint of the deny set.
RENAMED_LINTS: dict[str, str] = {
    f"clippy::{old}": f"clippy::{new}"
    for old, new in (
        ("option_unwrap_used", "unwrap_used"),
        ("result_unwrap_used", "unwrap_used"),
        ("option_expect_used", "expect_used"),
        ("result_expect_used", "expect_used"),
        ("disallowed_method", "disallowed_methods"),
        ("disallowed_type", "disallowed_types"),
    )
}

# The only places that may allow a clippy.toml ban (same set as the existing
# tools/lint and lint-safefs.sh reviews cover).
BAN_ALLOW_SITES: dict[str, tuple[str, ...]] = {
    "crates/candor-safefs/src/": ("clippy::disallowed_methods", "clippy::disallowed_types"),
    "crates/candor-safe-read/src/lib.rs": ("clippy::disallowed_methods",),
    "crates/candor-memlock/src/sys.rs": ("clippy::disallowed_methods",),
}


def _paths(prefix: str, names: str) -> set[str]:
    return {f"{prefix}::{n}" for n in names.split()}


_LOG_LEVELS = "trace debug info warn error"

# Entries the root clippy.toml must keep.
CLIPPY_FLOOR: dict[str, frozenset[str]] = {
    "disallowed-macros": frozenset(
        _paths("std", "dbg println print eprintln eprint")
        | _paths("log", "log " + _LOG_LEVELS)
        | _paths("tracing", "event " + _LOG_LEVELS)
    ),
    "disallowed-methods": frozenset(
        _paths(
            "std::fs",
            "write read read_to_string read_dir read_link create_dir create_dir_all remove_file "
            "remove_dir remove_dir_all rename copy hard_link soft_link metadata symlink_metadata "
            "canonicalize set_permissions exists",
        )
        | _paths("std::fs::File", "open create create_new options")
        | {"std::fs::OpenOptions::open", "std::fs::DirBuilder::create", "std::os::unix::fs::symlink"}
        | _paths("std::path::Path", "join with_file_name with_extension")
        | _paths("std::path::PathBuf", "push set_file_name set_extension")
        | {"std::env::temp_dir"}
        | _paths("tempfile", "tempdir tempdir_in tempfile tempfile_in")
        | _paths("tempfile::NamedTempFile", "new new_in")
        | _paths("tempfile::Builder", "tempfile tempdir")
        | {"std::process::Command::new", "std::os::unix::process::CommandExt::exec"}
        | _paths(
            "rustix::fs",
            "open openat openat2 rename renameat renameat_with unlink unlinkat link linkat "
            "mkdir mkdirat symlink symlinkat",
        )
        | _paths("libc", "open openat rename renameat unlink link symlink")
        | _paths("nix::fcntl", "open openat renameat")
        | {"nix::unistd::unlink", "std::io::stdout", "std::io::stderr"}
        | {"candor_log::field::Seq::of_failure", "candor_log::field::SeqRange::within"}
        | _paths("std::panic", "panic_any resume_unwind")
    ),
    "disallowed-types": frozenset({"tar::Archive", "zip::ZipArchive", "zip::read::ZipArchive"}),
}
