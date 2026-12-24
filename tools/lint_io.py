#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Bounded, fail-closed file access shared by the repository lints.

Everything a lint cannot read in full is CannotCheck (exit 2), never a silent skip:
symlinks, unreadable directories, oversized files, too many files, non-UTF-8 text.
"""
import os

MAX_FILES = 20000
MAX_BYTES = 2 * 1024 * 1024


class CannotCheck(Exception):
    pass


def read(path, max_bytes=MAX_BYTES):
    if path.is_symlink():
        raise CannotCheck(f"{path}: symlink")
    if not path.is_file():
        raise CannotCheck(f"{path}: not a regular file")
    with path.open("rb") as f:
        data = f.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise CannotCheck(f"{path}: larger than {max_bytes} bytes")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as e:
        raise CannotCheck(f"{path}: not UTF-8") from e


def _refuse(error):
    raise CannotCheck(f"{error.filename}: {error.strerror}")


def walk(root, tops=("",), prune=lambda rel: False):
    """Sorted repo-relative paths of all files under root/<top> for each top that exists.

    `prune(rel_dir)` leaves a directory out. Any other symlink below a top, or a top that
    is itself a symlink, is refused.
    """
    out = []
    for top in tops:
        start = root / top if top else root
        if start.is_symlink():
            raise CannotCheck(f"{top}: symlink")
        if not start.is_dir():
            continue
        for base, dirs, files in os.walk(start, onerror=_refuse):
            rel = os.path.relpath(base, root).replace(os.sep, "/")
            prefix = "" if rel == "." else rel + "/"
            dirs[:] = sorted(d for d in dirs if not prune(prefix + d))
            for name in dirs + files:
                if os.path.islink(os.path.join(base, name)):
                    raise CannotCheck(f"{prefix}{name}: symlink")
            out += [prefix + f for f in files]
            if len(out) > MAX_FILES:
                raise CannotCheck(f"more than {MAX_FILES} files")
    return sorted(out)
