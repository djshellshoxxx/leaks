#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Makes the sibling lint modules in tools/ importable (lint_io, test_map, claims_rules).

Also the one exit-code rule of the release tools: 0 pass, 1 violations, 2 could not check.
"""
import pathlib
import sys

TOOLS = pathlib.Path(__file__).resolve().parent.parent
ROOT = TOOLS.parent
if str(TOOLS) not in sys.path:
    sys.path.append(str(TOOLS))

from lint_io import CannotCheck, read, walk  # noqa: E402,F401


def guarded(run):
    """Run `run()` -> exit code; anything that cannot be read or parsed is exit 2."""
    try:
        return run()
    except (CannotCheck, OSError, ValueError, RecursionError) as e:
        print(f"CANNOT CHECK {e}", file=sys.stderr)
        return 2
