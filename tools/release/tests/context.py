#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Import path and helpers shared by the release tool tests."""
import contextlib
import io
import pathlib
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
FIXTURES = HERE / "fixtures"
RELEASE = HERE.parent
if str(RELEASE) not in sys.path:
    sys.path.insert(0, str(RELEASE))

from toolpath import ROOT  # noqa: E402,F401


def fixture(name):
    return (FIXTURES / name).read_text(encoding="utf-8")


def quietly(main, argv):
    """(exit code, stdout + stderr) of a tool's main()."""
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
        code = main(argv)
    return code, out.getvalue()


@contextlib.contextmanager
def tree(files):
    """A temporary repository root holding {relative path: text}."""
    with tempfile.TemporaryDirectory() as d:
        root = pathlib.Path(d)
        for rel, text in files.items():
            path = root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
        yield root
