# SPDX-License-Identifier: AGPL-3.0-or-later
"""Put tools/load on the import path (the tests run with `-t tools/load/tests`)."""
import pathlib
import sys

LOAD = pathlib.Path(__file__).resolve().parent.parent
REPO = LOAD.parent.parent
sys.path.insert(0, str(LOAD))
