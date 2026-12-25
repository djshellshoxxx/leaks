# SPDX-License-Identifier: AGPL-3.0-or-later
"""The documented limits the cases are built from (07 §5.1, §11; the values in
crates/candor-intake-web/src/limits.rs, which a self-test compares). Times in seconds."""
import math
from dataclasses import dataclass

TIMINGS = ("header_timeout", "body_idle", "form_total", "write_timeout", "response", "margin")


@dataclass(frozen=True)
class Limits:
    header_timeout: float = 10
    body_idle: float = 60
    form_total: float = 120
    write_timeout: float = 120
    response: float = 15  # harness allowance to answer and close a complete request
    margin: float = 5  # harness allowance on top of a server deadline
    head_max: int = 16 * 1024
    max_headers: int = 50
    request_line_max: int = 4096
    form_body_max: int = 112 * 1024

    def __post_init__(self):
        for name in TIMINGS:
            value = getattr(self, name)
            if not math.isfinite(value) or value <= 0:
                raise ValueError(f"{name} must be a positive number of seconds")
