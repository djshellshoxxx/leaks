# SPDX-License-Identifier: AGPL-3.0-or-later
"""The case registry. The two controls come first: they show that the server accepts
the shapes the hostile cases are built on, without which a refusal proves nothing."""
import judge
import oversize
import slow
import smuggling
from case import CARRIER_BODY, Case, Env, get, post_head, scripted

__all__ = ["ALL", "CONTROLS", "Case", "Env", "by_id"]

CONTROLS = [
    scripted("control-get", "control", "11 §5.3: GET /en/ is 200", judge.accepted(), get),
    scripted("control-post", "control", "SPEC-NOTES decision 5: Leave is 200", judge.accepted(),
             lambda env: post_head(env) + CARRIER_BODY),
]
ALL = CONTROLS + smuggling.CASES + oversize.CASES + slow.CASES
_BY_ID = {case.id: case for case in ALL}


def by_id(case_id):
    return _BY_ID[case_id]
