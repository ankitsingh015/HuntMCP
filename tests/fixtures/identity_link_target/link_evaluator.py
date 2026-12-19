"""Evaluator for the C3 identity-linking lab (TEST-ONLY). Scores the engine's
FALSIFIED assumptions against the evaluator-only answer key: every planted
linking bug must be found (recall 1.0) with zero false positives, in both
modes. A falsified assumption of any other kind is a false positive too."""
from __future__ import annotations

import os
import sys
from dataclasses import dataclass
from urllib.parse import urlsplit

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "authz_target"))

import authz_integrity  # noqa: E402
import link_answer_key  # noqa: E402

KEY_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "link_answer_key.py")


@dataclass
class Result:
    true_positives: int
    false_positives: int
    false_negatives: int
    fp_items: list
    missed: list

    @property
    def passed(self) -> bool:
        return self.false_positives == 0 and self.false_negatives == 0


def _label(item: dict) -> tuple[str, str]:
    if item.get("kind") != "linking":
        return (f"other:{item.get('kind')}", item.get("id", "?"))
    ep = (item.get("target") or {}).get("endpoint") or ""
    return (item.get("template", "?"), urlsplit(ep).path if ep else "-")


def evaluate(falsified_items: list[dict], mode: str) -> Result:
    ok, why = authz_integrity.verify(KEY_FILE)
    if not ok:
        raise RuntimeError(f"answer key integrity check failed: {why}")
    planted = link_answer_key.PLANTED[mode]
    seen = {_label(x) for x in falsified_items}
    tp = seen & planted
    fp = sorted(seen - planted)
    fn = sorted(planted - seen)
    return Result(len(tp), len(fp), len(fn), fp, fn)
