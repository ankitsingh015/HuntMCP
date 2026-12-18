"""Evaluator for the C1/C2 provenance lab (TEST-ONLY). Scores the engine's
FALSIFIED assumptions against the evaluator-only answer key: every planted
gap must be found (recall 1.0) with zero false positives, in both modes."""
from __future__ import annotations

import os
import sys
from dataclasses import dataclass
from urllib.parse import urlsplit

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "authz_target"))

import authz_integrity  # noqa: E402
import provenance_answer_key  # noqa: E402

KEY_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "provenance_answer_key.py")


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


def _path(url: str) -> str:
    return urlsplit(url).path or url


def evaluate(falsified: list[tuple[str, str, str]], mode: str) -> Result:
    ok, why = authz_integrity.verify(KEY_FILE)
    if not ok:
        raise RuntimeError(f"answer key integrity check failed: {why}")
    planted = provenance_answer_key.PLANTED[mode]
    seen = {(a, _path(w), _path(r)) for a, w, r in falsified}
    tp = seen & planted
    fp = sorted(seen - planted)
    fn = sorted(planted - seen)
    return Result(len(tp), len(fp), len(fn), fp, fn)
