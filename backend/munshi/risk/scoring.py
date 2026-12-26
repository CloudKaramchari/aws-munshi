"""Account risk score (0-100, higher is safer).

Log-scaled so a large estate with many low/medium findings is not
indistinguishable from one with a public database, and capped when any
critical finding is open so a single exposure can never look "healthy".
"""
from __future__ import annotations

import math
from typing import Dict

WEIGHTS = {"critical": 10.0, "high": 4.0, "medium": 1.0, "low": 0.2, "info": 0.0}
CRITICAL_CAP = 74  # any open critical -> at best grade C


def risk_score(counts: Dict[str, int]) -> int:
    weighted = sum(WEIGHTS.get(sev, 0) * n for sev, n in counts.items())
    score = 100 - 25 * math.log10(1 + weighted / 5)
    if counts.get("critical"):
        score = min(score, CRITICAL_CAP)
    return max(0, int(round(score)))


def grade(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 75:
        return "B"
    if score >= 60:
        return "C"
    if score >= 40:
        return "D"
    return "F"
