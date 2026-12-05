"""CVSS v3.1 base score, implemented from the FIRST specification (section 7.1 and Appendix A).

https://www.first.org/cvss/v3.1/specification-document

Only the base metric group is computed. A score describes technical severity
in the scenario written in the vector; it is not a measure of risk in a
particular deployment.
"""

from __future__ import annotations

import math
from typing import Any

from .model import CRITICAL, HIGH, INFO, LOW, MEDIUM

PREFIX = "CVSS:3.1/"
WEIGHTS: dict[str, dict[str, float]] = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
    "I": {"H": 0.56, "L": 0.22, "N": 0.0},
    "A": {"H": 0.56, "L": 0.22, "N": 0.0},
}
PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.5}
ORDER = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")


class CvssError(ValueError):
    pass


def roundup(value: float) -> float:
    """Appendix A of the specification: round up to one decimal, robust to floating-point error."""
    int_input = round(value * 100_000)
    if int_input % 10_000 == 0:
        return int_input / 100_000.0
    return (math.floor(int_input / 10_000) + 1) / 10.0


def parse(vector: str) -> dict[str, str]:
    if not isinstance(vector, str) or not vector.startswith(PREFIX):
        raise CvssError("A CVSS v3.1 vector must start with 'CVSS:3.1/'.")
    parts = vector[len(PREFIX):].split("/")
    metrics: dict[str, str] = {}
    for part in parts:
        name, sep, value = part.partition(":")
        if not sep or name in metrics:
            raise CvssError(f"Invalid or repeated metric {part!r}.")
        metrics[name] = value
    if tuple(metrics) != ORDER:
        raise CvssError("The vector must contain exactly AV, AC, PR, UI, S, C, I, A in this order.")
    for name, value in metrics.items():
        special: dict[str, Any] = {"PR": PR_UNCHANGED, "S": {"U": 0, "C": 0}}
        allowed: Any = special.get(name) or WEIGHTS[name]
        if value not in allowed:
            raise CvssError(f"Invalid value {value!r} for metric {name}.")
    return metrics


def base_score(vector: str) -> float:
    m = parse(vector)
    changed = m["S"] == "C"
    iss = 1 - (1 - WEIGHTS["C"][m["C"]]) * (1 - WEIGHTS["I"][m["I"]]) * (1 - WEIGHTS["A"][m["A"]])
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
    pr = (PR_CHANGED if changed else PR_UNCHANGED)[m["PR"]]
    exploitability = 8.22 * WEIGHTS["AV"][m["AV"]] * WEIGHTS["AC"][m["AC"]] * pr * WEIGHTS["UI"][m["UI"]]
    if impact <= 0:
        return 0.0
    total = 1.08 * (impact + exploitability) if changed else impact + exploitability
    return roundup(min(total, 10.0))


def rating(score: float | None) -> str:
    """Qualitative severity rating scale (specification section 5). A score of 0.0 is 'None'
    in CVSS; CIPHER reports it, and findings without a vector, as informational."""
    if score is None or score == 0.0:
        return INFO
    if score < 4.0:
        return LOW
    if score < 7.0:
        return MEDIUM
    if score < 9.0:
        return HIGH
    return CRITICAL
