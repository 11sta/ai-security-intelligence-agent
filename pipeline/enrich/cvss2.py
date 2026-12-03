"""Bounded CVSS 2.0 grammar and Base Score; pure validation, not risk advice.

FIRST v2 guide sections 2.4/3.2.1. Optional metrics are syntax-checked only.
Keep original vector bytes in the fact; neither score nor vector is corrected.
"""

from __future__ import annotations

from fractions import Fraction

BASE = frozenset({"AV", "AC", "Au", "C", "I", "A"})
VALUES = {
    "AV": frozenset({"L", "A", "N"}),
    "AC": frozenset({"H", "M", "L"}),
    "Au": frozenset({"M", "S", "N"}),
    "C": frozenset({"N", "P", "C"}),
    "I": frozenset({"N", "P", "C"}),
    "A": frozenset({"N", "P", "C"}),
    "E": frozenset({"U", "POC", "F", "H", "ND"}),
    "RL": frozenset({"OF", "TF", "W", "U", "ND"}),
    "RC": frozenset({"UC", "UR", "C", "ND"}),
    "CDP": frozenset({"N", "L", "LM", "MH", "H", "ND"}),
    "TD": frozenset({"N", "L", "M", "H", "ND"}),
    "CR": frozenset({"L", "M", "H", "ND"}),
    "IR": frozenset({"L", "M", "H", "ND"}),
    "AR": frozenset({"L", "M", "H", "ND"}),
}


def base_score(vector: str, *, version: str) -> float:
    """Compute Base from six required metrics, accepting either old v2 spelling.

    Metric order is tolerated, but not rewritten. Reject unknown/duplicate fields,
    whitespace, mismatched prefixes and undefined Base values. Nearest tenth is
    not CVSS3 Roundup: use exact rational arithmetic with halves rounded up.
    """
    if version != "2.0":
        raise ValueError("CVSS2 declared version required")
    if not isinstance(vector, str) or not 1 <= len(vector) <= 255:
        raise ValueError("bounded CVSS2 vector required")
    pieces = vector.split("/")
    if pieces[0].startswith("CVSS:") and pieces.pop(0) != "CVSS:2.0":
        raise ValueError("CVSS2 prefix/version mismatch")
    metrics: dict[str, str] = {}
    for piece in pieces:
        key, separator, value = piece.partition(":")
        if not separator or key not in VALUES or key in metrics or value not in VALUES[key]:
            raise ValueError("invalid/duplicate CVSS2 metric")
        metrics[key] = value
    if not BASE <= metrics.keys():
        raise ValueError("all six CVSS2 base metrics required")
    weight = {"N": Fraction(0), "P": Fraction("0.275"), "C": Fraction("0.660")}
    impact = Fraction("10.41") * (
        1 - (1 - weight[metrics["C"]]) * (1 - weight[metrics["I"]]) * (1 - weight[metrics["A"]])
    )
    if impact == 0:
        return 0.0
    av = {"L": "0.395", "A": "0.646", "N": "1.0"}
    ac = {"H": "0.35", "M": "0.61", "L": "0.71"}
    au = {"M": "0.45", "S": "0.56", "N": "0.704"}
    exploitability = (
        20 * Fraction(av[metrics["AV"]]) * Fraction(ac[metrics["AC"]]) * Fraction(au[metrics["Au"]])
    )
    raw = (Fraction("0.6") * impact + Fraction("0.4") * exploitability - Fraction("1.5")) * Fraction("1.176")
    tenths = raw * 10 + Fraction(1, 2)
    return (tenths.numerator // tenths.denominator) / 10.0
