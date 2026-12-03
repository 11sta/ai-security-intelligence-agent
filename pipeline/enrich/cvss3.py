"""Strict CVSS 3.x vector grammar and Base Score, not an assessment of risk.

FIRST v3.1 specification sections 6/7 and v3.0 sections 6/8. Base equations
are identical. Optional metrics are syntax-checked, never used as base inputs.
Exact rational arithmetic avoids floating-point Roundup drift. No I/O/import
side effects, dependencies, temporal/environmental scoring or CVSS2/4 claims.
"""

from __future__ import annotations

from fractions import Fraction

BASE = frozenset({"AV", "AC", "PR", "UI", "S", "C", "I", "A"})
VALUES = {
    "AV": "NALP",
    "AC": "LH",
    "PR": "NLH",
    "UI": "NR",
    "S": "UC",
    "C": "HLN",
    "I": "HLN",
    "A": "HLN",
    "E": "XHFPU",
    "RL": "XUWTO",
    "RC": "XCRU",
    "CR": "XHML",
    "IR": "XHML",
    "AR": "XHML",
    "MAV": "XNALP",
    "MAC": "XLH",
    "MPR": "XNLH",
    "MUI": "XNR",
    "MS": "XUC",
    "MC": "XNLH",
    "MI": "XNLH",
    "MA": "XNLH",
}


def base_score(vector: str, *, version: str) -> float:
    """Reject incomplete/ambiguous vectors; return the independently computed Base.

    Keep the original string in its fact; reordering is accepted, not rewritten.
    Optional X values may be absent. Base X, duplicates and unknown fields fail.
    """
    if version not in {"3.0", "3.1"}:
        raise ValueError("CVSS3 declared version required")
    if not isinstance(vector, str) or not 1 <= len(vector) <= 255:
        raise ValueError("bounded CVSS3 vector required")
    pieces = vector.split("/")
    if pieces[0] != f"CVSS:{version}":
        raise ValueError("CVSS3 prefix/version mismatch")
    metrics: dict[str, str] = {}
    for piece in pieces[1:]:
        key, separator, value = piece.partition(":")
        if (
            not separator
            or key not in VALUES
            or key in metrics
            or len(value) != 1
            or value not in VALUES[key]
        ):
            raise ValueError("invalid/duplicate CVSS3 metric")
        metrics[key] = value
    if not BASE <= metrics.keys():
        raise ValueError("all eight CVSS3 base metrics required")
    changed = metrics["S"] == "C"
    weight = {"H": Fraction("0.56"), "L": Fraction("0.22"), "N": Fraction(0)}
    iss = 1 - (1 - weight[metrics["C"]]) * (1 - weight[metrics["I"]]) * (1 - weight[metrics["A"]])
    impact = (
        Fraction("7.52") * (iss - Fraction("0.029")) - Fraction("3.25") * (iss - Fraction("0.02")) ** 15
        if changed
        else Fraction("6.42") * iss
    )
    if impact <= 0:
        return 0.0
    av = {"N": "0.85", "A": "0.62", "L": "0.55", "P": "0.2"}
    ac = {"L": "0.77", "H": "0.44"}
    pr = {"N": "0.85", "L": "0.68" if changed else "0.62", "H": "0.5" if changed else "0.27"}
    ui = {"N": "0.85", "R": "0.62"}
    exploitability = (
        Fraction("8.22")
        * Fraction(av[metrics["AV"]])
        * Fraction(ac[metrics["AC"]])
        * Fraction(pr[metrics["PR"]])
        * Fraction(ui[metrics["UI"]])
    )
    score = min(
        Fraction("1.08") * (impact + exploitability) if changed else impact + exploitability,
        Fraction(10),
    )
    tenths = score * 10
    return ((tenths.numerator + tenths.denominator - 1) // tenths.denominator) / 10.0
