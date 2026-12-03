"""Strict CVSS 4.0 vectors, complete-vector scores and CVSS-B projections.

Scoring adapts FIRST's BSD-2-Clause reference implementation at commit
c5b0d409ae9f57c44264c6ce5f27d89298e1d32a. Copyright and license are retained
in cvss4_data. base_score retains its Base-only contract; vector_score uses
all explicitly supplied scoring metrics, with FIRST's undefined defaults.
"""

from __future__ import annotations

import math
from itertools import product

from pipeline.enrich.cvss4_data import DEPTH, DEPTH_EQ3_EQ6, LOOKUP, MAX_EQ3_EQ6, MAX_VECTORS

BASE = frozenset({"AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA"})
ORDERED_VALUES = (
    ("AV", "NALP"),
    ("AC", "LH"),
    ("AT", "NP"),
    ("PR", "NLH"),
    ("UI", "NPA"),
    ("VC", "HLN"),
    ("VI", "HLN"),
    ("VA", "HLN"),
    ("SC", "HLN"),
    ("SI", "HLN"),
    ("SA", "HLN"),
    ("E", "XAPU"),
    ("CR", "XHML"),
    ("IR", "XHML"),
    ("AR", "XHML"),
    ("MAV", "XNALP"),
    ("MAC", "XLH"),
    ("MAT", "XNP"),
    ("MPR", "XNLH"),
    ("MUI", "XNPA"),
    ("MVC", "XNLH"),
    ("MVI", "XNLH"),
    ("MVA", "XNLH"),
    ("MSC", "XNLH"),
    ("MSI", "XNLHS"),
    ("MSA", "XNLHS"),
    ("S", "XNP"),
    ("AU", "XNY"),
    ("R", "XAUI"),
    ("V", "XDC"),
    ("RE", "XLMH"),
    ("U", "X|Clear|Green|Amber|Red"),
)
VALUES = dict(ORDERED_VALUES)


def validate_vector(vector: object) -> str:
    """Validate a canonical ordered CVSS 4.0 vector and return it unchanged."""
    if not isinstance(vector, str) or not 1 <= len(vector) <= 255:
        raise ValueError("bounded CVSS4 vector required")
    pieces = vector.split("/")
    if pieces[0] != "CVSS:4.0":
        raise ValueError("CVSS4 prefix/version mismatch")
    metrics: dict[str, str] = {}
    last_index = -1
    for piece in pieces[1:]:
        key, separator, value = piece.partition(":")
        if not separator or key not in VALUES or key in metrics:
            raise ValueError("invalid/duplicate CVSS4 metric")
        allowed = VALUES[key]
        if ("|" in allowed and value not in allowed.split("|")) or (
            "|" not in allowed and (len(value) != 1 or value not in allowed)
        ):
            raise ValueError("invalid/duplicate CVSS4 metric")
        index = next(i for i, (name, _) in enumerate(ORDERED_VALUES) if name == key)
        if index <= last_index:
            raise ValueError("CVSS4 metrics are out of specification order")
        last_index = index
        metrics[key] = value
    if not BASE <= metrics.keys():
        raise ValueError("all eleven CVSS4 base metrics required")
    return vector


def omit_undefined_optional(vector: str) -> str:
    """Omit optional X values only; FIRST defines absent optional metrics as X.

    Validate before reduction so invalid/duplicate/out-of-order metrics cannot
    disappear. Retained assertions must continue to carry the original vector.
    """
    checked = validate_vector(vector)
    pieces = checked.split("/")
    compact = "/".join(
        [pieces[0]]
        + [piece for piece in pieces[1:] if piece.split(":")[0] in BASE or not piece.endswith(":X")]
    )
    return validate_vector(compact)


LEVELS = {
    "AV": {"N": 0.0, "A": 0.1, "L": 0.2, "P": 0.3},
    "PR": {"N": 0.0, "L": 0.1, "H": 0.2},
    "UI": {"N": 0.0, "P": 0.1, "A": 0.2},
    "AC": {"L": 0.0, "H": 0.1},
    "AT": {"N": 0.0, "P": 0.1},
    "VC": {"H": 0.0, "L": 0.1, "N": 0.2},
    "VI": {"H": 0.0, "L": 0.1, "N": 0.2},
    "VA": {"H": 0.0, "L": 0.1, "N": 0.2},
    "SC": {"H": 0.1, "L": 0.2, "N": 0.3},
    "SI": {"S": 0.0, "H": 0.1, "L": 0.2, "N": 0.3},
    "SA": {"S": 0.0, "H": 0.1, "L": 0.2, "N": 0.3},
    "CR": {"H": 0.0, "M": 0.1, "L": 0.2},
    "IR": {"H": 0.0, "M": 0.1, "L": 0.2},
    "AR": {"H": 0.0, "M": 0.1, "L": 0.2},
}
DISTANCE_GROUPS = (
    ("AV", "PR", "UI"),
    ("AC", "AT"),
    ("VC", "VI", "VA", "CR", "IR", "AR"),
    ("SC", "SI", "SA"),
)


def _key(equations: tuple[int, ...]) -> str:
    return "".join(str(value) for value in equations)


def _macro(metrics: dict[str, str]) -> tuple[int, ...]:
    exploit = [metrics[key] == "N" for key in ("AV", "PR", "UI")]
    eq1 = 0 if all(exploit) else (1 if any(exploit) and metrics["AV"] != "P" else 2)
    eq2 = int(not (metrics["AC"] == "L" and metrics["AT"] == "N"))
    high_impact = any(metrics[key] == "H" for key in ("VC", "VI", "VA"))
    eq3 = 0 if metrics["VC"] == metrics["VI"] == "H" else (1 if high_impact else 2)
    safety = any(metrics[key] == "S" for key in ("SI", "SA"))
    eq4 = 0 if safety else (1 if any(metrics[key] == "H" for key in ("SC", "SI", "SA")) else 2)
    eq5 = {"A": 0, "P": 1, "U": 2}[metrics["E"]]
    high_requirement_impact = any(
        metrics[requirement] == "H" and metrics[impact] == "H"
        for requirement, impact in (("CR", "VC"), ("IR", "VI"), ("AR", "VA"))
    )
    return eq1, eq2, eq3, eq4, eq5, int(not high_requirement_impact)


def _next_scores(equations: tuple[int, ...]) -> tuple[float | None, ...]:
    eq1, eq2, eq3, eq4, eq5, eq6 = equations
    candidates = (
        (eq1 + 1, eq2, eq3, eq4, eq5, eq6),
        (eq1, eq2 + 1, eq3, eq4, eq5, eq6),
        (eq1, eq2, eq3, eq4 + 1, eq5, eq6),
        (eq1, eq2, eq3, eq4, eq5 + 1, eq6),
    )
    coupled: float | None
    if (eq3, eq6) == (0, 0):
        coupled = max(
            LOOKUP[_key((eq1, eq2, eq3, eq4, eq5, 1))],
            LOOKUP[_key((eq1, eq2, 1, eq4, eq5, eq6))],
        )
    elif (eq3, eq6) == (1, 0):
        coupled = LOOKUP.get(_key((eq1, eq2, eq3, eq4, eq5, 1)))
    elif eq6 == 1 and eq3 in {0, 1}:
        coupled = LOOKUP.get(_key((eq1, eq2, eq3 + 1, eq4, eq5, eq6)))
    else:
        coupled = LOOKUP.get(_key((eq1, eq2, eq3 + 1, eq4, eq5, eq6 + 1)))
    first, second, fourth, fifth = (LOOKUP.get(_key(value)) for value in candidates)
    return first, second, coupled, fourth, fifth


def base_score(vector: object) -> float:
    """Compute CVSS-B from eleven Base metrics; validate all optional metrics."""
    checked = validate_vector(vector)
    metrics = dict(piece.split(":") for piece in checked.split("/")[1:])
    # Defaults must be used even when a caller supplies E or modified metrics.
    metrics = {key: value for key, value in metrics.items() if key in BASE}
    metrics.update(CR="H", IR="H", AR="H", E="A")
    return _score(metrics)


ENVIRONMENT = frozenset(key for key in VALUES if key.startswith("M")) | {"CR", "IR", "AR"}


def score_scope(vector: object) -> str:
    """FIRST nomenclature from explicit non-X scoring groups, not score magnitude."""
    checked = validate_vector(vector)
    metrics = dict(piece.split(":") for piece in checked.split("/")[1:])
    threat = metrics.get("E", "X") != "X"
    environment = any(metrics.get(key, "X") != "X" for key in ENVIRONMENT)
    return "CVSS-B" + ("T" if threat else "") + ("E" if environment else "")


def vector_score(vector: object) -> float:
    """Compute the score of the complete declared vector, never rewriting it."""
    checked = validate_vector(vector)
    supplied = dict(piece.split(":") for piece in checked.split("/")[1:])
    metrics = {key: supplied[key] for key in BASE}
    for key in BASE:
        modified = supplied.get("M" + key, "X")
        if modified != "X":
            metrics[key] = modified
    for key, default in (("E", "A"), ("CR", "H"), ("IR", "H"), ("AR", "H")):
        value = supplied.get(key, "X")
        metrics[key] = default if value == "X" else value
    return _score(metrics)


def _score(metrics: dict[str, str]) -> float:
    if all(metrics[key] == "N" for key in ("VC", "VI", "VA", "SC", "SI", "SA")):
        return 0.0
    equations = _macro(metrics)
    eq1, eq2, eq3, eq4, _, eq6 = equations
    maximum = LOOKUP[_key(equations)]
    maxima = product(
        MAX_VECTORS[(1, eq1)],
        MAX_VECTORS[(2, eq2)],
        MAX_EQ3_EQ6[(eq3, eq6)],
        MAX_VECTORS[(4, eq4)],
    )
    for parts in maxima:
        high = dict(piece.split(":") for piece in "".join(parts).rstrip("/").split("/"))
        distances = {key: levels[metrics[key]] - levels[high[key]] for key, levels in LEVELS.items()}
        if all(value >= 0 for value in distances.values()):
            break
    else:
        raise ValueError("CVSS4 reference maximum not found")
    current = [sum(distances[key] for key in group) for group in DISTANCE_GROUPS] + [0.0]
    depths = [
        DEPTH[(1, eq1)],
        DEPTH[(2, eq2)],
        DEPTH_EQ3_EQ6[(eq3, eq6)],
        DEPTH[(4, eq4)],
        1,
    ]
    normalized = [
        (maximum - lower) * (distance / (depth * 0.1))
        for lower, distance, depth in zip(_next_scores(equations), current, depths, strict=True)
        if lower is not None
    ]
    mean = sum(normalized) / len(normalized) if normalized else 0.0
    result = min(10.0, max(0.0, maximum - mean))
    # Math.round in FIRST's reference, not Python's ties-to-even round.
    return math.floor(result * 10 + 0.5) / 10
