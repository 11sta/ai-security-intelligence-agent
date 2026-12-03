"""Versioned value comparison and checkpoint-exact selection for diagnostics.

Not a business P/R scorer: missing/unreviewed truth cannot yield accuracy.
No production parser is used to generate expected values.
"""

from __future__ import annotations

from collections.abc import Iterable
from datetime import UTC, datetime
from decimal import Decimal, InvalidOperation
from typing import Any

from pipeline.evaluation.schema import Checkpoint, PredictionClaim, canonical_json

COMPARISON_POLICY = "a-eval-structural-v1"
_TIMESTAMPS = frozenset({"published_at", "modified_at", "epss_score_date", "epss_checked_at"})
_NUMBERS = frozenset({"cvss_score", "epss_score", "epss_percentile"})


def normalize_value(field: str, value: Any) -> str:
    """Preserve case, order, scalar/list, null/empty and boolean/number types.

    Only explicit-offset timestamps and exact numeric score representations
    are canonicalized. Naive dates/timestamps never imply UTC.
    """
    if field in _TIMESTAMPS and isinstance(value, str):
        try:
            stamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            pass
        else:
            if stamp.tzinfo is not None:
                return "timestamp:" + stamp.astimezone(UTC).isoformat(timespec="microseconds")
    if field in _NUMBERS and isinstance(value, (str, int, float, Decimal)) and not isinstance(value, bool):
        try:
            number = Decimal(str(value))
        except InvalidOperation:
            pass
        else:
            if number.is_finite():
                return "number:" + str(number.normalize())
    return "structure:" + canonical_json(value)


def select_claim(
    claims: Iterable[PredictionClaim],
    *,
    sample_id: str,
    checkpoint: Checkpoint,
    field: str,
    context: str = "",
    source_id: str | None = None,
    source_version: str | None = None,
) -> PredictionClaim | None:
    """Never fall back to RAW or another source/context/version.

    Ambiguous candidates require more identity constraints, not first-row wins.
    A caller requesting whole-list recall must enumerate all claims separately.
    """
    selected = [
        claim
        for claim in claims
        if claim.sample_id == sample_id
        and claim.checkpoint == checkpoint
        and claim.field == field
        and claim.context == context
        and (source_id is None or claim.source_id == source_id)
        and (source_version is None or claim.source_version == source_version)
    ]
    if len(selected) > 1:
        raise ValueError("ambiguous claim identity; source/version constraints required")
    return selected[0] if selected else None
