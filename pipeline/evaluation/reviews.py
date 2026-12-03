"""Strict review import. Reviewer identity/kind is supplied by the operator.

Self-declared workbook basis is never a human attestation. Import only aligns
rows; promotion requires validated, independently supplied TruthReview votes.
This module performs no I/O and never infers HUMAN status from a display name.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any, Literal

from pipeline.evaluation.schema import ReviewerKind, SupportReviewRow, TruthSlot, canonical_json

_TRUTH_COLUMNS = frozenset(
    {
        "basis",
        "source_declared",
        "expected_value",
        "field_verdict",
        "support_verdict",
        "excerpt",
        "rationale",
        "reviewer",
        "reviewed_at",
    }
)
_SUPPORT_COLUMNS = frozenset(
    {"support_verdict", "excerpt", "contradiction_with", "rationale", "reviewer", "reviewed_at"}
)


@dataclass(frozen=True)
class ImportedReviews:
    rows: tuple[dict[str, Any], ...]
    missing_ids: tuple[str, ...]
    reviewer_kind: ReviewerKind
    reviewer: str
    business_truth_approved: Literal[False] = False


def import_review_rows(
    templates: Iterable[Mapping[str, Any]],
    returned: Iterable[Mapping[str, Any]],
    *,
    kind: Literal["truth", "support"],
    reviewer_kind: ReviewerKind,
    reviewer: str,
    allow_partial: bool = False,
    legacy_excel_lists: bool = False,
) -> ImportedReviews:
    """Reject duplicate/extra/missing identities and edited evidence columns.

    Missing rows may be retained explicitly for candidate diagnostics, never
    silently erased. HUMAN means operator-attested origin, not approval. Basis
    is stripped from both kinds until independent review adjudication succeeds.
    """
    if kind not in {"truth", "support"} or reviewer_kind not in {"HUMAN", "AI_CANDIDATE"}:
        raise ValueError("explicit review kind and origin required")
    if not reviewer.strip():
        raise ValueError("reviewer identity required")
    identity = "slot_id" if kind == "truth" else "claim_id"
    columns = _TRUTH_COLUMNS if kind == "truth" else _SUPPORT_COLUMNS
    expected: dict[str, dict[str, Any]] = {}
    for raw in templates:
        row = dict(raw)
        parsed = TruthSlot.model_validate(row) if kind == "truth" else SupportReviewRow.model_validate(row)
        parsed.assert_exported_blind()
        key = str(row[identity])
        if key in expected:
            raise ValueError("duplicate template identity")
        expected[key] = row
    received: dict[str, dict[str, Any]] = {}
    for raw in returned:
        row = dict(raw)
        key = str(row.get(identity) or "")
        if key not in expected or key in received:
            raise ValueError("unknown or duplicate returned identity")
        original = expected[key]
        for column, value in row.items():
            if column in columns:
                continue
            if (
                legacy_excel_lists
                and column in {"raw_sha256_hint", "claim_value"}
                and isinstance(original.get(column), list)
                and value == str(original[column])
            ):
                # Old workbook export rendered this immutable list with repr.
                # Exact text equality only: never eval it or replace evidence.
                continue
            if column not in original or canonical_json(value) != canonical_json(original[column]):
                raise ValueError(f"immutable review column changed: {column}")
        received[key] = row
    missing = tuple(sorted(set(expected) - set(received)))
    if missing and not allow_partial:
        raise ValueError("missing returned identities; partial import must be explicit")
    merged: list[dict[str, Any]] = []
    for key, template in expected.items():
        row = dict(template)
        returned_row = received.get(key)
        if returned_row is not None:
            for column in columns - {"basis", "reviewer"}:
                if column in returned_row:
                    row[column] = returned_row[column]
            row["reviewer"] = reviewer
        checked: TruthSlot | SupportReviewRow
        if kind == "truth":
            row["basis"] = None
            checked = TruthSlot.model_validate(row)
        else:
            # The review template is not an authoritative machine-gate record.
            # Legacy templates contain hardcoded admitted=True; never promote
            # that historical hint into a current fact admission decision.
            row["admitted"] = None
            row["machine_gate_state"] = None
            checked = SupportReviewRow.model_validate(row)
        result = checked.model_dump(mode="json")
        result["reviewer_kind"] = reviewer_kind
        result["import_state"] = "MISSING" if returned_row is None else "IMPORTED_NOT_ADJUDICATED"
        merged.append(result)
    return ImportedReviews(tuple(merged), missing, reviewer_kind, reviewer)
